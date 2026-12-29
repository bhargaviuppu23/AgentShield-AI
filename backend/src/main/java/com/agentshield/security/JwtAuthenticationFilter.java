package com.agentshield.security;

import com.agentshield.enums.RiskLevel;
import com.agentshield.enums.SessionStatus;
import com.agentshield.model.UserSession;
import com.agentshield.service.SessionManagementService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Optional;

@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final JwtService jwtService;
    private final CustomUserDetailsService userDetailsService;
    private final SessionManagementService sessionService;

    @Autowired
    public JwtAuthenticationFilter(
            JwtService jwtService,
            CustomUserDetailsService userDetailsService,
            SessionManagementService sessionService
    ) {
        this.jwtService = jwtService;
        this.userDetailsService = userDetailsService;
        this.sessionService = sessionService;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        String authHeader = request.getHeader("Authorization");
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            filterChain.doFilter(request, response);
            return;
        }
        // Security hardening: JWT tokens are NEVER accepted via URL query parameters
        String token = authHeader.substring(7).trim();
        if (token.isEmpty()) {
            filterChain.doFilter(request, response);
            return;
        }
        try {
            String email = jwtService.extractEmail(token);
            if (email != null && SecurityContextHolder.getContext().getAuthentication() == null) {
                UserDetails userDetails = userDetailsService.loadUserByUsername(email);
                if (jwtService.isTokenValid(token, userDetails.getUsername())) {
                    String sid = jwtService.extractSessionId(token);

                    if (sid != null && !sid.isBlank() && sessionService != null) {
                        Optional<UserSession> optSession = sessionService.getSessionForAuth(sid);
                        if (optSession.isEmpty() || !sessionService.isSessionUsable(optSession.get())) {
                            // Session revoked, deleted, or expired — reject immediately with 401
                            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                            response.setContentType("application/json");
                            response.getWriter().write("{\"status\":401,\"error\":\"Unauthorized\",\"message\":\"Session has been revoked or expired. Please sign in again.\"}");
                            return;
                        }
                        UserSession session = optSession.get();
                        // Verify token subject matches session owner (defense-in-depth)
                        if (!userDetails.getUsername().equalsIgnoreCase(session.getUserEmail())) {
                            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                            response.setContentType("application/json");
                            response.getWriter().write("{\"status\":401,\"error\":\"Unauthorized\",\"message\":\"Session identity mismatch.\"}");
                            return;
                        }
                        SessionContext ctx = new SessionContext(
                                session.getId(),
                                session.getUserId(),
                                session.getUserEmail(),
                                session.getRole(),
                                session.getStatus(),
                                session.getRiskScore(),
                                session.getRiskLevel(),
                                session.isMfaVerified(),
                                false,
                                session.getLastVerifiedAt(),
                                session.getStepUpExpiresAt()
                        );
                        request.setAttribute(SessionContext.REQUEST_ATTR, ctx);
                    } else {
                        // Legacy JWT without sid — CANNOT bypass risk-based security checks on sensitive ops
                        SessionContext legacyCtx = new SessionContext(
                                null,
                                null,
                                userDetails.getUsername(),
                                null,
                                SessionStatus.STEP_UP_REQUIRED,
                                50,
                                RiskLevel.MEDIUM,
                                false,
                                true,
                                null,
                                null
                        );
                        request.setAttribute(SessionContext.REQUEST_ATTR, legacyCtx);
                    }

                    UsernamePasswordAuthenticationToken authToken = new UsernamePasswordAuthenticationToken(
                            userDetails, null, userDetails.getAuthorities()
                    );
                    authToken.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
                    SecurityContextHolder.getContext().setAuthentication(authToken);
                }
            }
        } catch (Exception ignored) {
            // Invalid/expired token leaves SecurityContext unauthenticated; entry point responds 401
        }
        filterChain.doFilter(request, response);
    }
}
