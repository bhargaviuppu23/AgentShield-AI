package com.agentshield.security;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;

public final class SecurityUtils {

    private SecurityUtils() {}

    public static boolean isAdmin(Authentication auth) {
        if (auth == null) return false;
        return auth.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .anyMatch("ROLE_ADMIN"::equals);
    }

    public static boolean isAnalyst(Authentication auth) {
        if (auth == null) return false;
        return auth.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .anyMatch("ROLE_SECURITY_ANALYST"::equals);
    }

    public static boolean isAuthorizedUser(Authentication auth) {
        if (auth == null) return false;
        return auth.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .anyMatch("ROLE_AUTHORIZED_USER"::equals);
    }

    public static String primaryRole(Authentication auth) {
        if (isAdmin(auth)) return "ADMIN";
        if (isAnalyst(auth)) return "SECURITY_ANALYST";
        if (isAuthorizedUser(auth)) return "AUTHORIZED_USER";
        return "UNKNOWN";
    }
}
