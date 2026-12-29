package com.agentshield.security;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;

/**
 * Extracts privacy-safe request context (IP, coarse location hint, device hash) from HttpServletRequest.
 * Strictly ignores reverse-proxy headers unless TRUSTED_PROXY=true so attackers cannot spoof IP/location.
 */
@Component
public class RequestMetadataResolver {

    public record ClientContext(
            String ipAddress,
            String locationHint,
            String userAgentSummary,
            String deviceLabel,
            String deviceIdHash,
            boolean proxyHeadersTrusted
    ) {}

    private final boolean trustedProxy;

    @Autowired
    public RequestMetadataResolver(@Value("${app.security.trusted-proxy:${TRUSTED_PROXY:false}}") boolean trustedProxy) {
        this.trustedProxy = trustedProxy;
    }

    public ClientContext resolve(HttpServletRequest request, String clientDeviceId) {
        if (request == null) {
            return new ClientContext("unknown", "unknown", "unknown", "Unknown Device",
                    sha256("unknown|unknown"), trustedProxy);
        }

        String ip = sanitize(request.getRemoteAddr(), 64);
        String location = "unknown";

        if (trustedProxy) {
            // Only honor platform-injected proxy headers when running behind trusted infrastructure
            String vercelIp = request.getHeader("x-vercel-forwarded-for");
            String realIp = request.getHeader("x-real-ip");
            String xff = request.getHeader("x-forwarded-for");
            if (vercelIp != null && !vercelIp.isBlank()) {
                ip = firstIp(vercelIp);
            } else if (realIp != null && !realIp.isBlank()) {
                ip = firstIp(realIp);
            } else if (xff != null && !xff.isBlank()) {
                ip = firstIp(xff);
            }

            String country = sanitize(request.getHeader("x-vercel-ip-country"), 8);
            String city = sanitize(request.getHeader("x-vercel-ip-city"), 40);
            if (!country.isBlank() && !"unknown".equals(country)) {
                location = (!city.isBlank() && !"unknown".equals(city)) ? city + ", " + country : country;
            }
        }

        String rawUa = request.getHeader("User-Agent");
        String uaSummary = sanitize(rawUa, 140);
        String deviceLabel = summarizeDevice(rawUa);

        // Hash device token + normalized device family; never persist raw client identifiers or secrets
        String devBasis = (clientDeviceId != null && !clientDeviceId.isBlank()
                ? clientDeviceId.trim().substring(0, Math.min(clientDeviceId.trim().length(), 80))
                : "no-token") + "|" + deviceLabel;
        String deviceHash = sha256(devBasis);

        return new ClientContext(ip, location, uaSummary, deviceLabel, deviceHash, trustedProxy);
    }

    public String sha256(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest((input == null ? "" : input).getBytes(StandardCharsets.UTF_8)));
        } catch (Exception ex) {
            throw new IllegalStateException("SHA-256 unavailable.");
        }
    }

    private String firstIp(String headerVal) {
        String first = headerVal.split(",")[0].trim();
        return sanitize(first, 64);
    }

    private String sanitize(String raw, int maxLen) {
        if (raw == null || raw.isBlank()) return "unknown";
        String clean = raw.replaceAll("[\\r\\n\\t]", " ").trim();
        return clean.length() > maxLen ? clean.substring(0, maxLen) : clean;
    }

    private String summarizeDevice(String ua) {
        if (ua == null || ua.isBlank()) return "Unknown Client";
        String lower = ua.toLowerCase();
        String browser = lower.contains("edg/") ? "Edge"
                : lower.contains("chrome/") ? "Chrome"
                : lower.contains("firefox/") ? "Firefox"
                : lower.contains("safari/") && !lower.contains("chrome/") ? "Safari"
                : lower.contains("curl") ? "cURL"
                : lower.contains("postman") ? "Postman"
                : "Browser/Client";
        String os = lower.contains("windows") ? "Windows"
                : lower.contains("mac os") || lower.contains("macintosh") ? "macOS"
                : lower.contains("android") ? "Android"
                : lower.contains("iphone") || lower.contains("ipad") ? "iOS"
                : lower.contains("linux") ? "Linux"
                : "Other OS";
        return browser + " / " + os;
    }
}
