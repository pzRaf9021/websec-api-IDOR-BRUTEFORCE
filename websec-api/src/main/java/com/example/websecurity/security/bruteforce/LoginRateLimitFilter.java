package com.example.websecurity.security.bruteforce;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * SRB: Filter koji blokira previše pokušaja logovanja PRE nego što uopšte dođemo do autentikacije.
 *
 * Zašto filter?
 * - Jeftinije je preseći napad ranije (pre authManager + DB).
 * - Za bruteforce zaštitu često je dovoljno ograničiti po IP-u za /auth/login.
 *
 * Napomena:
 * - Ovde radimo IP-based blokadu. Email-based blokadu radimo u AuthenticationFacade,
 *   gde već imamo email iz request-a (i znamo da li je pokušaj uspeo/neuspeo).
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class LoginRateLimitFilter extends OncePerRequestFilter {

    private final LoginAttemptService loginAttemptService;

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        // SRB: Filter se primenjuje samo na POST /auth/login.
        return !("POST".equalsIgnoreCase(request.getMethod()) && "/auth/login".equals(request.getRequestURI()));
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {
        String ip = extractClientIp(request);

        if (loginAttemptService.isIpLocked(ip)) {
            // SRB: Ne otkrivamo detalje (koliko je ostalo vremena), samo vraćamo 429.
            // 429 (Too Many Requests) je standardan kod za rate limiting.
            log.warn("Bruteforce protection: blocked login attempt from locked IP={}", ip);
            response.setStatus(429);
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.getWriter().write("{\"message\":\"Previše pokušaja. Pokušaj kasnije.\"}");
            return;
        }

        filterChain.doFilter(request, response);
    }

    /**
     * SRB: Ekstrakcija IP adrese. Ako ima reverse-proxy, tipično se koristi X-Forwarded-For.
     * U lokalnom okruženju to najčešće neće postojati, pa pada na getRemoteAddr().
     */
    private String extractClientIp(HttpServletRequest request) {
        String xff = request.getHeader("X-Forwarded-For");
        if (xff != null && !xff.isBlank()) {
            // SRB: XFF može imati više IP-eva: "client, proxy1, proxy2"
            return xff.split(",")[0].trim();
        }
        return request.getRemoteAddr();
    }
}


