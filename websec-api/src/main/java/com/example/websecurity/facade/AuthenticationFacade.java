package com.example.websecurity.facade;

import com.example.websecurity.api.dto.AuthenticationRequest;
import com.example.websecurity.api.dto.AuthenticationResponse;
import com.example.websecurity.security.bruteforce.LoginAttemptService;
import com.example.websecurity.security.JwtService;
import com.example.websecurity.service.UserService;
import jakarta.validation.constraints.NotNull;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
@RequiredArgsConstructor
@Slf4j
public class AuthenticationFacade {

    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;
    private final UserService userService;
    private final LoginAttemptService loginAttemptService;

    @Transactional
    public AuthenticationResponse authenticate(@NotNull AuthenticationRequest request, String clientIp) {
        // SRB: Bruteforce zaštita (email-based). Ako je ovaj email već zaključan,
        // prekidamo odmah i vraćamo 429 (Too Many Requests).
        if (loginAttemptService.isEmailLocked(request.getEmail())) {
            log.warn("Bruteforce protection: blocked login attempt for locked email={}", request.getEmail());
            throw new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS, "Previše pokušaja. Pokušaj kasnije.");
        }

        // SRB: Ne logujemo ceo request jer sadrži lozinku; logujemo samo email + IP.
        log.info("Authentication Facade: Authenticating email={} from ip={}", request.getEmail(), clientIp);

        try {
            authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(
                            request.getEmail(),
                            request.getPassword()
                    )
            );
        } catch (AuthenticationException ex) {
            // SRB: Neuspešan pokušaj – beležimo failure za email i IP.
            // Važno: Ne vraćamo poruku koja otkriva da li email postoji.
            loginAttemptService.recordFailure(request.getEmail(), clientIp);
            throw ex;
        }

        // SRB: Uspešan login – resetujemo brojač za email (da korisnik ne ostane zaključan).
        loginAttemptService.recordSuccess(request.getEmail(), clientIp);

        var user = userService.getUserByEmail(request.getEmail());
        var accessToken = jwtService.generateAccessToken(user);
        return AuthenticationResponse.builder()
                .accessToken(accessToken)
                .build();
    }
}
