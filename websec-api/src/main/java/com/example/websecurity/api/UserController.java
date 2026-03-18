package com.example.websecurity.api;

import com.example.websecurity.api.dto.AuthenticationRequest;
import com.example.websecurity.api.dto.AuthenticationResponse;
import com.example.websecurity.facade.AuthenticationFacade;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import io.swagger.v3.oas.annotations.Operation;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@RestController
@RequestMapping("/auth")
public class UserController {

    private static final Logger log = LoggerFactory.getLogger(UserController.class);

    private final AuthenticationFacade authenticationFacade;

    // SRB: Eksplicitan konstruktor umesto Lombok-a (da nemamo zavisnost od anotacionog procesora u IDE-u).
    public UserController(AuthenticationFacade authenticationFacade) {
        this.authenticationFacade = authenticationFacade;
    }

    @Operation(summary = "Authenticate User", description = "Authenticate user")
    @PostMapping("/login")
    public ResponseEntity<AuthenticationResponse> login(
            @RequestBody AuthenticationRequest request,
            HttpServletRequest httpRequest
    ) {
        // SRB: Ne logujemo ceo request objekat jer sadrži lozinku (čak i ako smo je izbacili iz toString(),
        // bezbednije je logovati minimalno potrebne podatke).
        log.info("User Controller: Received login request for email={}", request.getEmail());
        // SRB: Prosleđujemo IP adresu kako bismo mogli da primenimo lockout po IP/email u servisu.
        return ResponseEntity.ok(authenticationFacade.authenticate(request, httpRequest.getRemoteAddr()));
    }

}
