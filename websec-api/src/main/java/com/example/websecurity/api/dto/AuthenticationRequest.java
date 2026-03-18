package com.example.websecurity.api.dto;

import com.fasterxml.jackson.annotation.JsonProperty;

public class AuthenticationRequest {
    private String email;

    /**
     * SRB: Lozinka je osetljiv podatak i NE SME završiti u logovima.
     * Namerno izbegavamo Lombok ovde, da ne bismo zavisili od anotacionog procesora
     * za bazične stvari (get/set/toString) i da bismo imali potpunu kontrolu nad toString().
     *
     * WRITE_ONLY sprečava slučajno vraćanje lozinke u JSON odgovorima.
     */
    @JsonProperty(access = JsonProperty.Access.WRITE_ONLY)
    private String password;

    public AuthenticationRequest() {
    }

    public AuthenticationRequest(String email, String password) {
        this.email = email;
        this.password = password;
    }

    public String getEmail() {
        return email;
    }

    public void setEmail(String email) {
        this.email = email;
    }

    public String getPassword() {
        return password;
    }

    public void setPassword(String password) {
        this.password = password;
    }

    @Override
    public String toString() {
        // SRB: Nikad ne ispisujemo lozinku u logovima/debug-u.
        return "AuthenticationRequest{email='" + email + "', password='***'}";
    }
}
