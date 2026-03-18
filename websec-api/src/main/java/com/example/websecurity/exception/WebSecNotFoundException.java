package com.example.websecurity.exception;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.ResponseStatus;

/**
 * Return 404 for missing/forbidden resources to reduce object ID probing.
 * This is commonly used as an IDOR mitigation (avoid revealing that an object exists).
 */
@ResponseStatus(HttpStatus.NOT_FOUND)
public class WebSecNotFoundException extends RuntimeException {
    public WebSecNotFoundException(String message) {
        super(message);
    }
}


