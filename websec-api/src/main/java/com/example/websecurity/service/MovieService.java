package com.example.websecurity.service;

import com.example.websecurity.api.dto.MovieResponse;
import com.example.websecurity.exception.WebSecMissingDataException;
import com.example.websecurity.exception.WebSecNotFoundException;
import com.example.websecurity.persistence.Movie;
import com.example.websecurity.persistence.MovieRepository;
import lombok.AllArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import static lombok.AccessLevel.PACKAGE;

@Service
@AllArgsConstructor(access = PACKAGE)
@Slf4j
public class MovieService {
    private final MovieRepository movieRepository;

    /**
     * IDOR-safe lookup: only returns a movie if it belongs to the authenticated user.
     *
     * We intentionally throw 404 when the movie does not exist OR does not belong to the user,
     * to reduce object-id probing/enumeration.
     */
    public Movie getMovieByIdForUser(Long id, Long userId) {
        log.info("Movie Service: Getting movie by id {} for user {}", id, userId);
        Movie movie = movieRepository.findByIdAndOwnerId(id, userId)
                .orElseThrow(() -> new WebSecNotFoundException("Movie with id " + id + " not found"));
        log.info("Movie Service: Found movie with title: {}", movie.getTitle());
        return movie;
    }

    /**
     * Legacy method kept for internal use only (e.g. admin/back-office).
     * Avoid using this from public controllers to prevent IDOR.
     */
    public Movie getMovieById(Long id) {
        log.warn("Movie Service: UNSAFE movie lookup by id {} (no ownership check)", id);
        return movieRepository.findById(id)
                .orElseThrow(() -> new WebSecMissingDataException("Movie with id " + id + " not found"));
    }
}
