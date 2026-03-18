package com.example.websecurity.facade;


import com.example.websecurity.api.dto.MovieResponse;
import com.example.websecurity.persistence.Movie;
import com.example.websecurity.service.MovieService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
@Slf4j
public class MovieFacade {

    private final MovieService movieService;

    public MovieResponse getMovieByIdForUser(Long id, Long userId) {
        // IDOR fix: propagate the authenticated user's id down to the service layer,
        // so the database query enforces ownership.
        log.info("Movie Facade: Getting movie by id {} for user {}", id, userId);
        Movie movie = movieService.getMovieByIdForUser(id, userId);
        return MovieResponse.builder()
                .id(movie.getId())
                .title(movie.getTitle())
                .director(movie.getDirector())
                .year(movie.getYear())
                .runningTime(movie.getRunningTime())
                .description(movie.getDescription())
                .build();
    }
}
