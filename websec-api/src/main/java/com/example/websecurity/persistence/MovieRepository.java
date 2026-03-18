package com.example.websecurity.persistence;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface MovieRepository extends JpaRepository<Movie, Long> {
    /**
     * Used to enforce ownership checks (IDOR prevention).
     */
    Optional<Movie> findByIdAndOwnerId(Long id, Long ownerId);
}
