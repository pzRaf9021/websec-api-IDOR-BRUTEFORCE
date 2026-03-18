package com.example.websecurity.persistence;

import jakarta.persistence.*;
import lombok.*;

import java.time.ZonedDateTime;

@Entity
@Builder
@AllArgsConstructor
@NoArgsConstructor
@Setter
@Getter
public class Movie {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(unique = true, nullable = false)
    private Long id;

    private String title;
    private String director;
    private Integer year;
    private String description;

    @Column(name = "running_time")
    private Integer runningTime;

    @Column(name = "imdb_score")
    private Integer imdbScore;

    /**
     * Ownership link used to prevent IDOR (Insecure Direct Object Reference).
     * A user can only access movies that they own.
     *
     * NOTE: Column is nullable to avoid breaking existing rows when using
     * `spring.jpa.hibernate.ddl-auto=update`. For security, the service layer
     * will deny access to movies with a null owner until data is backfilled.
     */
    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "owner_id", nullable = true)
    private User owner;

    @Column(nullable = false)
    private ZonedDateTime created;

    @Column(nullable = false)
    private ZonedDateTime updated;

    @PrePersist
    @PreUpdate
    public void setDates() {
        ZonedDateTime now = ZonedDateTime.now();
        if (getCreated() == null) {
            setCreated(now);
        }
        setUpdated(now);
    }

}
