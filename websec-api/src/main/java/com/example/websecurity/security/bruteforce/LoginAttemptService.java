package com.example.websecurity.security.bruteforce;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * SRB: Jednostavna zaštita od bruteforce napada (in-memory).
 *
 * Šta tačno rešava:
 * - Napadač može da pogađa lozinku neograničeno puta (bruteforce / credential stuffing).
 * - Cilj nam je da usporimo/zaustavimo automatizovane pokušaje tako što uvodimo:
 *   - limit broja neuspešnih pokušaja u vremenskom prozoru
 *   - privremeni "lockout" (blokadu) kada se limit prekorači
 *
 * Važne napomene:
 * - Ovo je "in-memory" implementacija: stanje se gubi na restartu aplikacije i nije deljeno između instanci.
 *   Za produkciju i više instanci tipično se koristi Redis/Bucket4j/Hazelcast itd.
 * - Svesno vraćamo generičke poruke (bez odavanja da li email postoji) da smanjimo user-enumeration.
 */
@Service
public class LoginAttemptService {

    private final Clock clock;

    /**
     * SRB: Evidencija pokušaja po ključu (npr. email ili IP).
     */
    private final Map<String, AttemptState> states = new ConcurrentHashMap<>();

    /**
     * SRB: Konfigurisani pragovi (mogu se menjati kroz application.properties).
     */
    private final int maxFailuresPerEmail;
    private final Duration emailWindow;
    private final Duration emailLockDuration;

    private final int maxFailuresPerIp;
    private final Duration ipWindow;
    private final Duration ipLockDuration;

    public LoginAttemptService(
            @Value("${websec.bruteforce.email.max-failures:7}") int maxFailuresPerEmail,
            @Value("${websec.bruteforce.email.window-seconds:900}") long emailWindowSeconds,
            @Value("${websec.bruteforce.email.lock-seconds:900}") long emailLockSeconds,
            @Value("${websec.bruteforce.ip.max-failures:25}") int maxFailuresPerIp,
            @Value("${websec.bruteforce.ip.window-seconds:60}") long ipWindowSeconds,
            @Value("${websec.bruteforce.ip.lock-seconds:300}") long ipLockSeconds
    ) {
        this.clock = Clock.systemUTC();
        this.maxFailuresPerEmail = maxFailuresPerEmail;
        this.emailWindow = Duration.ofSeconds(emailWindowSeconds);
        this.emailLockDuration = Duration.ofSeconds(emailLockSeconds);
        this.maxFailuresPerIp = maxFailuresPerIp;
        this.ipWindow = Duration.ofSeconds(ipWindowSeconds);
        this.ipLockDuration = Duration.ofSeconds(ipLockSeconds);
    }

    /**
     * SRB: Normalizacija email-a (case-insensitive). Time sprečavamo zaobilaženje limita kroz razne varijacije.
     */
    public String normalizeEmail(String email) {
        if (email == null) return null;
        return email.trim().toLowerCase(Locale.ROOT);
    }

    public boolean isEmailLocked(String email) {
        String key = emailKey(normalizeEmail(email));
        return isLocked(key);
    }

    public boolean isIpLocked(String ip) {
        String key = ipKey(ip);
        return isLocked(key);
    }

    /**
     * SRB: Beležimo neuspešan pokušaj za email i/ili IP.
     * Koristimo odvojene pragove za email i IP jer rešavaju različite napade:
     * - email limit: napadač pogađa lozinku za jednu žrtvu
     * - IP limit: napadač pogađa više korisnika sa iste IP adrese (bot/skripta)
     */
    public void recordFailure(String email, String ip) {
        if (email != null) {
            recordFailureForKey(emailKey(normalizeEmail(email)), maxFailuresPerEmail, emailWindow, emailLockDuration);
        }
        if (ip != null) {
            recordFailureForKey(ipKey(ip), maxFailuresPerIp, ipWindow, ipLockDuration);
        }
    }

    /**
     * SRB: Nakon uspešnog login-a resetujemo stanje za email (i opcionalno IP),
     * da legitimni korisnik ne ostane "kažnjen" zbog prethodnih grešaka.
     */
    public void recordSuccess(String email, String ip) {
        if (email != null) {
            states.remove(emailKey(normalizeEmail(email)));
        }
        // SRB: IP ne resetujemo agresivno (ne uklanjamo), jer IP može biti deljen (NAT).
        // Ipak, ako želiš, može se i IP resetovati. Trenutno ostavljamo konzervativnije ponašanje.
        // if (ip != null) states.remove(ipKey(ip));
    }

    private boolean isLocked(String key) {
        AttemptState state = states.get(key);
        if (state == null) return false;
        Instant now = Instant.now(clock);
        if (state.lockedUntil != null && now.isBefore(state.lockedUntil)) {
            return true;
        }
        // SRB: Ako je lock istekao, očisti zapis da mapa ne raste beskonačno.
        if (state.lockedUntil != null && !now.isBefore(state.lockedUntil)) {
            states.remove(key);
        }
        return false;
    }

    private void recordFailureForKey(String key, int maxFailures, Duration window, Duration lockDuration) {
        Instant now = Instant.now(clock);
        states.compute(key, (k, existing) -> {
            AttemptState s = (existing == null) ? new AttemptState() : existing;

            // SRB: Ako je trenutno zaključan, ne menjamo mnogo stanje (lock ostaje).
            if (s.lockedUntil != null && now.isBefore(s.lockedUntil)) {
                return s;
            }

            // SRB: Reset prozora ako je prošlo dovoljno vremena od starta prozora.
            if (s.windowStart == null || now.isAfter(s.windowStart.plus(window))) {
                s.windowStart = now;
                s.failures = 0;
                s.lockedUntil = null;
            }

            s.failures++;

            // SRB: Ako smo prešli limit, zaključaj na određeno vreme.
            if (s.failures >= maxFailures) {
                s.lockedUntil = now.plus(lockDuration);
            }
            return s;
        });
    }

    private String emailKey(String email) {
        return "email:" + (email == null ? "null" : email);
    }

    private String ipKey(String ip) {
        return "ip:" + (ip == null ? "null" : ip);
    }

    /**
     * SRB: Minimalno stanje koje čuvamo za limiter.
     */
    static class AttemptState {
        Instant windowStart;
        int failures;
        Instant lockedUntil;
    }
}


