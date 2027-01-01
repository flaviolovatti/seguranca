package seguranca.tokens.after;

import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

/** Anti-replay de provas DPoP: janela de tempo + cache de jti. Assinatura fica fora desta demo. */
public final class DpopProofChecker {

    private static final Duration FUTURE_SKEW = Duration.ofSeconds(5);

    private final Duration maxAge;
    private final Map<String, Instant> seenJti = new HashMap<>();

    public DpopProofChecker(Duration maxAge) {
        this.maxAge = maxAge;
    }

    // <region after-dpop>
    public synchronized void check(String jti, Instant issuedAt, Instant now) {
        if (issuedAt.isBefore(now.minus(maxAge)) || issuedAt.isAfter(now.plus(FUTURE_SKEW))) {
            throw new IllegalArgumentException("prova fora da janela de tempo");
        }
        seenJti.entrySet().removeIf(en -> en.getValue().isBefore(now.minus(maxAge)));
        if (seenJti.putIfAbsent(jti, issuedAt) != null) {
            throw new IllegalArgumentException("jti já usado: replay");
        }
    }
    // </region>
}
