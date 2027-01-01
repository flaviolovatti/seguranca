package seguranca.mtls.after;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Set;

/**
 * Política aplicada depois da validação da cadeia TLS.
 * Nos cenários 1 a 4 os campos do certificado chegam como dados, para a política ser testada isolada; os cenários 5 a 7 usam o handshake real.
 */
public final class WorkloadCertificatePolicy {

    public record Presented(SpiffeId id, int uriSanCount, String issuerTrustDomain,
                            Instant notBefore, Instant notAfter) {
    }

    private final String expectedTrustDomain;
    private final Duration maxLifetime;
    private final Map<String, Set<String>> allowedOperations; // SPIFFE ID do chamador -> operações

    public WorkloadCertificatePolicy(String expectedTrustDomain, Duration maxLifetime,
                                     Map<String, Set<String>> allowedOperations) {
        this.expectedTrustDomain = expectedTrustDomain;
        this.maxLifetime = maxLifetime;
        this.allowedOperations = Map.copyOf(allowedOperations);
    }

    // <region after-verify-svid>
    /** Valida o SVID apresentado. Lança exceção no primeiro problema. */
    public void verify(Presented p, Instant now) {
        if (p.uriSanCount() != 1) {
            throw new IllegalArgumentException("SVID exige exatamente uma URI SAN");
        }
        if (!expectedTrustDomain.equals(p.issuerTrustDomain())) {
            throw new IllegalArgumentException("emissor fora do trust domain esperado");
        }
        if (!p.id().trustDomain().equals(p.issuerTrustDomain())) {
            throw new IllegalArgumentException("trust domain do ID diferente do emissor");
        }
        if (now.isBefore(p.notBefore()) || !now.isBefore(p.notAfter())) {
            throw new IllegalArgumentException("certificado fora da validade");
        }
        if (Duration.between(p.notBefore(), p.notAfter()).compareTo(maxLifetime) > 0) {
            throw new IllegalArgumentException("vida útil acima do limite de zero trust");
        }
    }
    // </region>

    // <region after-authz>
    /** Autorização por operação, depois da autenticação. */
    public boolean isAllowed(SpiffeId caller, String operation) {
        return allowedOperations.getOrDefault(caller.uri(), Set.of()).contains(operation);
    }
    // </region>
}
