package seguranca.mtls.after;

import seguranca.mtls.after.WorkloadCertificatePolicy.Presented;

import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;

/**
 * A identidade do chamador vem do certificado do par, que o handshake já provou, e nunca de um cabeçalho.
 */
public final class PeerIdentity {

    private static final int URI_SAN = 6;

    private PeerIdentity() {
    }

    // <region after-peer-identity>
    /** Lê a folha da cadeia que o handshake autenticou e entrega os campos que a política confere. */
    public static Presented fromSession(SSLSession session, String bundleTrustDomain)
            throws SSLPeerUnverifiedException, CertificateParsingException {
        var leaf = (X509Certificate) session.getPeerCertificates()[0];
        List<String> uris = uriSans(leaf);
        if (uris.isEmpty()) {
            throw new IllegalArgumentException("SVID exige exatamente uma URI SAN");
        }
        return new Presented(SpiffeId.parse(uris.get(0)), uris.size(), bundleTrustDomain,
                leaf.getNotBefore().toInstant(), leaf.getNotAfter().toInstant());
    }
    // </region>

    /** Lê o certificado de um par TLS e devolve só o SPIFFE ID, para o cliente conferir o servidor. */
    public static String uriOf(SSLSession session) throws SSLPeerUnverifiedException, CertificateParsingException {
        return uriSans((X509Certificate) session.getPeerCertificates()[0]).get(0);
    }

    private static List<String> uriSans(X509Certificate cert) throws CertificateParsingException {
        List<String> uris = new ArrayList<>();
        var sans = cert.getSubjectAlternativeNames();
        if (sans != null) {
            for (List<?> san : sans) {
                if ((Integer) san.get(0) == URI_SAN) {
                    uris.add((String) san.get(1));
                }
            }
        }
        return uris;
    }
}
