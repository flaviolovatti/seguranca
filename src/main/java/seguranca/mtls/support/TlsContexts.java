package seguranca.mtls.support;

import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;

/** Monta os {@link SSLContext} da demo: quem apresenta um certificado e em quais CAs confia. */
public final class TlsContexts {

    private TlsContexts() {
    }

    /** {@code identity} nulo cria um contexto sem certificado de cliente. */
    public static SSLContext create(Path identity, Path trustedCa) throws IOException, GeneralSecurityException {
        KeyManager[] keys = null;
        if (identity != null) {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (InputStream in = Files.newInputStream(identity)) {
                ks.load(in, TestPki.PASS.toCharArray());
            }
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(ks, TestPki.PASS.toCharArray());
            keys = kmf.getKeyManagers();
        }
        // o trust bundle tem só a CA do trust domain: um certificado de outra CA não fecha a cadeia
        KeyStore trust = KeyStore.getInstance("PKCS12");
        trust.load(null, null);
        try (InputStream in = Files.newInputStream(trustedCa)) {
            Certificate ca = CertificateFactory.getInstance("X.509").generateCertificate(in);
            trust.setCertificateEntry("ca", ca);
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trust);
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(keys, tmf.getTrustManagers(), null);
        return ctx;
    }
}
