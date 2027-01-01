package seguranca.mtls.support;

import seguranca.mtls.after.PeerIdentity;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;

/** Cliente da demo: abre a conexão, envia a operação e o cabeçalho, e confere quem é o servidor. */
public final class TlsClient {

    /** {@code status} é 0 quando a conexão caiu antes de haver resposta da aplicação. */
    public record Reply(int status, String serverIdentity, String failure) {
    }

    private TlsClient() {
    }

    public static Reply call(SSLContext ctx, int port, String operation, String claimedHeader) {
        try (SSLSocket s = (SSLSocket) ctx.getSocketFactory().createSocket(InetAddress.getLoopbackAddress(), port)) {
            s.setSoTimeout(5000);
            s.setEnabledProtocols(new String[]{"TLSv1.3"});
            s.startHandshake();
            // o cliente também autentica o par: em TLS 1.3 o erro do certificado do cliente só chega na primeira leitura
            String server = PeerIdentity.uriOf(s.getSession());
            var out = new PrintWriter(s.getOutputStream(), true, StandardCharsets.UTF_8);
            out.println(operation);
            out.println(claimedHeader);
            var in = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8));
            String line = in.readLine();
            if (line == null) {
                return new Reply(0, server, "conexão encerrada pelo servidor");
            }
            return new Reply(Integer.parseInt(line.trim()), server, "-");
        } catch (IOException | java.security.cert.CertificateParsingException e) {
            return new Reply(0, "-", e.getClass().getSimpleName());
        }
    }
}
