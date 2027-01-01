package seguranca.mtls.support;

import seguranca.mtls.after.PeerIdentity;
import seguranca.mtls.after.SpiffeId;
import seguranca.mtls.after.WorkloadCertificatePolicy;
import seguranca.mtls.before.HeaderIdentity;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

/**
 * Servidor do "ledger" em loopback, com porta efêmera, que atende uma conexão por vez.
 * Cada conexão deixa um {@link Event} na fila, para a demo ver o lado do servidor sem depender de tempo.
 */
public final class LedgerServer implements AutoCloseable {

    /** Como o servidor descobre quem chama. */
    public enum Mode { HEADER, MTLS }

    /** O que o servidor viu: handshake concluído ou não, o chamador que ele considerou e a resposta. */
    public record Event(boolean handshakeOk, String protocol, String caller, int status, String failure) {
    }

    private final SSLServerSocket socket;
    private final Mode mode;
    private final WorkloadCertificatePolicy policy;
    private final String trustDomain;
    private final BlockingQueue<Event> events = new LinkedBlockingQueue<>();
    private final Thread acceptLoop;

    public LedgerServer(SSLContext ctx, Mode mode, WorkloadCertificatePolicy policy, String trustDomain)
            throws IOException {
        this.mode = mode;
        this.policy = policy;
        this.trustDomain = trustDomain;
        // <region after-server-config>
        this.socket = (SSLServerSocket) ctx.getServerSocketFactory()
                .createServerSocket(0, 8, InetAddress.getLoopbackAddress());
        this.socket.setEnabledProtocols(new String[]{"TLSv1.3"});
        if (mode == Mode.MTLS) {
            this.socket.setNeedClientAuth(true); // sem certificado de cliente, o handshake falha
        }
        // </region>
        this.acceptLoop = Thread.ofPlatform().daemon().name("ledger-accept").start(this::serve);
    }

    public int port() {
        return socket.getLocalPort();
    }

    /** Espera o evento da última conexão. A demo chama uma vez por requisição do cliente. */
    public Event nextEvent() throws InterruptedException {
        Event e = events.poll(10, TimeUnit.SECONDS);
        if (e == null) {
            throw new IllegalStateException("o servidor não registrou a conexão");
        }
        return e;
    }

    private void serve() {
        while (!socket.isClosed()) {
            try (SSLSocket s = (SSLSocket) socket.accept()) {
                s.setSoTimeout(5000);
                events.add(handle(s));
            } catch (IOException e) {
                if (!socket.isClosed()) {
                    events.add(new Event(false, "-", "-", 0, e.getClass().getSimpleName()));
                }
            }
        }
    }

    private Event handle(SSLSocket s) {
        try {
            s.startHandshake();
        } catch (IOException e) {
            return new Event(false, "-", "-", 0, e.getClass().getSimpleName());
        }
        try {
            var in = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8));
            var out = new PrintWriter(s.getOutputStream(), true, StandardCharsets.UTF_8);
            String operation = in.readLine();
            String headerLine = in.readLine();
            SpiffeId caller;
            if (mode == Mode.HEADER) {
                caller = HeaderIdentity.fromHeader(headerLine);
            } else {
                // <region after-server-decision>
                var presented = PeerIdentity.fromSession(s.getSession(), trustDomain); // o cabeçalho é ignorado
                policy.verify(presented, Instant.now());
                caller = presented.id();
                // </region>
            }
            int status = policy.isAllowed(caller, operation) ? 200 : 403;
            out.println(status);
            return new Event(true, s.getSession().getProtocol(), caller.uri(), status, "-");
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            return new Event(true, s.getSession().getProtocol(), "-", 403, e.getClass().getSimpleName());
        }
    }

    @Override
    public void close() throws IOException {
        socket.close();
    }
}
