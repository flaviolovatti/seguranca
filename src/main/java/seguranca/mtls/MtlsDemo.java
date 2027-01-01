package seguranca.mtls;

import seguranca.common.Checks;
import seguranca.common.Console;
import seguranca.mtls.after.SpiffeId;
import seguranca.mtls.after.WorkloadCertificatePolicy;
import seguranca.mtls.after.WorkloadCertificatePolicy.Presented;
import seguranca.mtls.before.HeaderIdentity;
import seguranca.mtls.before.IpAllowList;
import seguranca.mtls.support.LedgerServer;
import seguranca.mtls.support.LedgerServer.Event;
import seguranca.mtls.support.LedgerServer.Mode;
import seguranca.mtls.support.TestPki;
import seguranca.mtls.support.TestPki.Ca;
import seguranca.mtls.support.TestPki.Workload;
import seguranca.mtls.support.TlsClient;
import seguranca.mtls.support.TlsClient.Reply;
import seguranca.mtls.support.TlsContexts;

import javax.net.ssl.SSLContext;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.Comparator;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.stream.Stream;

/** 03 · mTLS e zero trust: identidade do workload no certificado, não na rede. */
public final class MtlsDemo {

    private static final Instant NOW = Instant.parse("2026-01-01T12:00:00Z");
    private static final SpiffeId PAYMENTS = SpiffeId.parse("spiffe://example.org/ns/prod/sa/payments");

    private MtlsDemo() {
    }

    public static void main(String[] args) throws Exception {
        networkTrustIsSpoofable();
        spiffeIdParsing();
        svidChecks();
        authorizationPerOperation();
        realHandshake();
        Console.title("Concluído: todas as conferências passaram");
    }

    static void networkTrustIsSpoofable() {
        Console.title("Cenário 1 — Antes: confiança pela rede. Um pod comprometido passa");
        var before = new IpAllowList("10.");
        boolean compromised = before.allows("10.0.7.31");
        Console.say("pod comprometido na rede interna (10.0.7.31) → %s", compromised);
        Checks.that(compromised, "confiança por IP aceita qualquer origem interna");
    }

    static void spiffeIdParsing() {
        Console.title("Cenário 2 — SPIFFE ID: esquema, trust domain e path");
        var id = SpiffeId.parse("spiffe://Example.ORG/ns/prod/sa/payments");
        Console.say("entrada  = spiffe://Example.ORG/ns/prod/sa/payments");
        Console.say("trust domain normalizado = %s", id.trustDomain());
        Console.say("path                     = %s", id.path());
        Checks.equal("example.org", id.trustDomain(), "trust domain em minúsculas");
        Checks.equal("/ns/prod/sa/payments", id.path(), "path preservado");
        expectRejection("trust domain sem path (spiffe://example.org)",
                () -> SpiffeId.parse("spiffe://example.org"));
        expectRejection("path raiz (spiffe://example.org/)",
                () -> SpiffeId.parse("spiffe://example.org/"));
        expectRejection("esquema https://", () -> SpiffeId.parse("https://example.org/x"));
    }

    static void svidChecks() {
        Console.title("Cenário 3 — Validação do SVID depois da cadeia TLS");
        var policy = policy();
        policy.verify(svid(1, "example.org", Duration.ofMinutes(30)), NOW);
        Console.say("SVID válido (1 URI SAN, 30 min, mesmo trust domain) → aceito");

        expectRejection("duas URI SANs", () -> policy.verify(svid(2, "example.org", Duration.ofMinutes(30)), NOW));
        expectRejection("emissor de outro domínio",
                () -> policy.verify(svid(1, "attacker.org", Duration.ofMinutes(30)), NOW));
        expectRejection("vida útil de 24 h (limite 1 h)",
                () -> policy.verify(svid(1, "example.org", Duration.ofHours(24)), NOW));
        var expired = new Presented(PAYMENTS, 1, "example.org", NOW.minusSeconds(7200), NOW.minusSeconds(3600));
        expectRejection("certificado expirado", () -> policy.verify(expired, NOW));
    }

    static void authorizationPerOperation() {
        Console.title("Cenário 4 — Autenticado não é autorizado: permissão por operação");
        var policy = policy();
        var web = SpiffeId.parse("spiffe://example.org/ns/prod/sa/web");
        Console.say("payments → ledger.write   : %s", policy.isAllowed(PAYMENTS, "ledger.write"));
        Console.say("payments → ledger.delete  : %s", policy.isAllowed(PAYMENTS, "ledger.delete"));
        Console.say("web      → ledger.write   : %s", policy.isAllowed(web, "ledger.write"));
        Checks.that(policy.isAllowed(PAYMENTS, "ledger.write"), "payments pode escrever no ledger");
        Checks.that(!policy.isAllowed(PAYMENTS, "ledger.delete"), "operação não listada é negada");
        Checks.that(!policy.isAllowed(web, "ledger.write"), "outro workload é negado");
    }

    // ---- Cenários 5 a 7: handshake TLS 1.3 de verdade, em loopback, com certificados emitidos na hora

    private static final String LEDGER = "spiffe://example.org/ns/prod/sa/ledger";
    private static final String FORGED_PAYMENTS = HeaderIdentity.HEADER + PAYMENTS.uri();

    /** Os certificados do laboratório: uma CA do trust domain, outra CA que não é de confiança, e cinco workloads. */
    private record Lab(Ca ca, Workload ledger, Workload payments, Workload web, Workload outsider, Workload expired) {
    }

    static void realHandshake() throws Exception {
        Path dir = TestPki.tempDir();
        try {
            var lab = buildLab(dir);
            headerIdentity(lab);
            handshakeDecides(lab);
            headerCannotChangeTheCaller(lab);
        } finally {
            try (Stream<Path> files = Files.walk(dir)) {
                files.sorted(Comparator.reverseOrder()).forEach(f -> f.toFile().delete());
            }
        }
    }

    private static Lab buildLab(Path dir) throws Exception {
        var pki = new TestPki(dir);
        Ca ca = pki.newCa("example.org");
        Ca other = pki.newCa("attacker.org");
        // cada emissão são cinco chamadas ao keytool; as cinco cadeias rodam em paralelo
        var ledger = CompletableFuture.supplyAsync(() -> issue(pki, ca, "ledger", LEDGER, "serverAuth", null));
        var payments = CompletableFuture.supplyAsync(() -> issue(pki, ca, "payments", PAYMENTS.uri(), "clientAuth", null));
        var web = CompletableFuture.supplyAsync(() -> issue(pki, ca, "web", "spiffe://example.org/ns/prod/sa/web", "clientAuth", null));
        // mesmo SPIFFE ID do payments, mas emitido por uma CA que o trust bundle não contém
        var outsider = CompletableFuture.supplyAsync(() -> issue(pki, other, "outsider", PAYMENTS.uri(), "clientAuth", null));
        // emitido pela CA certa, com a validade de 1 dia que terminou em 2020
        var expired = CompletableFuture.supplyAsync(() -> issue(pki, ca, "expired", PAYMENTS.uri(), "clientAuth", "2020/01/01 00:00:00"));
        return new Lab(ca, ledger.join(), payments.join(), web.join(), outsider.join(), expired.join());
    }

    private static SSLContext serverContext(Lab lab) throws Exception {
        return TlsContexts.create(lab.ledger().keystore(), lab.ca().pem());
    }

    private static Workload issue(TestPki pki, Ca ca, String alias, String spiffe, String eku, String start) {
        try {
            return pki.issue(ca, alias, spiffe, eku, start);
        } catch (IOException | InterruptedException e) {
            throw new CompletionException(e);
        }
    }

    static void headerIdentity(Lab lab) throws Exception {
        Console.title("Cenário 5 — Antes: TLS só do servidor, a identidade vem de um cabeçalho");
        try (var ledger = new LedgerServer(serverContext(lab), Mode.HEADER, realPolicy(), "example.org")) {
            var anonymous = TlsContexts.create(null, lab.ca().pem());
            Reply reply = TlsClient.call(anonymous, ledger.port(), "ledger.write", FORGED_PAYMENTS);
            Event seen = ledger.nextEvent();
            Console.say("cliente sem certificado, cabeçalho \"payments\" → %d", reply.status());
            Console.say("o servidor considerou o chamador = %s (texto que o cliente escreveu)", seen.caller());
            Checks.equal(200, reply.status(), "o cabeçalho sozinho convence o servidor");
            Checks.equal(PAYMENTS.uri(), seen.caller(), "a identidade veio do cabeçalho");
        }
    }

    static void handshakeDecides(Lab lab) throws Exception {
        Console.title("Cenário 6 — O handshake decide quem é o par");
        try (var ledger = new LedgerServer(serverContext(lab), Mode.MTLS, realPolicy(), "example.org")) {
            Console.say("servidor: TLS 1.3, certificado de cliente obrigatório, trust bundle só com a CA de example.org");

            refused(ledger, "sem certificado de cliente",
                    TlsContexts.create(null, lab.ca().pem()));
            refused(ledger, "certificado de outra CA, mesmo SPIFFE ID do payments",
                    TlsContexts.create(lab.outsider().keystore(), lab.ca().pem()));
            refused(ledger, "certificado vencido em 2020, mesma CA",
                    TlsContexts.create(lab.expired().keystore(), lab.ca().pem()));

            var valid = TlsContexts.create(lab.payments().keystore(), lab.ca().pem());
            Reply write = TlsClient.call(valid, ledger.port(), "ledger.write", FORGED_PAYMENTS);
            Event seenWrite = ledger.nextEvent();
            Reply delete = TlsClient.call(valid, ledger.port(), "ledger.delete", FORGED_PAYMENTS);
            Event seenDelete = ledger.nextEvent();
            Console.say("certificado válido do payments → handshake em %s; o servidor leu %s do certificado",
                    seenWrite.protocol(), seenWrite.caller());
            Console.say("  ledger.write  → %d", write.status());
            Console.say("  ledger.delete → %d (autenticado, sem permissão)", delete.status());
            Console.say("o cliente também conferiu o servidor: %s", write.serverIdentity());
            Checks.equal("TLSv1.3", seenWrite.protocol(), "o protocolo negociado é TLS 1.3");
            Checks.equal(PAYMENTS.uri(), seenWrite.caller(), "o servidor leu o SPIFFE ID do certificado do par");
            Checks.equal(200, write.status(), "payments pode escrever");
            Checks.equal(403, delete.status(), "payments não pode apagar");
            Checks.equal(seenDelete.caller(), seenWrite.caller(), "a mesma identidade nas duas operações");
            Checks.equal(LEDGER, write.serverIdentity(), "o cliente conferiu o SPIFFE ID do servidor");
        }
    }

    private static void refused(LedgerServer ledger, String what, SSLContext client) throws Exception {
        Reply reply = TlsClient.call(client, ledger.port(), "ledger.write", FORGED_PAYMENTS);
        Event seen = ledger.nextEvent();
        Console.say("%s → handshake recusado; a aplicação não viu a requisição", what);
        Checks.that(!seen.handshakeOk(), "o servidor recusa no handshake: " + what);
        Checks.equal(0, reply.status(), "o cliente não recebe resposta da aplicação: " + what);
    }

    static void headerCannotChangeTheCaller(Lab lab) throws Exception {
        Console.title("Cenário 7 — Um cabeçalho forjado não muda o chamador");
        try (var ledger = new LedgerServer(serverContext(lab), Mode.MTLS, realPolicy(), "example.org")) {
            var web = TlsContexts.create(lab.web().keystore(), lab.ca().pem());
            Reply forged = TlsClient.call(web, ledger.port(), "ledger.write", FORGED_PAYMENTS);
            Event seenForged = ledger.nextEvent();
            var payments = TlsContexts.create(lab.payments().keystore(), lab.ca().pem());
            Reply denied = TlsClient.call(payments, ledger.port(), "ledger.write", HeaderIdentity.HEADER + "spiffe://example.org/ns/prod/sa/web");
            Event seenDenied = ledger.nextEvent();
            Console.say("certificado do web, cabeçalho \"payments\" → %d; chamador = %s", forged.status(), seenForged.caller());
            Console.say("certificado do payments, cabeçalho \"web\"  → %d; chamador = %s", denied.status(), seenDenied.caller());
            Checks.equal(403, forged.status(), "forjar o cabeçalho do payments não dá a permissão do payments");
            Checks.equal("spiffe://example.org/ns/prod/sa/web", seenForged.caller(), "vale o certificado, não o cabeçalho");
            Checks.equal(200, denied.status(), "o cabeçalho também não tira a permissão de quem tem o certificado certo");
            Checks.equal(PAYMENTS.uri(), seenDenied.caller(), "vale o certificado, nos dois sentidos");
        }
    }

    private static WorkloadCertificatePolicy policy() {
        return new WorkloadCertificatePolicy("example.org", Duration.ofHours(1),
                Map.of(PAYMENTS.uri(), Set.of("ledger.write")));
    }

    /** O keytool só emite em dias, então no handshake real o limite de vida útil é de 1 dia (nos cenários 1 a 4 é 1 h). */
    private static WorkloadCertificatePolicy realPolicy() {
        return new WorkloadCertificatePolicy("example.org", Duration.ofDays(1),
                Map.of(PAYMENTS.uri(), Set.of("ledger.write")));
    }

    private static Presented svid(int sans, String issuer, Duration life) {
        return new Presented(PAYMENTS, sans, issuer, NOW.minusSeconds(60), NOW.minusSeconds(60).plus(life));
    }

    private static void expectRejection(String what, Runnable action) {
        try {
            action.run();
            Checks.that(false, "deveria rejeitar: " + what);
        } catch (IllegalArgumentException e) {
            Console.say("%s → rejeitado: %s", what, e.getMessage());
        }
    }
}
