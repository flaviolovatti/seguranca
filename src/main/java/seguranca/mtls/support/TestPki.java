package seguranca.mtls.support;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * PKI de laboratório, montada com o {@code keytool} que acompanha o JDK. O JDK não tem API pública para
 * emitir certificado, então a demo chama a ferramenta num processo, num diretório temporário. Nada aqui serve
 * para produção: em produção quem emite e gira os certificados é o SPIRE, o mesh ou a CA da empresa.
 */
public final class TestPki {

    static final String PASS = "changeit";

    /** Uma CA: o keystore com a chave e o certificado em PEM, que vira o trust bundle. */
    public record Ca(String name, Path keystore, Path pem) {
    }

    /** Um workload: o keystore PKCS12 com a chave e a cadeia completa. */
    public record Workload(String alias, String spiffeId, Path keystore) {
    }

    private final Path dir;

    public TestPki(Path dir) {
        this.dir = dir;
    }

    public Ca newCa(String name) throws IOException, InterruptedException {
        Path ks = dir.resolve("ca-" + name + ".p12");
        Path pem = dir.resolve("ca-" + name + ".pem");
        keytool("-genkeypair", "-alias", "ca", "-keyalg", "EC", "-groupname", "secp256r1",
                "-dname", "CN=" + name, "-startdate", "2019/01/01 00:00:00", "-validity", "7000",
                "-ext", "bc:c", "-ext", "ku:c=keyCertSign,cRLSign",
                "-keystore", ks.toString(), "-storetype", "PKCS12", "-storepass", PASS, "-keypass", PASS);
        keytool("-exportcert", "-rfc", "-alias", "ca", "-keystore", ks.toString(), "-storepass", PASS,
                "-file", pem.toString());
        return new Ca(name, ks, pem);
    }

    /**
     * Emite o certificado de um workload com uma URI SAN SPIFFE. O keytool só trabalha em dias, então a validade
     * mínima é de 1 dia. {@code startDate} nulo significa "agora"; uma data antiga produz um certificado já vencido.
     */
    public Workload issue(Ca ca, String alias, String spiffeId, String eku, String startDate)
            throws IOException, InterruptedException {
        Path ks = dir.resolve(alias + ".p12");
        Path csr = dir.resolve(alias + ".csr");
        Path cert = dir.resolve(alias + ".pem");
        keytool("-genkeypair", "-alias", alias, "-keyalg", "EC", "-groupname", "secp256r1", "-dname", "CN=" + alias,
                "-validity", "1", "-keystore", ks.toString(), "-storetype", "PKCS12", "-storepass", PASS, "-keypass", PASS);
        keytool("-certreq", "-alias", alias, "-file", csr.toString(), "-keystore", ks.toString(), "-storepass", PASS);
        List<String> gencert = new ArrayList<>(List.of("-gencert", "-alias", "ca", "-infile", csr.toString(),
                "-outfile", cert.toString(), "-rfc", "-validity", "1",
                "-ext", "san=uri:" + spiffeId, "-ext", "eku=" + eku, "-ext", "ku:c=digitalSignature",
                "-keystore", ca.keystore().toString(), "-storepass", PASS));
        if (startDate != null) {
            gencert.addAll(List.of("-startdate", startDate));
        }
        keytool(gencert.toArray(String[]::new));
        // o keytool só aceita a resposta da CA se a própria CA estiver no keystore
        keytool("-importcert", "-noprompt", "-alias", "ca", "-file", ca.pem().toString(),
                "-keystore", ks.toString(), "-storepass", PASS);
        keytool("-importcert", "-noprompt", "-alias", alias, "-file", cert.toString(),
                "-keystore", ks.toString(), "-storepass", PASS);
        return new Workload(alias, spiffeId, ks);
    }

    private static void keytool(String... args) throws IOException, InterruptedException {
        List<String> cmd = new ArrayList<>();
        cmd.add(Path.of(System.getProperty("java.home"), "bin", "keytool").toString());
        cmd.addAll(List.of(args));
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        String out = new String(p.getInputStream().readAllBytes());
        if (!p.waitFor(60, TimeUnit.SECONDS) || p.exitValue() != 0) {
            throw new IOException("keytool falhou: " + String.join(" ", args) + "\n" + out);
        }
    }

    public static Path tempDir() throws IOException {
        return Files.createTempDirectory("mtls-demo-");
    }
}
