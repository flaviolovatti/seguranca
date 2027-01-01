package seguranca.supplychain;

import seguranca.common.Checks;
import seguranca.common.Console;
import seguranca.supplychain.after.ArtifactVerifier;
import seguranca.supplychain.after.ArtifactVerifier.Component;
import seguranca.supplychain.after.ArtifactVerifier.Policy;
import seguranca.supplychain.after.ArtifactVerifier.Provenance;
import seguranca.supplychain.before.MutableTagBuild;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** 06 · Cadeia de suprimentos: digest, proveniência (SLSA) e SBOM contra lockfile. */
public final class SupplyChainDemo {

    private static final byte[] ARTIFACT = "app-1.2.0.jar-conteudo".getBytes(StandardCharsets.UTF_8);
    private static final String BUILDER = "https://github.com/actions/runner-trusted";
    private static final String REPO = "github.com/flaviolovatti/app";

    private SupplyChainDemo() {
    }

    public static void main(String[] args) {
        mutableTagPassesSilently();
        knownDigestVector();
        legitimateArtifactPasses();
        tamperedArtifactIsBlocked();
        untrustedBuilderIsBlocked();
        wrongRepositoryIsBlocked();
        branchRefIsNotARelease();
        dependencyOutsideLockfile();
        versionDrift();
        Console.title("Concluído: todas as conferências passaram");
    }

    static void mutableTagPassesSilently() {
        Console.title("Cenário 1 — Antes: tag mutável. A imagem trocada passa sem aviso");
        var registry = new MutableTagBuild();
        registry.push("app:1.2.0", ARTIFACT);
        registry.push("app:1.2.0", "app-1.2.0.jar-conteudo-com-backdoor".getBytes(StandardCharsets.UTF_8));
        byte[] pulled = registry.pull("app:1.2.0");
        Console.say("deploy de app:1.2.0 → imagem trocada aceita sem checagem");
        Checks.that(!java.util.Arrays.equals(ARTIFACT, pulled), "a tag foi trocada e o deploy não percebeu");
    }

    static void knownDigestVector() {
        Console.title("Cenário 2 — SHA-256 de vetor conhecido");
        String digest = ArtifactVerifier.sha256Hex("abc".getBytes(StandardCharsets.UTF_8));
        Console.say("sha256(\"abc\") = %s", digest);
        Checks.equal("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", digest,
                "vetor de teste do FIPS 180-2");
    }

    static void legitimateArtifactPasses() {
        Console.title("Cenário 3 — Artefato legítimo passa no gate");
        List<String> v = ArtifactVerifier.verifyArtifact(ARTIFACT, provenance(ARTIFACT, BUILDER, REPO, "refs/tags/v1.2.0"), policy());
        Console.say("violações: %d", v.size());
        Checks.that(v.isEmpty(), "o artefato legítimo não deve gerar violação");
    }

    static void tamperedArtifactIsBlocked() {
        Console.title("Cenário 4 — Artefato adulterado é bloqueado pelo digest");
        byte[] tampered = "app-1.2.0.jar-conteudo-com-backdoor".getBytes(StandardCharsets.UTF_8);
        List<String> v = ArtifactVerifier.verifyArtifact(tampered, provenance(ARTIFACT, BUILDER, REPO, "refs/tags/v1.2.0"), policy());
        v.forEach(s -> Console.say("bloqueado: %s", s));
        Checks.that(v.stream().anyMatch(s -> s.contains("digest")), "o digest deve barrar a troca");
    }

    static void untrustedBuilderIsBlocked() {
        Console.title("Cenário 5 — Build feito fora do builder confiável");
        List<String> v = ArtifactVerifier.verifyArtifact(ARTIFACT,
                provenance(ARTIFACT, "laptop-do-dev", REPO, "refs/tags/v1.2.0"), policy());
        v.forEach(s -> Console.say("bloqueado: %s", s));
        Checks.that(v.stream().anyMatch(s -> s.contains("builder não confiável")), "builder deve ser barrado");
    }

    static void wrongRepositoryIsBlocked() {
        Console.title("Cenário 6 — Proveniência de outro repositório");
        List<String> v = ArtifactVerifier.verifyArtifact(ARTIFACT,
                provenance(ARTIFACT, BUILDER, "github.com/atacante/app", "refs/tags/v1.2.0"), policy());
        v.forEach(s -> Console.say("bloqueado: %s", s));
        Checks.that(v.stream().anyMatch(s -> s.contains("repositório")), "repositório errado deve ser barrado");
    }

    static void branchRefIsNotARelease() {
        Console.title("Cenário 7 — Branch de feature não é release");
        List<String> v = ArtifactVerifier.verifyArtifact(ARTIFACT,
                provenance(ARTIFACT, BUILDER, REPO, "refs/heads/feature-x"), policy());
        v.forEach(s -> Console.say("bloqueado: %s", s));
        Checks.that(v.stream().anyMatch(s -> s.contains("ref não permitida")), "branch não é release válida");
    }

    static void dependencyOutsideLockfile() {
        Console.title("Cenário 8 — SBOM com dependência fora do lockfile (typosquatting)");
        var sbom = List.of(new Component("left-pad-typo", "1.0.0"));
        var lock = Map.of("left-pad", "1.3.0");
        List<String> v = ArtifactVerifier.checkDependencies(sbom, lock);
        v.forEach(s -> Console.say("bloqueado: %s", s));
        Checks.that(v.stream().anyMatch(s -> s.contains("fora do lockfile")), "dependência fora do lock deve barrar");
    }

    static void versionDrift() {
        Console.title("Cenário 9 — Drift: a versão no build difere da travada");
        var sbom = List.of(new Component("json-lib", "2.0.0"));
        var lock = Map.of("json-lib", "1.9.4");
        List<String> v = ArtifactVerifier.checkDependencies(sbom, lock);
        v.forEach(s -> Console.say("bloqueado: %s", s));
        Checks.that(v.stream().anyMatch(s -> s.contains("drift")), "drift deve barrar");
    }

    private static Provenance provenance(byte[] artifact, String builder, String repo, String ref) {
        return new Provenance(ArtifactVerifier.sha256Hex(artifact), builder, repo, ref);
    }

    private static Policy policy() {
        return new Policy(Set.of(BUILDER), REPO, Set.of("refs/tags/v1.2.0"));
    }
}
