package seguranca.supplychain.after;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Gates de release: digest, proveniência e drift de dependências.
 * Assinatura do atestado fica fora desta demo; em produção ela é pré-requisito.
 */
public final class ArtifactVerifier {

    public record Provenance(String subjectSha256, String builderId, String sourceRepo, String sourceRef) {
    }

    public record Policy(Set<String> trustedBuilders, String expectedRepo, Set<String> allowedRefs) {
    }

    public record Component(String name, String version) {
    }

    private ArtifactVerifier() {
    }

    public static String sha256Hex(byte[] data) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    // <region after-verify>
    /** Lista de violações do artefato. Lista vazia significa que o gate passa. */
    public static List<String> verifyArtifact(byte[] artifact, Provenance p, Policy policy) {
        List<String> v = new ArrayList<>();
        if (!sha256Hex(artifact).equals(p.subjectSha256())) {
            v.add("digest do artefato não confere com o subject do atestado");
        }
        if (!policy.trustedBuilders().contains(p.builderId())) {
            v.add("builder não confiável: " + p.builderId());
        }
        if (!policy.expectedRepo().equals(p.sourceRepo())) {
            v.add("repositório de origem inesperado: " + p.sourceRepo());
        }
        if (!policy.allowedRefs().contains(p.sourceRef())) {
            v.add("ref não permitida para release: " + p.sourceRef());
        }
        return v;
    }
    // </region>

    // <region after-deps>
    /** Cada componente do SBOM precisa estar no lockfile, na versão travada. */
    public static List<String> checkDependencies(List<Component> sbom, Map<String, String> lockfile) {
        List<String> v = new ArrayList<>();
        for (Component c : sbom) {
            String locked = lockfile.get(c.name());
            if (locked == null) {
                v.add("dependência fora do lockfile: " + c.name());
            } else if (!locked.equals(c.version())) {
                v.add("drift de versão em " + c.name() + ": " + c.version() + " (travado: " + locked + ")");
            }
        }
        return v;
    }
    // </region>
}
