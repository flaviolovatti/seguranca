package seguranca;

import seguranca.auth.AuthDemo;
import seguranca.authorization.AuthorizationDemo;
import seguranca.bola.BolaDemo;
import seguranca.envelope.EnvelopeDemo;
import seguranca.jwks.JwksDemo;
import seguranca.mtls.MtlsDemo;
import seguranca.pkce.PkceDemo;
import seguranca.supplychain.SupplyChainDemo;
import seguranca.tokens.TokensDemo;

import java.util.Arrays;
import java.util.List;
import java.util.Optional;

/**
 * Ponto de entrada único para todos os exemplos, na ordem de estudo.
 *
 * <pre>
 *   Launcher            lista os exemplos
 *   Launcher 3          roda o exemplo pelo número
 *   Launcher pkce       roda o exemplo pelo id
 * </pre>
 *
 * Os exemplos estão em três níveis, e cada nível usa o que o anterior construiu:
 * 1 a identidade do usuário, 2 identidade e permissão entre serviços, 3 proteger o sistema.
 * Cada exemplo traz as alternativas lado a lado num pacote só, e cada demo tem o seu próprio {@code main}
 * e pode ser rodada direto pela IDE.
 * Para adicionar um exemplo novo: crie o pacote com a classe {@code XxxDemo} e registre uma linha em {@link #EXAMPLES}.
 */
public final class Launcher {

    @FunctionalInterface
    interface Demo {
        void run(String[] args) throws Exception;
    }

    record Example(String number, String id, String title, String doc, Demo demo) {
    }

    static final List<Example> EXAMPLES = List.of(
            // Nível 1 · A identidade do usuário
            new Example("01", "pkce", "OAuth 2.1 com PKCE", "nivel-1/01-oauth-pkce.html", PkceDemo::main),
            new Example("02", "tokens", "OIDC e ciclo de vida de tokens", "nivel-1/02-oidc-tokens.html", TokensDemo::main),
            new Example("03", "jwks", "JWT assimétrico com JWKS", "nivel-1/03-jwt-jwks.html", JwksDemo::main),
            new Example("04", "auth", "Autenticação: sessão × JWT", "nivel-1/04-session-vs-jwt.html", AuthDemo::main),
            // Nível 2 · Identidade e permissão entre serviços
            new Example("05", "mtls", "mTLS e zero trust", "nivel-2/05-mtls-zero-trust.html", MtlsDemo::main),
            new Example("06", "authorization", "Autorização: RBAC × ABAC × ReBAC (Zanzibar)", "nivel-2/06-authorization-zanzibar.html", AuthorizationDemo::main),
            // Nível 3 · Proteger o sistema
            new Example("07", "envelope", "Segredos e chaves: envelope encryption", "nivel-3/07-envelope-encryption.html", EnvelopeDemo::main),
            new Example("08", "bola", "STRIDE e OWASP API Top 10", "nivel-3/08-stride-owasp-api.html", BolaDemo::main),
            new Example("09", "supplychain", "Cadeia de suprimentos: SBOM e SLSA", "nivel-3/09-supply-chain.html", SupplyChainDemo::main)
    );

    private Launcher() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 0) {
            printList();
            return;
        }
        Optional<Example> found = find(args[0]);
        if (found.isEmpty()) {
            System.out.println("Exemplo não encontrado: " + args[0]);
            printList();
            System.exit(1);
        }
        Example e = found.get();
        System.out.printf("▶ %s %s  (página: docs/%s)%n", e.number(), e.title(), e.doc());
        e.demo().run(Arrays.copyOfRange(args, 1, args.length));
    }

    static Optional<Example> find(String key) {
        String k = key.toLowerCase();
        return EXAMPLES.stream()
                .filter(e -> e.number().equals(k) || e.id().equals(k) || String.valueOf(Integer.parseInt(e.number())).equals(k))
                .findFirst();
    }

    private static void printList() {
        System.out.println("Uso: Launcher <número|id>\n");
        for (Example e : EXAMPLES) {
            System.out.printf("  %s  %-20s %s%n", e.number(), e.id(), e.title());
        }
    }
}
