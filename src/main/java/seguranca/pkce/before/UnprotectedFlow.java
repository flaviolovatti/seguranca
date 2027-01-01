package seguranca.pkce.before;

import java.util.HashMap;
import java.util.Map;

/** Authorization code flow sem PKCE: quem tiver o code na URL de redirect troca por tokens. */
public final class UnprotectedFlow {

    private final Map<String, String> codes = new HashMap<>(); // code -> clientId
    private int counter;

    public String authorize(String clientId) {
        String code = "code-" + (++counter);
        codes.put(code, clientId);
        return code;
    }

    // <region before-exchange>
    /** VULNERÁVEL: o code é o único segredo da troca. Quem o interceptar obtém o token. */
    public boolean exchange(String code, String clientId) {
        return codes.remove(code) != null;
    }
    // </region>
}
