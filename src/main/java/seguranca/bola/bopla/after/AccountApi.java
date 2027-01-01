package seguranca.bola.bopla.after;

import seguranca.bola.Role;
import seguranca.bola.bopla.Account;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/** A mesma API, com lista de campos graváveis e legíveis por função. O que não está na lista não passa. */
public final class AccountApi {

    /** Resultado do PATCH: a conta nova, ou os campos que o chamador não pode gravar. */
    public record PatchResult(int status, Account account, Set<String> rejected) {
    }

    // <region after-bopla-policy>
    private static final Map<Role, Set<String>> WRITABLE = Map.of(
            Role.USER, Set.of("name", "email"),
            Role.ADMIN, Set.of("name", "email", "role"));

    private static final Map<Role, Set<String>> READABLE = Map.of(
            Role.USER, Set.of("id", "name", "email", "role"),
            Role.ADMIN, Set.of("id", "name", "email", "role", "riskScore"));
    // </region>

    // <region after-bopla-patch>
    /** Tudo ou nada: se o corpo traz um campo fora da lista, a requisição inteira é recusada com 400. */
    public PatchResult patch(Role caller, Account current, Map<String, Object> body) {
        var rejected = new TreeSet<String>(body.keySet());
        rejected.removeAll(WRITABLE.get(caller));
        if (!rejected.isEmpty()) {
            return new PatchResult(400, current, rejected);
        }
        return new PatchResult(200, current.bind(body), Set.of());
    }
    // </region>

    // <region after-bopla-read>
    /** A resposta é montada campo a campo a partir da lista, não filtrada do objeto inteiro. */
    public Map<String, Object> read(Role caller, Account account) {
        var all = account.toMap();
        var out = new LinkedHashMap<String, Object>();
        for (var field : all.keySet()) {
            if (READABLE.get(caller).contains(field)) {
                out.put(field, all.get(field));
            }
        }
        return out;
    }
    // </region>
}
