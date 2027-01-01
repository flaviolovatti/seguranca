package seguranca.bola.bopla;

import seguranca.bola.Role;

import java.util.LinkedHashMap;
import java.util.Map;

/** Conta de usuário, com campos que o cliente pode mudar (nome, e-mail) e campos que só o servidor deveria tocar. */
public record Account(String id, String name, String email, Role role, int riskScore, String passwordHash) {

    /** Como um framework de JSON faz o bind: cada chave do corpo vira o campo de mesmo nome; chave desconhecida é ignorada. */
    public Account bind(Map<String, Object> body) {
        String name = this.name;
        String email = this.email;
        Role role = this.role;
        int riskScore = this.riskScore;
        String passwordHash = this.passwordHash;
        for (var e : body.entrySet()) {
            switch (e.getKey()) {
                case "name" -> name = (String) e.getValue();
                case "email" -> email = (String) e.getValue();
                case "role" -> role = Role.valueOf(((String) e.getValue()).toUpperCase(java.util.Locale.ROOT));
                case "riskScore" -> riskScore = ((Number) e.getValue()).intValue();
                case "passwordHash" -> passwordHash = (String) e.getValue();
                default -> { /* desconhecida: ignorada */ }
            }
        }
        return new Account(id, name, email, role, riskScore, passwordHash);
    }

    /** O objeto inteiro, na ordem dos campos. */
    public Map<String, Object> toMap() {
        var m = new LinkedHashMap<String, Object>();
        m.put("id", id);
        m.put("name", name);
        m.put("email", email);
        m.put("role", role.name().toLowerCase(java.util.Locale.ROOT));
        m.put("riskScore", riskScore);
        m.put("passwordHash", passwordHash);
        return m;
    }
}
