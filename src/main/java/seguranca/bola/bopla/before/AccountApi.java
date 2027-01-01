package seguranca.bola.bopla.before;

import seguranca.bola.bopla.Account;

import java.util.Map;

/** PATCH e GET de uma conta como costumam nascer: o objeto inteiro entra e o objeto inteiro sai. */
public final class AccountApi {

    // <region before-bopla-patch>
    /** VULNERÁVEL (API3:2023 BOPLA, mass assignment): qualquer chave do corpo vira campo da conta. */
    public Account patch(Account current, Map<String, Object> body) {
        return current.bind(body);
    }
    // </region>

    // <region before-bopla-read>
    /** VULNERÁVEL (API3:2023 BOPLA, exposição excessiva): a resposta leva todos os campos do objeto. */
    public Map<String, Object> read(Account account) {
        return account.toMap();
    }
    // </region>
}
