package seguranca.envelope.before;

import java.util.ArrayList;
import java.util.List;

/**
 * Uma chave para tudo. Girar a chave exige reprocessar cada registro,
 * porque a chave está embutida no próprio dado.
 */
public final class SingleKeyStore {

    private int key = 1;
    private final List<String> rows = new ArrayList<>();

    public void insert(String plaintext) {
        rows.add(encrypt(plaintext, key));
    }

    // <region before-rotate>
    /** Girar a chave significa decifrar e cifrar de novo cada linha. Quanto mais dado, mais caro. */
    public int rotate() {
        int touched = 0;
        for (int i = 0; i < rows.size(); i++) {
            String plain = decrypt(rows.get(i), key);
            rows.set(i, encrypt(plain, key + 1));
            touched++;
        }
        key++;
        return touched;
    }
    // </region>

    public int size() {
        return rows.size();
    }

    private static String encrypt(String plain, int k) {
        return "k" + k + ":" + plain; // simulação: o que importa é o custo, não o algoritmo
    }

    private static String decrypt(String stored, int k) {
        return stored.substring(("k" + k + ":").length());
    }
}
