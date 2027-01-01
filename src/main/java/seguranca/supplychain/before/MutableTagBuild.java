package seguranca.supplychain.before;

import java.util.HashMap;
import java.util.Map;

/** Deploy por tag mutável: a tag aponta para o que estiver lá no momento do pull. */
public final class MutableTagBuild {

    private final Map<String, byte[]> registry = new HashMap<>();

    public void push(String tag, byte[] image) {
        registry.put(tag, image); // sobrescreve sem aviso
    }

    // <region before-deploy>
    /** VULNERÁVEL: nada prova que o conteúdo é o que foi construído e revisado. */
    public byte[] pull(String tag) {
        return registry.get(tag);
    }
    // </region>
}
