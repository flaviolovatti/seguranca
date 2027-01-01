package seguranca.bola.ssrf;

/** "Importar de URL": o servidor busca o endereço que o cliente informou. */
public interface Importer {

    String importFrom(String url);
}
