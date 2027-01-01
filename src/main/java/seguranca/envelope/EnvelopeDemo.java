package seguranca.envelope;

import seguranca.common.Checks;
import seguranca.common.Console;
import seguranca.envelope.after.EnvelopeCipher;
import seguranca.envelope.before.SingleKeyStore;

import javax.crypto.AEADBadTagException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** 04 · Segredos e chaves: envelope encryption, rotação de KEK e rewrap sem re-cifrar o dado. */
public final class EnvelopeDemo {

    private static final byte[] MSG = "dados-do-cliente".getBytes(StandardCharsets.UTF_8);
    private static final byte[] AAD = "tabela:clientes:id=42".getBytes(StandardCharsets.UTF_8);

    private EnvelopeDemo() {
    }

    public static void main(String[] args) throws Exception {
        singleKeyRotationCost();
        roundTrip();
        tamperingIsDetected();
        aadBindsRecordToItsPlace();
        newRecordsUseNewKek();
        rewrapMigratesWithoutTouchingData();
        oldKekCannotBeRemovedInUse();
        Console.title("Concluído: todas as conferências passaram");
    }

    static void singleKeyRotationCost() {
        Console.title("Cenário 1 — Antes: uma chave para tudo. Girar a chave reprocessa tudo");
        var before = new SingleKeyStore();
        for (int i = 0; i < 1000; i++) {
            before.insert("registro-" + i);
        }
        int touched = before.rotate();
        Console.say("registros no banco: %d", before.size());
        Console.say("registros reprocessados na rotação: %d", touched);
        Checks.equal(1000, touched, "rotação com chave única toca todas as linhas");
    }

    static void roundTrip() throws Exception {
        Console.title("Cenário 2 — Envelope: cifrar e abrir com DEK por registro");
        var c = new EnvelopeCipher();
        var sealed = c.seal(MSG, AAD);
        Console.say("KEK usada: versão %d", sealed.kekVersion());
        Console.say("DEK embrulhada: %d bytes (IV + tag + chave)", sealed.wrappedDek().length);
        Checks.that(Arrays.equals(MSG, c.open(sealed, AAD)), "round-trip deve devolver o texto original");
        Console.say("abrir com o AAD correto → texto original recuperado");
    }

    static void tamperingIsDetected() throws Exception {
        Console.title("Cenário 3 — Um bit alterado no ciphertext é detectado");
        var c = new EnvelopeCipher();
        var s = c.seal(MSG, AAD);
        byte[] tampered = s.ciphertext().clone();
        tampered[0] ^= 0x01;
        var bad = new EnvelopeCipher.Sealed(s.kekVersion(), s.wrappedDek(), s.dataIv(), tampered);
        expectFailure(AEADBadTagException.class, "ciphertext adulterado", () -> c.open(bad, AAD));
    }

    static void aadBindsRecordToItsPlace() throws Exception {
        Console.title("Cenário 4 — AAD amarra o registro ao lugar onde ele deveria estar");
        var c = new EnvelopeCipher();
        var s = c.seal(MSG, AAD);
        byte[] otherRow = "tabela:clientes:id=43".getBytes(StandardCharsets.UTF_8);
        expectFailure(AEADBadTagException.class, "registro copiado para outra linha",
                () -> c.open(s, otherRow));
    }

    static void newRecordsUseNewKek() throws Exception {
        Console.title("Cenário 5 — Rotação de KEK: registros novos usam a versão nova");
        var c = new EnvelopeCipher();
        c.rotateKek();
        int version = c.seal(MSG, AAD).kekVersion();
        Console.say("versão atual após rotação: %d; registro novo usa: %d", c.currentVersion(), version);
        Checks.equal(2, version, "novo registro deve usar a KEK 2");
    }

    static void rewrapMigratesWithoutTouchingData() throws Exception {
        Console.title("Cenário 6 — Rewrap: migra a chave sem tocar no dado");
        var c = new EnvelopeCipher();
        var old = c.seal(MSG, AAD);
        c.rotateKek();
        var migrated = c.rewrap(old);
        c.removeKek(1);                                       // agora a KEK antiga pode sair
        Console.say("KEK do registro: %d → %d", old.kekVersion(), migrated.kekVersion());
        Console.say("ciphertext idêntico?  %s", Arrays.equals(old.ciphertext(), migrated.ciphertext()));
        Console.say("IV do dado idêntico?   %s", Arrays.equals(old.dataIv(), migrated.dataIv()));
        Checks.equal(2, migrated.kekVersion(), "rewrap troca a versão da KEK");
        Checks.that(Arrays.equals(old.ciphertext(), migrated.ciphertext()), "o dado não é re-cifrado");
        Checks.that(Arrays.equals(MSG, c.open(migrated, AAD)), "o registro continua legível após remover a KEK 1");
    }

    static void oldKekCannotBeRemovedInUse() throws Exception {
        Console.title("Cenário 7 — Remover KEK em uso: o registro antigo deixa de abrir");
        var c = new EnvelopeCipher();
        var old = c.seal(MSG, AAD);
        c.rotateKek();
        c.removeKek(1);                                       // sem rewrap antes
        expectFailure(IllegalStateException.class, "KEK 1 removida sem rewrap", () -> c.open(old, AAD));
        expectFailure(IllegalStateException.class, "remover a KEK atual", () -> c.removeKek(c.currentVersion()));
    }

    private static <T extends Throwable> void expectFailure(Class<T> type, String what, ThrowingRunnable action) {
        try {
            action.run();
            Checks.that(false, "deveria falhar: " + what);
        } catch (Throwable e) {
            Checks.that(type.isInstance(e), "falha inesperada em " + what + ": " + e);
            Console.say("%s → %s", what, e.getClass().getSimpleName());
        }
    }

    @FunctionalInterface
    private interface ThrowingRunnable {
        void run() throws Exception;
    }
}
