package seguranca.envelope.after;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Map;
import java.util.TreeMap;

/** Envelope encryption: DEK por registro, KEK versionada. Demo com KEKs em memória. */
public final class EnvelopeCipher {

    /** Registro selado: versão da KEK usada, DEK embrulhada (IV + ciphertext), IV e ciphertext do dado. */
    public record Sealed(int kekVersion, byte[] wrappedDek, byte[] dataIv, byte[] ciphertext) {
    }

    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;

    private final SecureRandom random = new SecureRandom();
    private final Map<Integer, SecretKey> keks = new TreeMap<>();
    private int currentVersion;

    public EnvelopeCipher() throws GeneralSecurityException {
        keks.put(1, newAesKey());
        currentVersion = 1;
    }

    public int currentVersion() {
        return currentVersion;
    }

    /** Nova KEK: novos registros usam esta versão. As antigas continuam válidas até serem removidas. */
    public void rotateKek() throws GeneralSecurityException {
        currentVersion++;
        keks.put(currentVersion, newAesKey());
    }

    public void removeKek(int version) {
        if (version == currentVersion) {
            throw new IllegalStateException("não remova a KEK atual");
        }
        keks.remove(version);
    }

    // <region after-seal>
    public Sealed seal(byte[] plaintext, byte[] aad) throws GeneralSecurityException {
        SecretKey dek = newAesKey();                       // DEK nova para cada registro
        byte[] dataIv = newIv();
        byte[] ciphertext = gcm(Cipher.ENCRYPT_MODE, dek, dataIv, aad, plaintext);
        return new Sealed(currentVersion, wrap(dek, currentVersion), dataIv, ciphertext);
    }

    public byte[] open(Sealed s, byte[] aad) throws GeneralSecurityException {
        SecretKey dek = unwrap(s.wrappedDek(), s.kekVersion());
        return gcm(Cipher.DECRYPT_MODE, dek, s.dataIv(), aad, s.ciphertext());
    }
    // </region>

    // <region after-rewrap>
    /** Re-embrulha só a DEK com a KEK atual. O dado não é re-cifrado. */
    public Sealed rewrap(Sealed s) throws GeneralSecurityException {
        SecretKey dek = unwrap(s.wrappedDek(), s.kekVersion());
        return new Sealed(currentVersion, wrap(dek, currentVersion), s.dataIv(), s.ciphertext());
    }
    // </region>

    private byte[] wrap(SecretKey dek, int version) throws GeneralSecurityException {
        byte[] iv = newIv();
        byte[] ct = gcm(Cipher.ENCRYPT_MODE, kek(version), iv, null, dek.getEncoded());
        return concat(iv, ct);
    }

    private SecretKey unwrap(byte[] wrapped, int version) throws GeneralSecurityException {
        byte[] iv = Arrays.copyOfRange(wrapped, 0, IV_BYTES);
        byte[] ct = Arrays.copyOfRange(wrapped, IV_BYTES, wrapped.length);
        return new SecretKeySpec(gcm(Cipher.DECRYPT_MODE, kek(version), iv, null, ct), "AES");
    }

    private SecretKey kek(int version) {
        SecretKey k = keks.get(version);
        if (k == null) {
            throw new IllegalStateException("KEK versão " + version + " indisponível");
        }
        return k;
    }

    private byte[] gcm(int mode, SecretKey key, byte[] iv, byte[] aad, byte[] input)
            throws GeneralSecurityException {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(mode, key, new GCMParameterSpec(TAG_BITS, iv));
        if (aad != null) {
            c.updateAAD(aad);
        }
        return c.doFinal(input);
    }

    private byte[] newIv() {
        byte[] iv = new byte[IV_BYTES];
        random.nextBytes(iv);
        return iv;
    }

    private static SecretKey newAesKey() throws GeneralSecurityException {
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(256);
        return kg.generateKey();
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }
}
