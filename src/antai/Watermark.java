package antai;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Random;

/**
 * Per-build fingerprint. 64-bit build id + 32-bit key check, XOR-masked for embedding.
 * Recoverable from: zip EOCD comment, MANIFEST Antai-Build attr, build-info.properties,
 * per-class Antai-Seal attribute, fabric.mod.json "antai" object. The key check binds the
 * id to the owner secret so a cracker cannot forge another recipient's watermark.
 */
public final class Watermark {
    public final long id;
    final byte[] key;      // 8 bytes derived from secret
    final byte[] chk;      // 4 bytes: sha256(secret + idHex)[0..4]

    private Watermark(long id, byte[] key, byte[] chk) {
        this.id = id;
        this.key = key;
        this.chk = chk;
    }

    public static Watermark of(Cfg cfg, Random rnd) {
        long id = rnd.nextLong();
        byte[] key = sha256(("key:" + cfg.secret).getBytes(StandardCharsets.UTF_8));
        byte[] key8 = new byte[8];
        System.arraycopy(key, 0, key8, 0, 8);
        String hex = HexFormat.of().withUpperCase().toHexDigits(id);
        byte[] chk = sha256(("chk:" + cfg.secret + ":" + hex).getBytes(StandardCharsets.UTF_8));
        return new Watermark(id, key8, new byte[]{chk[0], chk[1], chk[2], chk[3]});
    }

    public String hex() {
        return HexFormat.of().withUpperCase().toHexDigits(id);
    }

    /** Masked material as embedded into binary channels. */
    public byte[] raw() {
        byte[] out = new byte[12];
        for (int i = 0; i < 8; i++) out[i] = (byte) ((id >>> (56 - 8 * i)) ^ key[i]);
        System.arraycopy(chk, 0, out, 8, 4);
        return out;
    }

    /** Decode masked material; returns id hex or null if check fails / not ours. */
    public static String decodeRaw(byte[] in, String secret) {
        if (in == null || in.length < 12) return null;
        byte[] key = sha256(("key:" + secret).getBytes(StandardCharsets.UTF_8));
        long id = 0;
        for (int i = 0; i < 8; i++) id = (id << 8) | (byte) (in[i] ^ key[i]);
        String hex = HexFormat.of().withUpperCase().toHexDigits(id);
        byte[] chk = sha256(("chk:" + secret + ":" + hex).getBytes(StandardCharsets.UTF_8));
        for (int i = 0; i < 4; i++) if (in[8 + i] != chk[i]) return null;
        return hex;
    }

    /** Human/zip-comment channel: plain fields, self-checking, key not required to read. */
    public String comment() {
        return "ANTAI-WM/1 id=" + hex() + " chk=" + HexFormat.of().withUpperCase().formatHex(chk)
                + " licensor=" + "see MANIFEST" + " terms=proprietary; refuse RE";
    }

    public static String[] parseComment(String c) {
        if (c == null || !c.startsWith("ANTAI-WM/1")) return null;
        String id = kv(c, "id="), chk = kv(c, "chk=");
        if (id == null || chk == null) return null;
        try {
            Long.parseUnsignedLong(id, 16);
            Long.parseUnsignedLong(chk, 16);
        } catch (Exception e) {
            return null;
        }
        return new String[]{id.toUpperCase(), chk.toUpperCase()};
    }

    static String kv(String c, String k) {
        int i = c.indexOf(k);
        if (i < 0) return null;
        int j = c.indexOf(' ', i + k.length());
        return j < 0 ? c.substring(i + k.length()) : c.substring(i + k.length(), j);
    }

    /** Verify a comment channel against the secret; returns build id hex or null. */
    public static String verifyComment(String c, String secret) {
        String[] p = parseComment(c);
        if (p == null) return null;
        byte[] chk = sha256(("chk:" + secret + ":" + p[0]).getBytes(StandardCharsets.UTF_8));
        String expect = HexFormat.of().withUpperCase().formatHex(chk, 0, 4);
        return expect.equalsIgnoreCase(p[1]) ? p[0] : null;
    }

    static byte[] sha256(byte[] in) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(in);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
