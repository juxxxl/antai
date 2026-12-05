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
        Watermark w = new Watermark(id, key8, new byte[]{chk[0], chk[1], chk[2], chk[3]});
        w.tag = cfg.names.wmTag;
        w.hints = " seal=" + cfg.names.attrSeal + " attest=" + cfg.names.attrAttest
                + " notice=" + cfg.names.noticeFile;
        return w;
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

    /** Human/zip-comment channel: plain fields, self-checking, key not required to read.
     *  The tag is per-build (seeded) and the comment carries the build's attribute/notice names
     *  as hints so `antai decode` can point at the binary channels without any fixed literal. */
    public String comment() {
        String terms = new String[]{"licensed", "proprietary", "restricted"}[(chk[0] & 0xFF) % 3];
        return tag + " id=" + hex() + " chk=" + HexFormat.of().withUpperCase().formatHex(chk)
                + " terms=" + terms + " licensor=see-MANIFEST" + hints;
    }

    /** Comment tag + channel-hint names; both come from the build's seeded identity pool. */
    public String hints = "";
    public String tag = "WM/1";

    public static String[] parseComment(String c) {
        if (c == null) return null;
        // generic shape match: any seeded "<TAG> id=<16hex> chk=<8hex>" comment (plus legacy tag)
        java.util.regex.Matcher m = COMMENT_KV.matcher(c);
        if (!m.find()) return null;
        return new String[]{m.group(1).toUpperCase(), m.group(2).toUpperCase()};
    }

    static final java.util.regex.Pattern COMMENT_KV = java.util.regex.Pattern
            .compile("(?:^|\\s)\\S*/\\d+\\s+id=([0-9A-Fa-f]{16})\\s+chk=([0-9A-Fa-f]{8})(?:\\s|$)");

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
