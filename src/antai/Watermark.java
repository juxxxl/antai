package antai;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;

/**
 * Per-build fingerprint, two payload widths:
 *  - long (default): 8-byte id = seed-derived half || build/recipient-derived half, both
 *    key-hashed so neither leaks the seed or the recipient string itself;
 *  - sha  (legacy):  4-byte build-hash id — the historical "sha mode" shape; channels that
 *    carry it stay 8 bytes masked-block + 4-byte check.
 * Recoverable from: zip EOCD comment, MANIFEST <H>-Build attr, build-info.properties,
 * per-class seal attribute, fabric.mod.json metadata. The 4-byte key check binds the id to
 * the owner secret so a cracker cannot forge another recipient's watermark; the optional
 * rcpt= comment tag binds the visible provenance to the recipient without naming them.
 */
public final class Watermark {
    public final long id;          // full 64-bit (long mode) or low 32 bits (sha mode)
    public final String mode;      // "long" | "sha"
    final byte[] key;              // 8 bytes derived from secret
    byte[] chk;                    // 4 bytes: sha256(secret + idHex)[0..4]

    private Watermark(long id, byte[] key, byte[] chk, String mode) {
        this.id = id;
        this.key = key;
        this.chk = chk;
        this.mode = mode;
    }

    public static Watermark of(Cfg cfg, long seed) {
        String secret = cfg.secret;
        String s = Long.toUnsignedString(seed);
        String rcpt = cfg.recipient == null ? "" : cfg.recipient;
        // seed half and build half: key-tweaked so the id looks like random junk without the secret
        byte[] a = sha256(("wm-a:" + secret + ":" + s).getBytes(StandardCharsets.UTF_8));
        byte[] b = sha256(("wm-b:" + secret + ":" + s + ":" + rcpt).getBytes(StandardCharsets.UTF_8));
        String mode = "sha".equals(cfg.watermarkMode) ? "sha" : "long";
        long id;
        if (mode.equals("sha")) id = be32(b, 0) & 0xFFFFFFFFL;                    // 4-byte build hash
        else id = (be32(a, 0) << 32) | (be32(b, 0) & 0xFFFFFFFFL);                // seed4 + buildHash4
        byte[] keyFull = sha256(("key:" + secret).getBytes(StandardCharsets.UTF_8));
        byte[] key8 = new byte[8];
        System.arraycopy(keyFull, 0, key8, 0, 8);
        Watermark w = new Watermark(id, key8, null, mode);
        String hex = w.hex();
        byte[] chkFull = sha256(("chk:" + secret + ":" + hex).getBytes(StandardCharsets.UTF_8));
        w.chk = new byte[]{chkFull[0], chkFull[1], chkFull[2], chkFull[3]};
        w.tag = cfg.names.wmTag;
        w.hints = " seal=" + cfg.names.attrSeal + " attest=" + cfg.names.attrAttest
                + " notice=" + cfg.names.noticeFile;
        if (!rcpt.isEmpty())
            w.hints += " rcpt=" + recipientTag(secret, rcpt);
        return w;
    }

    /** Canonical build id hex: 8 chars in sha mode, 16 in long mode (uppercase). */
    public String hex() {
        return mode.equals("sha")
                ? HexFormat.of().withUpperCase().toHexDigits(id, 8)
                : HexFormat.of().withUpperCase().toHexDigits(id, 16);
    }

    /** Masked material as embedded into binary channels: id^key (4 or 8 bytes) + chk.
     *  The 8-byte layout is byte-identical to the pre-wide watermark, so already-shipped
     *  sealed jars keep decoding with the same secret. */
    public byte[] raw() {
        int n = mode.equals("sha") ? 4 : 8;
        byte[] out = new byte[n + 4];
        for (int i = 0; i < n; i++)
            out[i] = (byte) (((id >>> (8 * (n - 1 - i))) & 0xff) ^ key[i]);
        System.arraycopy(chk, 0, out, n, 4);
        return out;
    }

    /** Decode masked material; returns id hex or null if check fails / not ours.
     *  Tries the 12-byte long layout first, then the 8-byte sha-mode block. */
    public static String decodeRaw(byte[] in, String secret) {
        if (in == null) return null;
        byte[] key = sha256(("key:" + secret).getBytes(StandardCharsets.UTF_8));
        if (in.length >= 12) {
            long id = 0;
            for (int i = 0; i < 8; i++) id = (id << 8) | ((in[i] ^ key[i]) & 0xffL);
            String hex = HexFormat.of().withUpperCase().toHexDigits(id, 16);
            if (chkOk(secret, hex, in, 8)) return hex;
        }
        if (in.length >= 8) {
            long id = 0;
            for (int i = 0; i < 4; i++) id = (id << 8) | ((in[i] ^ key[i]) & 0xffL);
            String hex = HexFormat.of().withUpperCase().toHexDigits(id, 8);
            if (chkOk(secret, hex, in, 4)) return hex;
        }
        return null;
    }

    static boolean chkOk(String secret, String idHex, byte[] in, int off) {
        byte[] chk = sha256(("chk:" + secret + ":" + idHex).getBytes(StandardCharsets.UTF_8));
        for (int i = 0; i < 4; i++) if (in[off + i] != chk[i]) return false;
        return true;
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

    /** Recipient binding tag: 8 hex chars, useless without the secret, present in the comment. */
    public static String recipientTag(String secret, String recipient) {
        byte[] h = sha256(("rcpt:" + secret + ":" + recipient).getBytes(StandardCharsets.UTF_8));
        return HexFormat.of().withUpperCase().formatHex(h, 0, 4);
    }

    /** True when the comment's rcpt tag matches this (secret, recipient) pair. */
    public static boolean verifyRecipient(String comment, String secret, String recipient) {
        String tag = commentRecipient(comment);
        return tag != null && tag.equals(recipientTag(secret, recipient));
    }

    /** rcpt=<8hex> from a comment, or null. */
    public static String commentRecipient(String c) {
        if (c == null) return null;
        java.util.regex.Matcher m = RCPT_KV.matcher(c);
        return m.find() ? m.group(1).toUpperCase() : null;
    }

    public static String[] parseComment(String c) {
        if (c == null) return null;
        // generic shape match: any seeded "<TAG> id=<8|16hex> chk=<8hex>" comment (plus legacy tag)
        java.util.regex.Matcher m = COMMENT_KV.matcher(c);
        if (!m.find()) return null;
        return new String[]{m.group(1).toUpperCase(), m.group(2).toUpperCase()};
    }

    static final java.util.regex.Pattern COMMENT_KV = java.util.regex.Pattern
            .compile("(?:^|\\s)\\S*/\\d+\\s+id=([0-9A-Fa-f]{16}|[0-9A-Fa-f]{8})\\s+chk=([0-9A-Fa-f]{8})(?:\\s|$)");

    static final java.util.regex.Pattern RCPT_KV = java.util.regex.Pattern
            .compile("\\s(?:\\S+)?rcpt=([0-9A-Fa-f]{8})(?:\\s|$)");

    /** Verify a comment channel against the secret; returns build id hex or null. */
    public static String verifyComment(String c, String secret) {
        String[] p = parseComment(c);
        if (p == null) return null;
        byte[] chk = sha256(("chk:" + secret + ":" + p[0]).getBytes(StandardCharsets.UTF_8));
        String expect = HexFormat.of().withUpperCase().formatHex(chk, 0, 4);
        return expect.equalsIgnoreCase(p[1]) ? p[0] : null;
    }

    /** Deterministic derived hex material of any length, mode-independent. Channels that
     *  want a longer token fragment than the build id itself (fake key strings, incident
     *  numbers) use this so sha-mode 8-char ids never break substring math. */
    public String derived(int chars) {
        StringBuilder s = new StringBuilder();
        int round = 0;
        while (s.length() < chars)
            s.append(HexFormat.of().withUpperCase().formatHex(
                    sha256(("der:" + hex() + ":" + round++).getBytes(StandardCharsets.UTF_8))));
        return s.substring(0, chars);
    }

    static long be32(byte[] b, int off) {
        return ((b[off] & 0xffL) << 24) | ((b[off + 1] & 0xffL) << 16) | ((b[off + 2] & 0xffL) << 8) | (b[off + 3] & 0xffL);
    }

    static byte[] sha256(byte[] in) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(in);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
