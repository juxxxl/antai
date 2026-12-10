package antai;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.jar.JarFile;

/**
 * Release-operator commands that wrap the production pipeline:
 *
 *  - keygen: create the Ed25519 signing keypair AntAI's packer consumes (no openssl needed),
 *    private key written 0600, public half exportable for customers/CI without the secret;
 *  - audit: verify a batch release directory against its private ledger — every jar present,
 *    byte-exact by SHA-256, watermark recoverable and recipient-bound, signature intact.
 *    Run before shipping and after any restore; it is the "did the release survive" check.
 */
public final class Release {

    /** antai keygen <private.pem> [public.pub] — refuses to overwrite an existing key. */
    public static int keygen(Path privPem, Path pubPem) throws Exception {
        if (Files.exists(privPem))
            throw new IllegalArgumentException("keygen: refusing to overwrite existing " + privPem);
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("Ed25519");
        KeyPair kp = kpg.generateKeyPair();
        String body = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(kp.getPrivate().getEncoded());
        Files.writeString(privPem, "-----BEGIN PRIVATE KEY-----\n" + body + "\n-----END PRIVATE KEY-----\n",
                StandardCharsets.ISO_8859_1);
        try {
            Files.setPosixFilePermissions(privPem, java.util.EnumSet.of(
                    PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE));
        } catch (UnsupportedOperationException | IOException ignore) { }   // non-POSIX fs
        if (pubPem != null) {
            String pb = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(kp.getPublic().getEncoded());
            Files.writeString(pubPem, "-----BEGIN PUBLIC KEY-----\n" + pb + "\n-----END PUBLIC KEY-----\n",
                    StandardCharsets.ISO_8859_1);
        }
        // Re-parse through the packer's own loader so a key that keygen wrote is proven loadable.
        Sign.loadPrivatePem(privPem);
        System.out.println("keygen: Ed25519 signing key written to " + privPem + " (0600)");
        if (pubPem != null) System.out.println("keygen: public half (share freely, for verify/CI) -> " + pubPem);
        System.out.println("keygen: key fingerprint " + fingerprint(kp.getPublic()));
        System.out.println("keygen: use with: antai pack <in> <out> --signing-key " + privPem
                + "   (verify anytime: antai verify <out.jar>)");
        return 0;
    }

    static String fingerprint(java.security.PublicKey pub) throws Exception {
        byte[] d = MessageDigest.getInstance("SHA-256").digest(pub.getEncoded());
        String h = HexFormat.of().formatHex(d).toUpperCase();
        return h.substring(0, 16).replaceAll("(..)(?=.)", "$1:");
    }

    /** antai audit <release-dir> --secret <s> — ledger-vs-disk integrity for a batch release. */
    public static int audit(Cfg cfg, Path dir) throws Exception {
        Path ledgerPath = dir.resolve("ledger.json");
        if (!Files.isReadable(ledgerPath))
            throw new IllegalArgumentException("audit: no ledger.json in " + dir + " (run `antai batch` first?)");
        Object root = JsonLite.parse(Files.readString(ledgerPath, StandardCharsets.UTF_8));
        if (!(root instanceof Map<?, ?> r) || !(r.get("recipients") instanceof List<?> recs))
            throw new IllegalArgumentException("audit: " + ledgerPath + " is not an antai batch ledger");
        if (!cfg.isExplicit("secret"))
            System.out.println("note: auditing with the built-in default secret — pass --secret for real ledgers");
        System.out.println("audit: " + dir + "  (ledger: base " + r.get("input") + ", profile " + r.get("profile")
                + ", " + recs.size() + " recipients)");
        int bad = 0;
        for (Object o : recs) {
            if (!(o instanceof Map<?, ?> e)) continue;
            String id = String.valueOf(e.get("id"));
            String file = String.valueOf(e.get("file"));
            Path jar = dir.resolve(file);
            StringBuilder problems = new StringBuilder();
            if (!Files.isReadable(jar)) problems.append(" MISSING");
            else {
                try {
                    String sha = Pack.sha256Hex(Files.readAllBytes(jar));
                    if (!sha.equalsIgnoreCase(String.valueOf(e.get("sha256"))))
                        problems.append(" SHA256-MISMATCH (artifact edited since issue)");
                    try (JarFile jf = new JarFile(jar.toFile())) {
                        String wm = Watermark.verifyComment(jf.getComment(), cfg.secret);
                        if (wm == null) problems.append(" WATERMARK-UNBOUND (secret wrong or comment stripped)");
                        else if (e.get("watermark") != null && !wm.equalsIgnoreCase(String.valueOf(e.get("watermark"))))
                            problems.append(" WATERMARK-DIFFERS");
                        else if (!Watermark.verifyRecipient(jf.getComment(), cfg.secret, id))
                            problems.append(" RECIPIENT-BIND-BROKEN");
                    }
                    // The docstring promised the signature check: verify the embedded seal for
                    // every artifact, honoring --signing-key/--expect-fp when supplied. A sha256
                    // in the ledger only proves the file matches the ledger; it does not prove the
                    // build carries the LICENSOR's crypto — a repack with a different key and a
                    // regenerated ledger would otherwise audit clean.
                    Object sgn = e.get("signed");
                    boolean expectSigned = sgn == null || Boolean.TRUE.equals(sgn)
                            || "true".equalsIgnoreCase(String.valueOf(sgn));
                    ByteArrayOutputStream vb = new ByteArrayOutputStream();
                    PrintStream vOld = System.out;
                    int vrc;
                    try {
                        System.setOut(new PrintStream(vb, true, StandardCharsets.UTF_8));
                        vrc = Sign.verify(jar, cfg.signingKey, cfg.expectFp);
                    } finally { System.setOut(vOld); }
                    String vrep = vb.toString(StandardCharsets.UTF_8);
                    boolean noSeal = vrep.contains("no AntAI build signature");
                    if (expectSigned && vrc != 0) problems.append(" SIGNATURE-INVALID — ").append(verifyProblem(vrep));
                    else if (!expectSigned && !noSeal) problems.append(" UNEXPECTED-SEAL on an unsigned ledger entry");
                } catch (IOException ex) {
                    problems.append(" ERROR: ").append(ex.getMessage());
                }
            }
            if (problems.isEmpty()) System.out.println("  OK    " + id + "  " + file
                    + "  wm=" + e.get("watermark") + "  sha256=" + String.valueOf(e.get("sha256")).substring(0, 16) + "…");
            else { bad++; System.out.println("  BROKE " + id + " " + problems); }
        }
        System.out.println("audit: " + (bad == 0 ? "release intact — every artifact matches its ledger record"
                : bad + " of " + recs.size() + " artifacts failed audit"));
        return bad == 0 ? 0 : 1;
    }

    /** Compact one-line diagnosis out of a captured Sign.verify report, for ledger problem lines. */
    static String verifyProblem(String report) {
        for (String ln : report.split("\n")) {
            String s = ln.trim();
            if (s.startsWith("verify: FAIL")) return s;
            if (s.contains("UNPINNED KEY")) return s;
        }
        return "verify rc!=0";
    }

    private Release() { }
}
