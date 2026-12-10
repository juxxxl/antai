package antai;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.interfaces.EdECPrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Ed25519 build signatures. The packer holds a PKCS#8 private key PEM and writes one seeded
 * .sig entry into the output jar covering the SHA-256 digest of the final MANIFEST.MF bytes
 * (a detached manifest signature: nothing that loads the jar has to understand the channel).
 * The derived public key rides inside the entry, so `antai verify <jar>` needs no keystore:
 * it recomputes the manifest digest and checks both digest and signature. Any later edit of
 * the manifest — repacking, attr stripping, "just removing the notice line" — breaks it.
 *
 * keytool/jarsigner interop note (documented in help): sign the KEY with
 *   openssl genpkey -algorithm ed25519 -out antai-ed25519.pem
 * and follow up with a classic jar signature if you also want JVM-enforced per-entry digests:
 *   keytool -genkeypair -alias release -keystore ks.p12 -storetype PKCS12
 *   jarsigner -keystore ks.p12 hardened.jar release   →   jarsigner -verify hardened.jar
 * (AntAI strips pre-existing signatures before hardening — stale digests fail the loader.)
 */
public final class Sign {

    /** Parse a PKCS#8 Ed25519 private key PEM ("-----BEGIN PRIVATE KEY-----"). */
    public static PrivateKey loadPrivatePem(Path pem) throws Exception {
        String s = Files.readString(pem, StandardCharsets.ISO_8859_1);
        if (!s.contains("BEGIN"))
            throw new IllegalArgumentException("signing-key: " + pem + " is not a PEM file");
        if (s.contains("PUBLIC KEY") && !s.contains("PRIVATE KEY"))
            throw new IllegalArgumentException("signing-key: " + pem + " holds a PUBLIC key; --signing-key needs the PRIVATE (PKCS#8) key");
        String body = s.replaceAll("-----[A-Z0-9 ]+-----", "").replaceAll("\\s", "");
        byte[] der = Base64.getMimeDecoder().decode(body);
        KeyFactory kf = KeyFactory.getInstance("Ed25519");
        PrivateKey pk = kf.generatePrivate(new PKCS8EncodedKeySpec(der));
        if (!(pk instanceof EdECPrivateKey))
            throw new IllegalArgumentException("signing-key: not an Ed25519 key (generate with: openssl genpkey -algorithm ed25519)");
        return pk;
    }

    /** Entry content: line-oriented k=v text (STORED, so it is visible to `strings` too). */
    public static byte[] sigEntryBytes(byte[] manifestBytes, String entriesHex, Cfg cfg) throws Exception {
        PrivateKey pk = loadPrivatePem(cfg.signingKey);
        byte[] seed = ((EdECPrivateKey) pk).getBytes()
                .orElseThrow(() -> new IllegalArgumentException("signing-key: JDK did not expose the Ed25519 seed"));
        byte[] pub = Ed25519.spki(Ed25519.derivePublic(seed));
        Signature sig = Signature.getInstance("Ed25519");
        sig.initSign(pk);
        sig.update(manifestBytes);
        // P13.3 (red-team B run 4): the seal covered ONLY MANIFEST.MF — every entry of the jar
        // could be edited or replaced while the seal stayed VALID. The signature now covers the
        // full-jar content digest too, so `verify` is a whole-artifact integrity check.
        if (entriesHex != null) sig.update(("antai-entries:" + entriesHex).getBytes(StandardCharsets.US_ASCII));
        byte[] s = sig.sign();
        Base64.Encoder b64 = Base64.getEncoder();
        String who = cfg.recipient != null ? cfg.recipient : cfg.owner;
        String text = "alg=Ed25519\n"
                + "cover=" + (entriesHex != null ? "META-INF/MANIFEST.MF+ALL-ENTRIES" : "META-INF/MANIFEST.MF") + " sha-256\n"
                + "digest=" + b64.encodeToString(Watermark.sha256(manifestBytes)) + "\n"
                + (entriesHex != null ? "entries=" + entriesHex + "\n" : "")
                + "pub=" + b64.encodeToString(pub) + "\n"
                + "sig=" + b64.encodeToString(s) + "\n"
                + "who=" + oneLine(who) + "\n"
                + "built=" + wmHexNote(cfg) + "\n";
        return text.getBytes(StandardCharsets.ISO_8859_1);
    }

    /**
     * P13.3: canonical content digest over the final jar — SHA-256 of the sorted multiset of
     * `name\u0000sha256(content)\u0001occurrence` rows, so it is independent of zip ordering,
     * compression and container metadata while still covering duplicate decoy entries: each
     * physical copy of a name gets its own occurrence index in write order (Pack writes an
     * entry's `dups` immediately after the original, and ZipFile reads back in that order, so
     * pack-time and verify-time row up the same copy). Adding, dropping or editing ANY entry —
     * including one byte-flip in a duplicate that first/last-winner loaders would disagree about
     * — changes the digest. Directory entries are skipped (loaders synthesize them
     * inconsistently). The .sig entry itself must not be in the set at signing time and is
     * excluded by name at verify time.
     */
    public static String entriesDigest(java.util.Collection<JarIO.Entry> entries) {
        java.util.Map<String, Integer> seen = new java.util.HashMap<>();
        java.util.TreeSet<String> rows = new java.util.TreeSet<>();
        for (JarIO.Entry e : entries) {
            if (e.name.endsWith("/")) continue;
            rows.add(entryRow(e.name, Watermark.sha256(e.data), seen));
            for (byte[] d : e.dups) rows.add(entryRow(e.name, Watermark.sha256(d), seen));
        }
        StringBuilder b = new StringBuilder();
        for (String r : rows) b.append(r).append('\n');
        return hexOf(Watermark.sha256(b.toString().getBytes(StandardCharsets.UTF_8)));
    }

    static String entryRow(String name, byte[] content, java.util.Map<String, Integer> seen) {
        int n = seen.merge(name, 1, Integer::sum) - 1;
        return name + "\u0000" + hexOf(Watermark.sha256(content)) + (n == 0 ? "" : "\u0001" + n);
    }

    static String hexOf(byte[] d) {
        StringBuilder b = new StringBuilder();
        for (byte x : d) b.append(Character.forDigit((x >> 4) & 0xF, 16)).append(Character.forDigit(x & 0xF, 16));
        return b.toString();
    }

    /** Display form of a key fingerprint (matches `antai keygen` output): 16 hex, colon-paired. */
    public static String fingerprint(byte[] spkiDer) {
        String h = hexOf(Watermark.sha256(spkiDer)).toUpperCase(java.util.Locale.ROOT);
        return h.substring(0, 16).replaceAll("(..)(?=.)", "$1:");
    }

    /** Normalize a user-supplied fingerprint: strip separators, uppercase; require >= 8 hex. */
    static String normFp(String fp) {
        if (fp == null || fp.isBlank()) return null;
        String h = fp.replaceAll("[^0-9A-Za-z]", "").toUpperCase(java.util.Locale.ROOT);
        if (h.length() < 8) throw new IllegalArgumentException("--expect-fp needs at least 8 hex chars (got: " + fp + ")");
        return h;
    }

    static String wmHexNote(Cfg cfg) {
        // built= is informational (the authenticated channels are digest+sig); avoid recomputing
        // a watermark here — the report already prints the authoritative id.
        return cfg.seed != null ? Long.toUnsignedString(cfg.seed) : "seedless";
    }

    static String oneLine(String s) {
        return s == null ? "" : s.replaceAll("\\R", " ").trim();
    }

    // ------------------------------------------------------------------ verify side

    /** Parse a sig entry body into k=v fields; null if the bytes are not one of our sig files. */
    public static Map<String, String> parseSigEntry(byte[] data) {
        String s;
        try { s = new String(data, StandardCharsets.ISO_8859_1); } catch (Exception e) { return null; }
        if (!s.startsWith("alg=") || !s.contains("\nsig=") || !s.contains("\npub=")) return null;
        Map<String, String> m = new LinkedHashMap<>();
        for (String line : s.split("\\R")) {
            int i = line.indexOf('=');
            if (i > 0) m.put(line.substring(0, i).toLowerCase(Locale.ROOT), line.substring(i + 1));
        }
        return "ed25519".equalsIgnoreCase(m.get("alg")) ? m : null;
    }

    /**
     * Verify the jar's embedded build signature. Returns 0 when the manifest digest, the
     * full-jar content digest and the Ed25519 signature all check out (and, if a key was
     * supplied, it is the signer's key; if a fingerprint was supplied, the embedded key matches
     * it), 2 otherwise — the exit code contract from the CLI.
     */
    public static int verify(Path jar, Path maybeKeyPem) throws Exception {
        return verify(jar, maybeKeyPem, null);
    }

    public static int verify(Path jar, Path maybeKeyPem, String expectFp) throws Exception {
        String wantFp = normFp(expectFp);
        JarIO j = JarIO.load(jar);
        JarIO.Entry mf = j.find("META-INF/MANIFEST.MF");
        if (mf == null) {
            System.out.println("verify: no META-INF/MANIFEST.MF in jar — nothing is signed");
            return 2;
        }
        JarIO.Entry sigE = null;
        Map<String, String> f = null;
        for (JarIO.Entry e : j.entries) {
            if (e.name.startsWith("META-INF/") && e.data.length > 40 && e.data.length < 8192) {
                Map<String, String> p = parseSigEntry(e.data);
                if (p != null) { sigE = e; f = p; break; }
            }
        }
        if (f == null) {
            System.out.println("verify: " + jar + " carries no AntAI build signature (packed without --signing-key)");
            return 2;
        }
        System.out.println("verify: signature entry " + sigE.name + " (alg=Ed25519, cover=" + f.get("cover") + ")");
        byte[] want = Base64.getDecoder().decode(f.get("digest"));
        byte[] have = Watermark.sha256(mf.data);
        if (!java.util.Arrays.equals(want, have)) {
            System.out.println("verify: FAIL — MANIFEST.MF digest mismatch, the manifest was edited after signing");
            return 2;
        }
        System.out.println("  manifest digest   : sha-256 OK (" + f.get("who") + ", built " + f.get("built") + ")");
        // P13.3: recompute the full-jar content digest and fold it into the signed payload.
        String payloadEnts = null;
        String entsHex = f.get("entries");
        if (entsHex != null) {
            java.util.List<JarIO.Entry> cover = new java.util.ArrayList<>();
            for (JarIO.Entry e : j.entries) if (!e.name.equals(sigE.name)) cover.add(e);
            String haveEnts = entriesDigest(cover);
            if (!haveEnts.equalsIgnoreCase(entsHex.trim())) {
                System.out.println("verify: FAIL — jar content digest mismatch: entries were added, removed or edited after signing");
                return 2;
            }
            payloadEnts = haveEnts;
            System.out.println("  full-jar digest   : sha-256 OK (" + cover.size() + " entries covered)");
        } else {
            System.out.println("  full-jar digest   : not covered (manifest-only seal from a pre-1.7 pack; entry edits do NOT trip this build's verify)");
        }
        byte[] pubDer = Base64.getDecoder().decode(f.get("pub"));
        String fp = fingerprint(pubDer);
        var pub = KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(pubDer));
        Signature sig = Signature.getInstance("Ed25519");
        sig.initVerify(pub);
        sig.update(mf.data);
        if (payloadEnts != null) sig.update(("antai-entries:" + payloadEnts).getBytes(StandardCharsets.US_ASCII));
        if (!sig.verify(Base64.getDecoder().decode(f.get("sig")))) {
            System.out.println("verify: FAIL — signature does not check out for the embedded public key (forged entry?)");
            return 2;
        }
        System.out.println("  ed25519 signature : VALID   key fingerprint " + fp);
        boolean pinned = false;
        if (wantFp != null) {
            if (fp.replace(":", "").startsWith(wantFp)) {
                System.out.println("  key identity      : PINNED — fingerprint matches " + expectFp);
                pinned = true;
            } else {
                System.out.println("  key identity      : UNPINNED KEY — jar signed by " + fp + ", expected " + expectFp);
                System.out.println("verify: FAIL — the seal is self-consistent but signed by a key you did not authorize");
                return 2;
            }
        }
        if (maybeKeyPem != null) {
            byte[] expectPub;
            String s = Files.readString(maybeKeyPem, StandardCharsets.ISO_8859_1);
            String body = s.replaceAll("-----[A-Z0-9 ]+-----", "").replaceAll("\\s", "");
            byte[] der = Base64.getMimeDecoder().decode(body);
            if (s.contains("PRIVATE KEY")) {
                KeyFactory kf = KeyFactory.getInstance("Ed25519");
                PrivateKey pk = kf.generatePrivate(new PKCS8EncodedKeySpec(der));
                expectPub = Ed25519.spki(Ed25519.derivePublic(
                        ((EdECPrivateKey) pk).getBytes().orElseThrow()));
            } else {
                expectPub = der;   // PUBLIC KEY PEM (SPKI)
            }
            if (java.util.Arrays.equals(pubDer, expectPub)) {
                System.out.println("  key identity      : MATCHES " + maybeKeyPem);
                pinned = true;
            } else {
                System.out.println("  key identity      : MISMATCH — jar was signed by a different key than " + maybeKeyPem);
                return 2;
            }
        }
        if (pinned)
            System.out.println("verify: OK — build is authentic and PINNED to the authorized key (signer label '" + f.get("who") + "')");
        else {
            System.out.println("verify: OK — the seal is INTERNALLY CONSISTENT for signer label '" + f.get("who") + "'");
            System.out.println("  NOTE: that label is SELF-ATTESTED — the key travels in the jar, so anyone with any");
            System.out.println("  private key can re-sign anything and have `verify` call it authentic. This result");
            System.out.println("  proves nobody edited the jar AFTER this key signed it, not WHO the key belongs to.");
            System.out.println("  For a real identity claim pin the licensor key: --expect-fp "
                    + fp.replace(":", "").substring(0, 8)
                    + " (published fingerprint prefix) or --signing-key <their.pub.pem>");
        }
        return 0;
    }

    private Sign() { }
}
