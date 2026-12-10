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

    /**
     * P13.4b (B5 F1): SPKI DER of the build's signing public key. The guardian embeds its base64
     * as PUBK, so at runtime it can (a) anchor the seal's pub= field and (b) check the manifest
     * secsig attribute WITHOUT trusting any key material found inside the jar itself.
     */
    public static byte[] publicSpki(Cfg cfg) throws Exception {
        PrivateKey pk = loadPrivatePem(cfg.signingKey);
        byte[] seed = ((EdECPrivateKey) pk).getBytes()
                .orElseThrow(() -> new IllegalArgumentException("signing-key: JDK did not expose the Ed25519 seed"));
        return Ed25519.spki(Ed25519.derivePublic(seed));
    }

    /** Canonical payload of the guardian sec-sig attribute (null attrs count as empty string). */
    public static String secPayload(String wmHex, String digestAttr, String coverageAttr, String gateAttr) {
        return "secbind1|" + wmHex + "|dig=" + (digestAttr == null ? "" : digestAttr)
                + "|cov=" + (coverageAttr == null ? "" : coverageAttr)
                + "|gate=" + (gateAttr == null ? "" : gateAttr);
    }

    /** Ed25519 over the UTF-8 bytes of {@code text}, base64. */
    public static String signText(Path keyPem, String text) throws Exception {
        PrivateKey pk = loadPrivatePem(keyPem);
        Signature sig = Signature.getInstance("Ed25519");
        sig.initSign(pk);
        sig.update(text.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(sig.sign());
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
        if (entriesHex != null) sig.update(("entbind1:" + entriesHex).getBytes(StandardCharsets.US_ASCII));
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
     * P13.3 (v2 rows, red-team B5): canonical content digest over the FINAL jar bytes as the
     * loader will see them. One row per PHYSICAL entry — originals and each decoy duplicate —
     * keyed `name \0 sha256(content) [\1 occurrence] \1 sha256(extra|comment|time)`:
     *  - directory entries are NOT skipped: they can carry arbitrary payloads in their extra
     *    field, and excluding them let smuggled bytes ride outside a "FULL-JAR" seal (B5 F3);
     *  - extra fields, per-entry comments and timestamps are folded into the row hash, so
     *    metadata forgery ("reviewed - OK" comments, re-dated entries) breaks the seal;
     *  - occurrence index counts same-name copies in WRITE order; JarIO.write emits an entry's
     *    dups right after the original (fixed dup comment, extra=null, time+1000) and ZipFile
     *    reads the central directory back in that same order, so pack-time and file-time rows
     *    match. Adding, dropping or editing ANY physical entry — including one byte-flip in a
     *    duplicate — changes the digest.
     * The .sig entry itself must not be in the set at signing time and is excluded by name at
     * verify time.
     */
    /**
     * Compute rows over a jar FILE: physical entry order with RAW DOS (dt,dd) time fields taken
     * from the local headers. The JDK's ZipEntry.getTime() decodes DOS wall-clock fields through
     * the JVM default zone, which would make the verifier timezone-dependent; hashing the raw
     * pair the writer stored keeps pack-side and file-side rows identical in every zone.
     * Returns null (caller falls back to the JarIO shape) on any walk desync or exotic layout.
     */
    public static java.util.List<String> rowsOfJar(Path jar) throws java.io.IOException {
        return rowsOfJar(jar, java.util.Set.of());
    }

    /** File-side canonical rows; entries named in {@code skip} (the seal entry/entries) get no row. */
    public static java.util.List<String> rowsOfJar(Path jar, java.util.Set<String> skip) throws java.io.IOException {
        JarIO j = JarIO.load(jar);
        byte[] raw = Files.readAllBytes(jar);
        java.util.List<String> names = new java.util.ArrayList<>();
        java.util.List<long[]> times = new java.util.ArrayList<>();
        int recs = findEndOfArchive(raw) >= 0 ? centralDirWalk(raw, names, times) : -1;
        if (recs < 0 || recs != j.entries.size()) return null;
        for (int k = 0; k < recs; k++) if (!names.get(k).equals(j.entries.get(k).name)) return null;
        // central-directory record order == ZipFile iteration order == JarIO.load order.
        java.util.Map<String, Integer> seen = new java.util.HashMap<>();
        java.util.TreeSet<String> rows = new java.util.TreeSet<>();
        for (int k = 0; k < recs; k++) {
            JarIO.Entry e = j.entries.get(k);
            if (skip.contains(e.name)) continue;
            if (DUP_COMMENT.equals(e.comment))
                rows.add(entryRow(e.name, e.data, null, DUP_COMMENT, times.get(k), seen));
            else
                rows.add(entryRow(e.name, e.data, e.extra, e.comment, times.get(k), seen));
        }
        return new java.util.ArrayList<>(rows);
    }

    /**
     * Walk the central directory, collecting DOS (dt,dd) per entry name in record order.
     * Returns the record count, or -1 if the directory cannot be walked or disagrees with
     * ZipFile's view (then the caller falls back to the container-metadata-free shape).
     */
    static int centralDirWalk(byte[] raw, java.util.List<String> names, java.util.List<long[]> times) {
        int min = Math.max(0, raw.length - (0xFFFF + 22));
        for (int i = raw.length - 22; i >= min; i--) {
            if (le32(raw, i) != 0x06054b50) continue;
            int count = rd16(raw, i + 10);
            long cdOff = rd32(raw, i + 16) & 0xFFFFFFFFL;
            if (cdOff == 0xFFFFFFFFL || count == 0xFFFF) return -1;   // zip64: refuse
            int p = (int) cdOff;
            for (int k = 0; k < count; k++) {
                if (p + 46 > raw.length || le32(raw, p) != 0x02014b50) return -1;
                int dt = rd16(raw, p + 12), dd = rd16(raw, p + 14);
                int nlen = rd16(raw, p + 28), xlen = rd16(raw, p + 30), clen = rd16(raw, p + 32);
                if (p + 46 + nlen + xlen + clen > raw.length) return -1;
                names.add(new String(raw, p + 46, nlen, StandardCharsets.UTF_8));
                times.add(new long[]{dt, dd});
                p += 46 + nlen + xlen + clen;
            }
            return count;
        }
        return -1;
    }

    public static String entriesDigestFile(Path jar, java.util.Set<String> skip) throws java.io.IOException {
        java.util.List<String> rows = rowsOfJar(jar, skip);
        if (rows == null) {
            java.util.List<JarIO.Entry> es = new java.util.ArrayList<>();
            for (JarIO.Entry e : JarIO.load(jar).entries) if (!skip.contains(e.name)) es.add(e);
            rows = rowsOfCollection(es);
        }
        String dbg = System.getenv("ANTAI_DEBUG_ROWS");
        if (dbg != null) {
            try { Files.write(Path.of(dbg + ".file"), String.join("\n", rows).getBytes(StandardCharsets.UTF_8)); }
            catch (java.io.IOException ignored) { }
        }
        StringBuilder b = new StringBuilder();
        for (String r : rows) b.append(r).append('\n');
        return hexOf(Watermark.sha256(b.toString().getBytes(StandardCharsets.UTF_8)));
    }

    static java.util.List<String> rowsOfCollection(java.util.Collection<JarIO.Entry> entries) {
        java.util.Map<String, Integer> seen = new java.util.HashMap<>();
        java.util.TreeSet<String> rows = new java.util.TreeSet<>();
        for (JarIO.Entry e : entries) {
            if (DUP_COMMENT.equals(e.comment))
                rows.add(entryRow(e.name, e.data, null, DUP_COMMENT, JarIO.dosFields(e.time), seen));
            else {
                rows.add(entryRow(e.name, e.data, e.extra, e.comment, JarIO.dosFields(e.time), seen));
                for (byte[] d : e.dups)
                    rows.add(entryRow(e.name, d, null, DUP_COMMENT, JarIO.dosFields(e.time + 1000), seen));
            }
        }
        return new java.util.ArrayList<>(rows);
    }

    public static String entriesDigest(java.util.Collection<JarIO.Entry> entries) {
        String dbg = System.getenv("ANTAI_DEBUG_ROWS");
        java.util.List<String> rows = rowsOfCollection(entries);
        StringBuilder b = new StringBuilder();
        for (String r : rows) b.append(r).append('\n');
        String hex = hexOf(Watermark.sha256(b.toString().getBytes(StandardCharsets.UTF_8)));
        if (dbg != null) {
            try { Files.write(Path.of(dbg + "." + hex.substring(0, 16)), String.join("\n", rows).getBytes(StandardCharsets.UTF_8)); }
            catch (java.io.IOException ignored) { }
        }
        return hex;
    }

    /** JarIO.write stamps this on every decoy duplicate; doubles as the file-side dup marker. */
    static final String DUP_COMMENT = "duplicate-of-record (amended)";

    static String entryRow(String name, byte[] content, byte[] extra, String comment, long[] dosTime,
                           java.util.Map<String, Integer> seen) {
        int n = seen.merge(name, 1, Integer::sum) - 1;
        ByteArrayOutputStream md = new ByteArrayOutputStream();
        try {
            md.write(extra == null ? 0 : extra.length);
            if (extra != null) md.write(extra);
            byte[] c = comment == null ? new byte[0] : comment.getBytes(StandardCharsets.UTF_8);
            md.write(c, 0, c.length);
            for (int i = 0; i < 2; i++)
                for (int b = 0; b < 2; b++) md.write((int) ((dosTime[i] >>> (8 * b)) & 0xFF));
        } catch (java.io.IOException ignored) { }
        return name + "\u0000" + hexOf(Watermark.sha256(content)) + (n == 0 ? "" : "\u0001" + n)
                + "\u0001" + hexOf(Watermark.sha256(md.toByteArray()));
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
        // B5 F5: an 8-hex (32-bit) prefix collides in minutes against a generated key set;
        // pins must carry at least 64 bits of the fingerprint.
        if (h.length() < 16) throw new IllegalArgumentException(
                "--expect-fp needs at least 16 hex chars (64 bits — B5 measured 8-hex collides in ~7 min); got: " + fp);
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

    /**
     * Offset just past the real end of the zip archive (central directory + EOCD + comment),
     * or -1 if no end-of-central-directory record exists. Used to spot appended bytes (B5 F7).
     */
    static int findEndOfArchive(byte[] raw) {
        int min = Math.max(0, raw.length - (0xFFFF + 22));
        for (int i = raw.length - 22; i >= min; i--) {
            if (le32(raw, i) == 0x06054b50) {
                long cdOff = rd32(raw, i + 16) & 0xFFFFFFFFL;
                long cdSize = rd32(raw, i + 12) & 0xFFFFFFFFL;
                int clen = rd16(raw, i + 20);
                long end = (long) i + 22 + clen;
                if (cdOff == 0xFFFFFFFFL) {   // zip64: trust EOCD position, sizes are in the 64 records
                    if (i >= 20 && le32(raw, i - 20) == 0x07064b50) end = i;
                } else if (cdOff + cdSize > i) {
                    return -1;   // corrupt/foreign archive
                }
                return end > raw.length ? -1 : (int) end;
            }
        }
        return -1;
    }

    /** Offset of the first local file header (PK\x03\x04), or -1; >0 means junk/SFX prefix. */
    static int firstLocalHeaderOffset(byte[] raw) {
        int cd = findEndOfArchive(raw);
        for (int i = 0; i + 4 <= (cd < 0 ? raw.length : cd); i++)
            if (le32(raw, i) == 0x04034b50) return i;
        return -1;
    }

    static int rd16(byte[] b, int o) { return (b[o] & 0xFF) | ((b[o + 1] & 0xFF) << 8); }
    static int rd32(byte[] b, int o) { return rd16(b, o) | (rd16(b, o + 2) << 16); }
    static long le32(byte[] b, int o) { return rd32(b, o) & 0xFFFFFFFFL; }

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
        // B5 F4: an attacker can plant their OWN parseable seal BEFORE the licensor's (any
        // META-INF name) and have the old "first parseable wins" verify pick theirs, while the
        // authentic seal rode inside THEIR digest as undigested dead weight — and getEntry()
        // would hand an auditor the forgery under the real filename. Fail CLOSED on multiple
        // distinct seals; identical copies of one seal are the tool's own dup-decoy shape.
        java.util.List<JarIO.Entry> sealEntries = new java.util.ArrayList<>();
        java.util.Set<String> sealBodies = new java.util.HashSet<>();
        for (JarIO.Entry e : j.entries) {
            if (e.name.startsWith("META-INF/") && e.data.length > 40 && e.data.length < 8192) {
                Map<String, String> p = parseSigEntry(e.data);
                if (p != null) { sealEntries.add(e); sealBodies.add(new String(e.data, StandardCharsets.ISO_8859_1)); }
            }
        }
        if (sealEntries.isEmpty()) {
            System.out.println("verify: " + jar + " carries no AntAI build signature (packed without --signing-key)");
            return 2;
        }
        if (sealBodies.size() > 1) {
            System.out.println("verify: FAIL — " + sealEntries.size() + " DIFFERENT AntAI seals present ("
                    + sealEntries.stream().map(x -> x.name).reduce((a, b) -> a + ", " + b).orElse("")
                    + "); a stacked-seal jar is a masking attack, refusing to pick a winner");
            return 2;
        }
        JarIO.Entry sigE = sealEntries.get(0);
        Map<String, String> f = parseSigEntry(sigE.data);
        System.out.println("verify: signature entry " + sigE.name + " (alg=Ed25519, cover=" + f.get("cover") + ")");
        // B5 F7: out-of-archive bytes (prepend before the first local header / append after the
        // EOCD-comment end) are invisible to an entry-set digest but CAN hide payloads; the JDK
        // tolerates them, so verify says so and refuses. Cheap to check from the raw file.
        byte[] raw = Files.readAllBytes(jar);
        int cd = findEndOfArchive(raw);
        if (cd < 0) { System.out.println("verify: FAIL — no zip end-of-archive record, not a readable jar"); return 2; }
        if (cd != raw.length) {
            System.out.println("verify: FAIL — " + (raw.length - cd) + " bytes appended after the zip archive");
            return 2;
        }
        int firstHdr = firstLocalHeaderOffset(raw);
        if (firstHdr < 0) { System.out.println("verify: FAIL — no local entry header found"); return 2; }
        if (firstHdr > 0) {
            System.out.println("verify: FAIL — " + firstHdr + " bytes prepended before the first zip entry (SFX/junk prefix)");
            return 2;
        }
        byte[] want = Base64.getDecoder().decode(f.get("digest"));
        byte[] have = Watermark.sha256(mf.data);
        if (!java.util.Arrays.equals(want, have)) {
            System.out.println("verify: FAIL — MANIFEST.MF digest mismatch, the manifest was edited after signing");
            return 2;
        }
        System.out.println("  manifest digest   : sha-256 OK (" + f.get("who") + " [self-attested label], built " + f.get("built") + ")");
        // P13.3: recompute the full-jar content digest and fold it into the signed payload.
        String payloadEnts = null;
        String entsHex = f.get("entries");
        if (entsHex != null) {
            java.util.List<JarIO.Entry> cover = new java.util.ArrayList<>();
            java.util.Set<String> sealNames = new java.util.HashSet<>();
            for (JarIO.Entry se : sealEntries) sealNames.add(se.name);
            for (JarIO.Entry e : j.entries) if (!sealNames.contains(e.name)) cover.add(e);
            String haveEnts = entriesDigestFile(jar, sealNames);
            if (!haveEnts.equalsIgnoreCase(entsHex.trim())) {
                System.out.println("verify: FAIL — jar content digest mismatch: entries, entry metadata"
                        + " (comments/extra/times) or archive layout were changed after signing");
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
        if (payloadEnts != null) sig.update(("entbind1:" + payloadEnts).getBytes(StandardCharsets.US_ASCII));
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
            System.out.println("verify: OK — build is authentic and PINNED to the authorized key (signer label '"
                    + f.get("who") + "' is self-attested metadata, not the key identity)");
        else {
            System.out.println("verify: OK — the seal is INTERNALLY CONSISTENT for signer label '" + f.get("who") + "'");
            System.out.println("  NOTE: that label is SELF-ATTESTED — the key travels in the jar, so anyone with any");
            System.out.println("  private key can re-sign anything and have `verify` call it authentic. This result");
            System.out.println("  proves nobody edited the jar AFTER this key signed it, not WHO the key belongs to.");
            System.out.println("  For a real identity claim pin the licensor key: --expect-fp "
                    + fp.replace(":", "").substring(0, 16)
                    + " (published fingerprint, 16+ hex) or --signing-key <their.pub.pem>");
        }
        return 0;
    }

    private Sign() { }
}
