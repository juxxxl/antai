package antai;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Production release pipeline: issue one hardened, signed, recipient-bound jar per customer
 * from a single base artifact, and record a private ledger binding each non-semantic recipient
 * id to the exact artifact hash.
 *
 * Design follows the per-recipient forensic-watermark best practice (leaktrace; game-asset
 * watermarking guides):
 *  - the artifact carries only a recipient ID, never a name/email/company;
 *  - the id->identity mapping lives ONLY in the access-controlled ledger, separate from builds;
 *  - the base build is deterministic (fixed base seed); the recipient variant is the final step;
 *  - each issued copy gets a manifest record binding id -> watermark -> artifact SHA-256.
 *
 * Nothing here is product-specific: owner/site/product/license/secret/signing-key all come from
 * the shared config (CLI flags or --config file), so the same pipeline serves any jar.
 */
public final class Batch {

    /** One CSV row: id (bound into the artifact), plus name/company kept ONLY in the ledger. */
    record Recipient(String id, String name, String company) { }

    public static int run(Cfg base, Path in, Path recipientsCsv, Path outDir) throws Exception {
        if (!Files.isReadable(in)) throw new IllegalArgumentException("batch: input jar not readable: " + in);
        if (!Files.isReadable(recipientsCsv)) throw new IllegalArgumentException("batch: recipients CSV not readable: " + recipientsCsv);
        List<Recipient> recipients = parseCsv(recipientsCsv);
        if (recipients.isEmpty()) throw new IllegalArgumentException("batch: no recipients in " + recipientsCsv);
        Files.createDirectories(outDir);

        // Deterministic base seed: explicit --seed wins; else derive a stable seed from the input
        // bytes + secret so re-running the same batch reproduces the same base build.
        long baseSeed = base.seed != null ? base.seed : deriveSeed(in, base.secret);
        base.seed = baseSeed;
        base.in = in;
        String inputSha = Pack.sha256Hex(Files.readAllBytes(in));

        Log.note("batch: issuing " + recipients.size() + " recipient builds from " + in.getFileName()
                + " (base seed " + Long.toUnsignedString(baseSeed) + ", profile " + base.profile + ")");

        List<Map<String, Object>> ledger = new ArrayList<>();
        int ok = 0, failed = 0;
        boolean prevQuiet = Log.quiet;
        for (Recipient r : recipients) {
            String fileBase = safe(r.id());
            Path out = outDir.resolve(fileBase + ".jar");
            base.recipient = r.id();
            base.out = out;
            base.report = outDir.resolve(fileBase + ".report.json");
            try {
                Log.quiet = true;            // per-build console noise suppressed; batch prints its own table
                Stats st = Pack.run(base);
                Log.quiet = prevQuiet;
                Watermark wm = Watermark.of(base, baseSeed);
                String sha = Pack.sha256Hex(Files.readAllBytes(out));
                Map<String, Object> e = new LinkedHashMap<>();
                e.put("id", r.id());
                if (r.name() != null && !r.name().isBlank()) e.put("name", r.name());
                if (r.company() != null && !r.company().isBlank()) e.put("company", r.company());
                e.put("file", out.getFileName().toString());
                e.put("watermark", wm.hex());
                e.put("rcptTag", Watermark.recipientTag(base.secret, r.id()));
                e.put("sha256", sha);
                e.put("bytesOut", st.bytesOut);
                e.put("signed", st.signedEntries > 0);
                ledger.add(e);
                ok++;
                Log.note("  issued " + r.id() + " -> " + out.getFileName() + "  wm=" + wm.hex() + "  sha256=" + sha.substring(0, 16) + "…");
            } catch (Exception ex) {
                Log.quiet = prevQuiet;
                failed++;
                Log.warn("  FAILED " + r.id() + ": " + ex.getMessage());
            }
        }
        Log.quiet = prevQuiet;

        // Private ledger: the ONLY place id->identity lives. Keep it access-controlled, out of VCS.
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("tool", "antai");
        root.put("version", Main.versionString());
        root.put("input", in.getFileName().toString());
        root.put("inputSha256", inputSha);
        root.put("profile", base.profile);
        root.put("baseSeed", Long.toUnsignedString(baseSeed));
        root.put("watermarkMode", base.watermarkMode == null ? "long" : base.watermarkMode);
        root.put("issued", base.date);
        root.put("recipients", ledger);
        Path ledgerPath = outDir.resolve("ledger.json");
        Files.writeString(ledgerPath, JsonLite.write(root) + "\n", StandardCharsets.UTF_8);

        System.out.println("batch: " + ok + " issued, " + failed + " failed -> " + outDir);
        System.out.println("batch: private ledger (id->identity, keep access-controlled, do NOT ship) -> " + ledgerPath);
        System.out.println("batch: attribute a leak with: antai decode <leaked.jar> --secret <secret> --recipient <id>");
        return failed == 0 ? 0 : 1;
    }

    /** Stable base seed from input bytes + secret (reproducible across runs of the same batch). */
    static long deriveSeed(Path in, String secret) throws Exception {
        byte[] input = Files.readAllBytes(in);
        java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
        md.update(input);
        md.update(secret.getBytes(StandardCharsets.UTF_8));
        byte[] d = md.digest();
        long s = 0;
        for (int i = 0; i < 8; i++) s = (s << 8) | (d[i] & 0xffL);
        return s & Long.MAX_VALUE;   // unsigned-positive for --seed compatibility
    }

    /** CSV: optional header (id,name,company); id required, name/company optional (ledger-only). */
    static List<Recipient> parseCsv(Path csv) throws Exception {
        List<Recipient> out = new ArrayList<>();
        List<String> lines = Files.readAllLines(csv, StandardCharsets.UTF_8);
        boolean first = true;
        for (String raw : lines) {
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            String[] cols = line.split(",", -1);
            String c0 = cols[0].trim();
            if (first) {
                first = false;
                if (c0.equalsIgnoreCase("id") || c0.equalsIgnoreCase("recipient")) continue;  // header row
            }
            if (c0.isEmpty()) continue;
            String name = cols.length > 1 ? cols[1].trim() : "";
            String company = cols.length > 2 ? cols[2].trim() : "";
            out.add(new Recipient(c0, name, company));
        }
        return out;
    }

    /** Filename-safe recipient id (the raw id is still what binds into the watermark). */
    static String safe(String id) {
        String s = id.replaceAll("[^A-Za-z0-9._-]", "_");
        return s.isEmpty() ? "recipient" : (s.length() > 80 ? s.substring(0, 80) : s);
    }
}
