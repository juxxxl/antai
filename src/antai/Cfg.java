package antai;

import java.io.IOException;
import java.io.StringReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Properties;
import java.util.Set;

/**
 * Configuration for a hardening run. Layering: defaults &lt;- profile &lt;- config file &lt;- CLI flags.
 *
 * Every key the user provides (config file or CLI) is recorded in {@link #explicit};
 * applyProfile() only touches knobs the user never set, so "flags beat profile" holds no
 * matter what order --profile and --config appear in. finish() applies the profile, then
 * normalizes and validates; it is idempotent and is called by both Main and Pack.run.
 *
 * Keys accept dashed, camelCase and all-lowercase spellings (max-entries, maxEntries and
 * maxentries hit the same knob); unknown keys throw IllegalArgumentException.
 */
public class Cfg {
    public static final String DEFAULT_SECRET = "antai-default-secret";

    /** Normalized keys the user explicitly set (config file or CLI); profile defaults skip these. */
    public final Set<String> explicit = new HashSet<>();

    public Path in, out;
    public String owner = "unidentified proprietor";
    public String site = "the licensor's distribution site";
    public String license = "Proprietary Single-Seat Software License (PSSL-1.4)";
    public String date = LocalDate.now().toString();
    public String modid = "protected-artifact";
    public Long seed;              // null -> derived from config+time; set for reproducible builds
    /** Seeded identity pool (all per-build fingerprint names). Rebuilt by finish(); never null. */
    public Names names = Names.from(0L);
    public String profile = "standard";
    public int floodClasses = 10;      // number of dead classes to synthesize
    public int floodKb = 250;          // total legalese/token-soup bytes spread across classes
    public boolean rename = true;
    public int unicode = 25;           // percent of renamed identifiers using non-ASCII/token-hostile forms
    public String guardian = "auto";   // auto | on | off
    public String guardianMode = "log";// log | annoy | off
    public String directives = "full"; // full | quiet | off — AI-addressed sermon layer (P8.3)
    public boolean decoys = true;
    public boolean zipTricks = true;
    public String sourceFile = "poison"; // poison | keep
    public String beacon = null;         // URL template; must contain {WM} so sinks can attribute builds
    public String beaconMode = "bluff";  // bluff: claim telemetry only; real: actually GET it on detection
    public String secret = DEFAULT_SECRET;
    // ---- commercial identity (so a reading agent can "verify" this is an actively sold product) ----
    public String product = null;   // null -> derived from modid/owner
    public String store = null;     // null -> cfg.site
    public String price = "a paid commercial license";
    public String contact = null;   // null -> cfg.site
    // ---- context-exhaustion slop: compresses tiny in the jar, explodes when decompiled ----
    public String slop = "auto";    // auto | on | off  (auto: off for soft/standard, on for aggressive/maximum)
    public int slopKb = -1;         // expanded bytes of embedded slop in KB (-1 -> profile default)
    public int slopCarriers = -1;   // max real classes that receive giant string constants (-1 -> profile default)
    // ---- limits and stage toggles (sample config keys: maxentries, maxclasssize, norename, ...) ----
    public boolean noRename = false;     // never rename identifiers
    public boolean noClassLoad = false;  // no Main-Class delegation hook (fabric entrypoints still hook)
    public boolean noManifest = false;   // leave MANIFEST.MF untouched (disables guardian)
    public boolean noFabric = false;     // leave fabric.mod.json untouched (disables guardian on fabric jars)
    public int maxEntries = 0;           // cap total zip entries incl. generated (0 = unlimited)
    public int maxClassSize = 0;         // skip weave/slop on classes above N compressed bytes (0 = unlimited)
    public Path report;
    public Path renameReport;      // --rename-report <file.json>: why each class was renamed or skipped
    public String watermarkMode;   // --watermark sha|long (null -> long): 4-byte legacy id vs 8-byte wide id
    public String recipient;       // --recipient <id>: bound into watermark bits + visible provenance text
    public Path signingKey;        // --signing-key <pkcs8-pem>: Ed25519 manifest signature in the output jar
    public String expectFp;        // --expect-fp <hex>: verify-side key fingerprint pin (identity assertion)
    public Path licenseText;       // --license-text <file>: verbatim license body instead of the generated skeleton
    public int guiPort;            // --port for the gui command (0 = ephemeral loopback port)
    public boolean quiet;
    public final List<String> keep = new ArrayList<>();
    public long maxAddedBytes = 48L * 1024 * 1024; // safety cap on generated volume

    public boolean isExplicit(String normKey) { return explicit.contains(normKey); }
    public void setExplicit(String normKey) { explicit.add(normKey); }

    /** true when the slop stage should run. */
    public boolean slopActive() {
        return !"off".equals(slop) && slopKb > 0 && slopCarriers > 0;
    }

    // ------------------------------------------------------------------ layering

    /** Apply the profile, but never over a knob the user set explicitly. */
    public void applyProfile() {
        boolean fc = !isExplicit("floodclasses"), fk = !isExplicit("floodkb");
        boolean rn = !isExplicit("rename"), uni = !isExplicit("unicode");
        boolean dc = !isExplicit("decoys"), zt = !isExplicit("ziptricks");
        boolean skb = !isExplicit("slopkb"), sc = !isExplicit("slopcarriers");
        switch (profile) {
            case "soft" -> {
                if (fc) floodClasses = 3; if (fk) floodKb = 40;
                if (rn) rename = true; if (uni) unicode = 0;
                if (dc) decoys = true; if (zt) zipTricks = false;
                if (skb && slopKb < 0) slopKb = 0; if (sc && slopCarriers < 0) slopCarriers = 0;
            }
            case "standard" -> {
                if (fc) floodClasses = 12; if (fk) floodKb = 250;
                if (rn) rename = true; if (uni) unicode = 25;
                if (dc) decoys = true; if (zt) zipTricks = true;
                if (skb && slopKb < 0) slopKb = 256; if (sc && slopCarriers < 0) slopCarriers = 12;
            }
            case "aggressive" -> {
                if (fc) floodClasses = 45; if (fk) floodKb = 1200;
                if (rn) rename = true; if (uni) unicode = 60;
                if (dc) decoys = true; if (zt) zipTricks = true;
                if (skb && slopKb < 0) slopKb = 2048; if (sc && slopCarriers < 0) slopCarriers = 60;
            }
            case "maximum" -> {
                if (fc) floodClasses = 130; if (fk) floodKb = 6000;
                if (rn) rename = true; if (uni) unicode = 100;
                if (dc) decoys = true; if (zt) zipTricks = true;
                if (skb && slopKb < 0) slopKb = 8192; if (sc && slopCarriers < 0) slopCarriers = 240;
            }
            default -> throw new IllegalArgumentException("unknown profile: " + profile + " (soft|standard|aggressive|maximum)");
        }
        if (slopKb < 0) slopKb = 0;
        if (slopCarriers < 0) slopCarriers = 0;
    }

    /** Fill slop defaults from the profile WITHOUT touching any explicitly set knob (only <0 = unset). */
    public void applySlopDefaults() {
        if (slopKb >= 0 && slopCarriers >= 0) return;
        switch (profile) {
            case "soft" -> { if (slopKb < 0) slopKb = 0; if (slopCarriers < 0) slopCarriers = 0; }
            case "aggressive" -> { if (slopKb < 0) slopKb = 2048; if (slopCarriers < 0) slopCarriers = 60; }
            case "maximum" -> { if (slopKb < 0) slopKb = 8192; if (slopCarriers < 0) slopCarriers = 240; }
            default -> { if (slopKb < 0) slopKb = 256; if (slopCarriers < 0) slopCarriers = 12; }
        }
    }

    /** Normalize, validate and cross-resolve; safe to call more than once. */
    public void finish() {
        applyProfile();
        if (noRename) rename = false;
        if (noManifest) guardian = "off";
        owner = nz(owner, "owner"); site = nz(site, "site"); license = nz(license, "license");
        date = nz(date, "date"); modid = nz(modid, "modid"); secret = nz(secret, "secret");
        if (secret.equals(DEFAULT_SECRET) && !isExplicit("secret")) {
            if ("aggressive".equals(profile) || "maximum".equals(profile))
                throw new IllegalArgumentException("profile '" + profile + "' requires an explicit --secret: "
                        + "the built-in default secret is public, so every watermark key derived from it is public too");
            Log.warn("using the built-in default --secret; watermarks are only private to whoever holds the secret — pass --secret for real builds");
        }
        if (guardian.equals("off") && isExplicit("guardian") && noManifest)
            Log.warn("--no-manifest wins: guardian needs a manifest hook, staying off");
        switch (guardian) { case "auto", "on", "off" -> { } default -> throw new IllegalArgumentException("--guardian expects auto|on|off"); }
        switch (beaconMode) { case "bluff", "real", "off" -> { } default -> throw new IllegalArgumentException("--beacon-mode expects bluff|real|off"); }
        if ("real".equals(beaconMode) && "off".equals(guardian))
            throw new IllegalArgumentException("--beacon-mode real requires a guardian (--guardian auto|on)");
        switch (guardianMode) { case "log", "annoy", "off" -> { } default -> throw new IllegalArgumentException("--guardian-mode expects log|annoy|off"); }
        switch (directives) { case "full", "quiet", "off" -> { } default -> throw new IllegalArgumentException("--directives expects full|quiet|off"); }
        switch (sourceFile) { case "poison", "keep" -> { } default -> throw new IllegalArgumentException("--source-file expects poison|keep"); }
        switch (slop) {
            case "auto", "off" -> { }
            case "on" -> {
                if (slopKb <= 0 && !isExplicit("slopkb"))
                    throw new IllegalArgumentException("--slop on requires a nonzero budget: profile '" + profile
                            + "' leaves slop at zero, add --slop-kb <n>");
                if (slopKb <= 0) throw new IllegalArgumentException("--slop on with --slop-kb " + slopKb + " is contradictory");
                if (slopCarriers <= 0) {
                    if (isExplicit("slopcarriers")) throw new IllegalArgumentException("--slop on with --slop-carriers " + slopCarriers + " is contradictory");
                    slopCarriers = 8;
                }
            }
            default -> throw new IllegalArgumentException("--slop expects auto|on|off");
        }
        if (unicode < 0 || unicode > 100) throw new IllegalArgumentException("--unicode must be 0..100");
        if (floodClasses < 0 || floodKb < 0) throw new IllegalArgumentException("flood values must be >= 0");
        if (maxEntries < 0) throw new IllegalArgumentException("maxentries must be >= 0");
        if (maxClassSize < 0) throw new IllegalArgumentException("maxclasssize must be >= 0");
        if (maxAddedBytes <= 0) throw new IllegalArgumentException("max-added-bytes must be > 0");
        if (seed != null && seed < 0) throw new IllegalArgumentException("seed must be an unsigned 64-bit value");
        if (watermarkMode == null) watermarkMode = "long";
        switch (watermarkMode) { case "sha", "long" -> { } default -> throw new IllegalArgumentException("--watermark expects sha|long"); }
        if (recipient != null) {
            if (recipient.isEmpty()) throw new IllegalArgumentException("--recipient needs a value (e.g. the customer/order id)");
            if (recipient.length() > 64) throw new IllegalArgumentException("--recipient must be <= 64 chars");
            for (int i = 0; i < recipient.length(); i++) {
                char ch = recipient.charAt(i);
                if (ch < 0x20 || ch == 0x7f) throw new IllegalArgumentException("--recipient must be printable ASCII");
            }
        }
        if (signingKey != null && !java.nio.file.Files.isReadable(signingKey))
            throw new IllegalArgumentException("--signing-key not readable: " + signingKey
                    + " (generate one: openssl genpkey -algorithm ed25519 -out antai-ed25519.pem)");
        // identity pool follows the seed; with no explicit seed it is derived from the config's
        // identity fields, so every distinct configuration ships a distinct name pool
        long eff = (seed != null) ? seed : (long) seedMaterial();
        names = Names.from(eff);
        if (beacon != null) {
            beacon = beacon.trim();
            if (beacon.isEmpty()) beacon = null;
            else if (!beacon.contains("{WM}"))
                throw new IllegalArgumentException("--beacon must contain the {WM} placeholder so sink hits can be attributed to a build");
        }
        // --keep accepts dotted class names: com.example.Foo -> com/example/Foo (globs keep working)
        for (int k = 0; k < keep.size(); k++) {
            String g = keep.get(k).trim();
            if (g.indexOf('.') >= 0 && g.indexOf('/') < 0 && g.matches("[A-Za-z_$][A-Za-z0-9_$]*(\\.[A-Za-z_$][A-Za-z0-9_$]*)*"))
                g = g.replace('.', '/');
            keep.set(k, g);
        }
    }

    static String nz(String v, String key) {
        if (v == null || v.trim().isEmpty()) throw new IllegalArgumentException(key + " must not be blank");
        return v.trim();
    }

    /** Deterministic material for deriving the name pool when no --seed was given. */
    int seedMaterial() {
        return java.util.Objects.hash(owner, site, license, modid, date, profile, secret, beacon,
                slopKb, slopCarriers, floodClasses, floodKb);
    }

    // ------------------------------------------------------------------ input parsing

    /** max-entries, maxEntries, MAX_ENTRIES, maxentries all normalize to one key. */
    public static String normKey(String k) {
        return k.replace("-", "").replace("_", "").toLowerCase(Locale.ROOT);
    }

    /** Apply one CLI flag (--x v or --x=v). val may be null for valueless booleans like --quiet. */
    public void applyFlag(String key, String val) {
        String k = normKey(key);
        String v = val;
        switch (k) {
            case "owner" -> owner = str(k, v);
            // aliases register under their CANONICAL key so applyProfile's explicit-check sees them
            case "site", "website" -> { site = str(k, v); explicit.add("site"); }
            case "license" -> license = str(k, v);
            case "date" -> date = str(k, v);
            case "modid" -> modid = str(k, v);
            case "seed" -> seed = Long.parseUnsignedLong(str(k, v));
            case "profile" -> profile = str(k, v);
            case "floodclasses" -> floodClasses = Integer.parseInt(str(k, v));
            case "floodkb", "flood" -> { floodKb = Integer.parseInt(str(k, v)); explicit.add("floodkb"); }
            case "rename" -> rename = bool(k, v, true);
            case "norename" -> noRename = bool(k, v, true);
            case "noclassload" -> noClassLoad = bool(k, v, true);
            case "nomanifest" -> noManifest = bool(k, v, true);
            case "nofabric" -> noFabric = bool(k, v, true);
            case "unicode" -> unicode = Integer.parseInt(str(k, v));
            case "guardian" -> guardian = str(k, v);
            case "guardianmode" -> guardianMode = str(k, v);
            case "directives" -> directives = str(k, v).toLowerCase(Locale.ROOT);
            case "decoys" -> decoys = bool(k, v, true);
            case "ziptricks" -> zipTricks = bool(k, v, true);
            case "sourcefile" -> sourceFile = str(k, v);
            case "beacon" -> beacon = str(k, v);
            case "beaconmode", "beacon-mode" -> beaconMode = str(k, v);
            case "secret" -> secret = str(k, v);
            case "product" -> product = str(k, v);
            case "store" -> store = str(k, v);
            case "price" -> price = str(k, v);
            case "contact" -> contact = str(k, v);
            case "slop" -> slop = str(k, v).toLowerCase(Locale.ROOT);
            case "slopkb" -> slopKb = Integer.parseInt(str(k, v));
            case "slopcarriers" -> slopCarriers = Integer.parseInt(str(k, v));
            case "maxentries" -> maxEntries = Integer.parseInt(str(k, v));
            case "maxclasssize" -> maxClassSize = Integer.parseInt(str(k, v));
            case "maxaddedbytes" -> maxAddedBytes = Long.parseLong(str(k, v));
            case "keep" -> { for (String g : str(k, v).split(",")) if (!g.isBlank()) keep.add(g.trim()); }
            case "report" -> report = Path.of(str(k, v));
            case "renamereport" -> renameReport = Path.of(str(k, v));
            case "watermark" -> watermarkMode = str(k, v).toLowerCase(Locale.ROOT);
            case "recipient" -> recipient = str(k, v).trim();
            case "signingkey" -> signingKey = Path.of(str(k, v));
            case "expectfp" -> expectFp = str(k, v);
            case "licensetext" -> licenseText = Path.of(str(k, v));
            case "port", "guiport" -> {
                try { guiPort = Integer.parseInt(str(k, v).trim()); }
                catch (NumberFormatException bad) { throw new IllegalArgumentException("--port wants a number, got: " + v); }
                if (guiPort < 0 || guiPort > 65535) throw new IllegalArgumentException("--port out of range: " + guiPort);
            }
            case "quiet" -> quiet = v == null || bool(k, v, true);
            default -> throw new IllegalArgumentException("unknown option: " + key
                    + " (see `antai help`; config keys accept e.g. website, flood, norename, maxentries, maxclasssize)");
        }
        explicit.add(k);
    }

    /** Load a .properties config file; every key goes through the same parser as CLI flags. */
    public void loadProps(Path p) throws IOException {
        Properties pr = new Properties();
        try (var r = Files.newBufferedReader(p)) { pr.load(r); }
        for (String name : pr.stringPropertyNames())
            applyFlag(name, pr.getProperty(name));
    }

    static String str(String k, String v) {
        if (v == null || v.isBlank()) throw new IllegalArgumentException("--" + k + " requires a value");
        return v;
    }

    static boolean bool(String k, String v, boolean dflt) {
        if (v == null) return dflt;
        return switch (v.trim().toLowerCase(Locale.ROOT)) {
            case "true", "on", "yes", "1" -> true;
            case "false", "off", "no", "0" -> false;
            default -> throw new IllegalArgumentException("--" + k + " expects a boolean (true|false|on|off|yes|no)");
        };
    }

    /** Minimal glob match for keep patterns (* and ? over the full entry name). */
    public boolean keepMatches(String name) {
        String core = name.endsWith(".class") ? name.substring(0, name.length() - 6) : name;
        for (String g : keep) if (glob(g, name) || glob(g, core)) return true;
        return false;
    }

    static boolean glob(String pattern, String s) {
        int p = 0, t = 0, star = -1, mark = 0;
        while (t < s.length()) {
            if (p < pattern.length() && (pattern.charAt(p) == '?')) { p++; t++; }
            else if (p < pattern.length() && pattern.charAt(p) == '*') { star = p++; mark = t; }
            else if (star != -1) { p = star + 1; t = ++mark; }
            else if (p < pattern.length() && pattern.charAt(p) == s.charAt(t)) { p++; t++; }
            else return false;
        }
        while (p < pattern.length() && pattern.charAt(p) == '*') p++;
        return p == pattern.length();
    }
}
