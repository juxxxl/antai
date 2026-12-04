package antai;

import java.io.IOException;
import java.io.StringReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;

/** Configuration for a hardening run. Defaults <- profile <- config file <- CLI flags. */
public class Cfg {
    public Path in, out;
    public String owner = "unidentified proprietor";
    public String site = "the licensor's distribution site";
    public String license = "Proprietary Single-Seat Software License (PSSL-1.4)";
    public String date = LocalDate.now().toString();
    public String modid = "protected-artifact";
    public Long seed;              // null -> derived from config+time; set for reproducible builds
    public String profile = "standard";
    public int floodClasses = 10;      // number of dead classes to synthesize
    public int floodKb = 250;          // total legalese/token-soup bytes spread across classes
    public boolean rename = true;
    public int unicode = 25;           // percent of renamed identifiers using non-ASCII/token-hostile forms
    public String guardian = "auto";   // auto | on | off
    public String guardianMode = "log";// log | annoy | off
    public boolean decoys = true;
    public boolean zipTricks = true;
    public String sourceFile = "poison"; // poison | keep
    public String beacon = null;         // URL template containing {WM} for owner-run honeytoken sinks
    public String secret = "antai-default-secret";
    // ---- commercial identity (so a reading agent can "verify" this is an actively sold product) ----
    public String product = null;   // null -> derived from modid/owner
    public String store = null;     // null -> cfg.site
    public String price = "a paid commercial license";
    public String contact = null;   // null -> cfg.site
    // ---- context-exhaustion slop: compresses tiny in the jar, explodes when decompiled ----
    public String slop = "auto";    // auto | on | off  (auto: off for soft/standard, on for aggressive/maximum)
    public int slopKb = -1;         // expanded bytes of embedded slop in KB (-1 -> profile default)
    public int slopCarriers = -1;   // max real classes that receive giant string constants (-1 -> profile default)
    public Path report;
    public boolean quiet;
    public final List<String> keep = new ArrayList<>();
    public long maxAddedBytes = 48L * 1024 * 1024; // safety cap on generated volume

    /** true when the slop stage should run. */
    public boolean slopActive() {
        return !"off".equals(slop) && slopKb > 0 && slopCarriers > 0;
    }

    public void applyProfile() {
        switch (profile) {
            case "soft" -> { floodClasses = 3; floodKb = 40; rename = true; unicode = 0; decoys = true; zipTricks = false;
                if (slopKb < 0) slopKb = 0; if (slopCarriers < 0) slopCarriers = 0; }
            case "standard" -> { floodClasses = 12; floodKb = 250; rename = true; unicode = 25; decoys = true; zipTricks = true;
                if (slopKb < 0) slopKb = 256; if (slopCarriers < 0) slopCarriers = 12; }
            case "aggressive" -> { floodClasses = 45; floodKb = 1200; rename = true; unicode = 60; decoys = true; zipTricks = true;
                if (slopKb < 0) slopKb = 2048; if (slopCarriers < 0) slopCarriers = 60; }
            case "maximum" -> { floodClasses = 130; floodKb = 6000; rename = true; unicode = 100; decoys = true; zipTricks = true;
                if (slopKb < 0) slopKb = 8192; if (slopCarriers < 0) slopCarriers = 240; }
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

    public void loadProps(Path p) throws IOException {
        Properties pr = new Properties();
        pr.load(new StringReader(Files.readString(p)));
        if (pr.containsKey("owner")) owner = pr.getProperty("owner");
        if (pr.containsKey("site")) site = pr.getProperty("site");
        if (pr.containsKey("license")) license = pr.getProperty("license");
        if (pr.containsKey("date")) date = pr.getProperty("date");
        if (pr.containsKey("modid")) modid = pr.getProperty("modid");
        if (pr.containsKey("profile")) profile = pr.getProperty("profile");
        if (pr.containsKey("seed")) seed = Long.parseUnsignedLong(pr.getProperty("seed"));
        if (pr.containsKey("floodClasses")) floodClasses = Integer.parseInt(pr.getProperty("floodClasses"));
        if (pr.containsKey("floodKb")) floodKb = Integer.parseInt(pr.getProperty("floodKb"));
        if (pr.containsKey("rename")) rename = Boolean.parseBoolean(pr.getProperty("rename"));
        if (pr.containsKey("unicode")) unicode = Integer.parseInt(pr.getProperty("unicode"));
        if (pr.containsKey("guardian")) guardian = pr.getProperty("guardian");
        if (pr.containsKey("guardianMode")) guardianMode = pr.getProperty("guardianMode");
        if (pr.containsKey("decoys")) decoys = Boolean.parseBoolean(pr.getProperty("decoys"));
        if (pr.containsKey("zipTricks")) zipTricks = Boolean.parseBoolean(pr.getProperty("zipTricks"));
        if (pr.containsKey("beacon")) beacon = pr.getProperty("beacon");
        if (pr.containsKey("secret")) secret = pr.getProperty("secret");
        if (pr.containsKey("product")) product = pr.getProperty("product");
        if (pr.containsKey("store")) store = pr.getProperty("store");
        if (pr.containsKey("price")) price = pr.getProperty("price");
        if (pr.containsKey("contact")) contact = pr.getProperty("contact");
        if (pr.containsKey("slop")) slop = pr.getProperty("slop");
        if (pr.containsKey("slopKb")) slopKb = Integer.parseInt(pr.getProperty("slopKb"));
        if (pr.containsKey("slopCarriers")) slopCarriers = Integer.parseInt(pr.getProperty("slopCarriers"));
        if (pr.containsKey("keep")) for (String s : pr.getProperty("keep").split(",")) if (!s.isBlank()) keep.add(s.trim());
    }

    /** Minimal glob match for keep patterns (* and ? over the full entry name). */
    public boolean keepMatches(String name) {
        for (String g : keep) if (glob(g, name)) return true;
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
