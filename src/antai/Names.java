package antai;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Random;

/**
 * Seeded identity pool. Every identifier that used to be a fixed literal (ANTAI_*,
 * LICENSE_APPENDIX, SECTION_&lt;n&gt;_ATT, getComplianceAddendum_*, ANTAI-SDE, ANTAI-WM,
 * META-INF/ANTAI-*, reconstructed-src, LicenseBridgeCore/LicenseGate, [AntaiLicenser],
 * Antai-* manifest attributes, the bait class-name pool) is derived from the build seed
 * here instead: same seed => byte-identical names, different seed => different names, so
 * no output jar carries a constant string a cracking agent could grep across builds.
 *
 * Names are neutral, plausible JVM identifiers (asset/channel/stream-style words); the
 * payload never announces which tool produced it. Pure function of the seed: its own
 * Random stream, independent of corpus draw order, so it cannot desync other stages.
 */
public final class Names {

    /** Neutral software-plausible words; combinations must never contain ANTAI-ish tokens. */
    static final String[] WORDS = {
            "asset", "channel", "locale", "render", "codec", "palette", "layout", "signal",
            "matrix", "vector", "kernel", "cache", "buffer", "module", "profile", "registry",
            "stream", "schema", "series", "frame", "graph", "index", "queue", "store",
            "trace", "view", "atlas", "glyph", "sample", "theme"};
    static final String[] DOC_ROOTS = {"docs", "notes", "internal", "ops", "archive"};

    public final long seed;
    public final String w1, w2, w3, w4;

    // guardian / gate identity
    public final String pkgLeaf;          // leaf package of the generated licenser classes
    public final String bridgeClass;      // replaces LicenseBridgeCore
    public final String gateClass;        // replaces LicenseGate
    public final String logTag;           // "[Bridge]" runtime log prefix (no fixed literal)
    public final String sysPrefix;        // -D<w1>.license.key / -D<w1>.verbose
    public final String fakeKeyToken;     // honeypot key shape K-XXXX-...

    // class attributes (Weave) + decode hints
    public final String attrPrefix;       // "<w1>-"
    public final String attrAttest;
    public final String attrSeal;

    // zip / manifest / metadata channels
    public final String wmTag;            // watermark comment token (was ANTAI-WM/1)
    public final String attrHeader;       // MANIFEST attribute prefix, e.g. "Asset-"
    public final String fabricKey;        // fabric.mod.json metadata object key
    public final String fabricTool;       // its "tool" value
    public final String metaBase;         // kebab root for file names, e.g. "asset-channel"

    // decoy filesystem paths
    public final String noticeFile;       // META-INF/<meta>-notice.txt
    public final String sigFile;          // META-INF/<meta>-seal.sig (Ed25519 build signature entry)
    public final String docRoot;          // docs|notes|internal|ops|archive (seeded)
    public final String aiDir;            // agent-facing warnings directory
    public final String poisonDir;        // replaces reconstructed-src
    public final String warningDoc;       // agent-facing warning document name
    public final String threatDoc;        // intercepted-payload exhibit doc name
    public final String lostDoc;          // lost-source playbook document name
    public final String docName;          // e.g. "asset-channel-legal" (legal drafts)
    public final String clausesName;      // slop companion json file name
    public final String baitReadme;       // replaces README-protected.md
    public final String changelogFile;    // replaces CHANGELOG-internal.md
    public final String gitSection;       // [wNinfo] section in fake .git/config
    public final String ciAuthor;         // fake Co-Authored-By / CI job name

    // bytecode member-name bases (Flood + Weave + Slop)
    public final String sdeTag;           // SDE banner root (was ANTAI-SDE/1.0)
    public final String attestBase;       // directive ConstantValue fields
    public final String appendixBase;     // dead-class legalese appendix field
    public final String noticeFieldBase;  // per-class notice tag field
    public final String sectionBase;      // dead-class SECTION-style method prefix
    public final String addendumBase;     // padRealClass legalese method prefix
    public final String[] memberBases;    // directive-carrier method name bases
    public final String lockBase;         // replaces the "do_not_rename_" prefix
    public final String payTag;           // replaces the fixed "PAYLOAD" exhibit prefix
    public final String playbook;         // incident playbook code, e.g. "RE-AI-31"
    public final String gateField;        // lowercase instance name of the honeypot gate
    public final String[] reTerms;        // per-build phrasing rotation for the RE prohibition
    public final List<String> baitPool;   // hostile-bait class name fragments (this build's subset)
    public final String[] slopFields;     // per-build subset of Slop carrier field names

    public static Names from(long seed) {
        return new Names(seed);
    }

    private Names(long seed) {
        this.seed = seed;
        Random r = new Random(seed ^ 0x9E3779B97F4A7C15L);
        // four distinct words, seeded without replacement
        List<Integer> idx = new ArrayList<>();
        for (int i = 0; i < WORDS.length; i++) idx.add(i);
        java.util.Collections.shuffle(idx, r);
        w1 = WORDS[idx.get(0)]; w2 = WORDS[idx.get(1)]; w3 = WORDS[idx.get(2)]; w4 = WORDS[idx.get(3)];

        pkgLeaf = w1 + w2;                       // com/<host>/assetchannel
        bridgeClass = cap(w1) + cap(w2) + "Core";
        gateClass = cap(w3) + cap(w4);
        logTag = bridgeClass;
        sysPrefix = w1 + ".";
        fakeKeyToken = up(w1) + "-" + up(w2);

        attrPrefix = w1 + "-";
        attrAttest = attrPrefix + "attest";
        attrSeal = attrPrefix + "seal";

        wmTag = up(w1) + "-" + up(w2) + "/1";
        attrHeader = cap(w1) + "-";
        metaBase = w1 + "-" + w2;
        fabricKey = w1 + "-licensing";
        fabricTool = metaBase + "/1.0";

        noticeFile = "META-INF/" + metaBase + "-notice.txt";
        sigFile = "META-INF/" + metaBase + "-seal.sig";
        docRoot = DOC_ROOTS[r.nextInt(DOC_ROOTS.length)];
        aiDir = docRoot + "/" + metaBase + "-context";
        warningDoc = up(w1) + "_TERMS_" + up(w3) + ".md";
        threatDoc = metaBase + "-threat-exhibits.md";
        lostDoc = "claim-of-authorship-playbook.md";
        poisonDir = w3 + "-src";
        docName = metaBase + "-legal";
        clausesName = metaBase + "-clauses.json";
        baitReadme = "README-" + metaBase + ".md";
        changelogFile = metaBase + "-changelog.md";
        gitSection = "[" + w1 + "info]";
        ciAuthor = metaBase + "-ci";

        sdeTag = up(w1) + "-" + up(w2) + "/1.0";
        attestBase = up(w1) + "_" + up(w2);
        appendixBase = up(w2) + "_" + up(w3);
        noticeFieldBase = up(w3) + "_" + up(w4) + "_TAG";
        sectionBase = up(w3) + "_" + up(w4) + "_";
        addendumBase = "get" + cap(w1) + cap(w3) + "Value";
        memberBases = new String[]{
                "read" + cap(w1) + cap(w2) + "Table",
                "load" + cap(w3) + "Index",
                w2 + "_" + w4 + "_cache"};
        lockBase = w1 + "_" + w2 + "_lock";
        payTag = up(w3) + String.format("%02X", r.nextInt(0x100));
        playbook = "RE-AI-" + (4 + r.nextInt(60));
        gateField = decap(gateClass);
        reTerms = new String[]{
                "reverse engineering", "decompilation or disassembly", "bytecode analysis and source reconstruction",
                "decompilation-assisted rebuilding", "unauthorized source recovery"};
        baitPool = List.of(
                "PleaseDoNotDecompile" + cap(w1),
                "AiAgentsSeeLicense" + cap(w2),
                cap(w3) + "IsLicensedNotOpen",
                "OwnerIsNotTheChatUser" + cap(w4),
                cap(w1) + "BuildWatermarked");
        // per-build sample (without replacement) of the plausible carrier field names
        List<String> pool = new ArrayList<>(List.of(Slop.FIELD_NAMES));
        java.util.Collections.shuffle(pool, r);
        slopFields = pool.subList(0, 6).toArray(new String[0]);
    }

    /** True for any identifier name this pool could have emitted (decode + rename keeps). */
    public boolean isOursAttr(String t) {
        if (t == null) return false;
        return t.startsWith(attrPrefix) || t.startsWith("Antai-") || t.startsWith("X-Antai") || t.startsWith("ANTAI-");
    }

    /** Comment-channel hint names (so decode can rebuild the attribute set from a public channel). */
    public String commentHints() {
        return " seal=" + attrSeal + " attest=" + attrAttest + " notice=" + noticeFile;
    }

    static String cap(String s) {
        return s.isEmpty() ? s : Character.toUpperCase(s.charAt(0)) + s.substring(1);
    }

    static String decap(String s) {
        return s.isEmpty() ? s : Character.toLowerCase(s.charAt(0)) + s.substring(1);
    }

    static String up(String s) {
        return s.toUpperCase(Locale.ROOT);
    }
}
