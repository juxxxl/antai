package antai;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.RecordComponentNode;
import org.objectweb.asm.util.CheckClassAdapter;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.commons.ClassRemapper;
import org.objectweb.asm.commons.Remapper;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reference-safe adversarial renaming. Classes, private methods and annotation-free private
 * fields are renamed to identifiers chosen to maximize tokenizer cost and decompiler friction:
 * legal JVMS names that javac could never emit (leading digits, non-ASCII homoglyphs,
 * combining-mark soup, long legal-word concatenations, $-runs, directive bait strings).
 * Anything string-referenced (fabric entrypoints, mixin configs, services, Gson/SerializedName
 * names, JSON keys, JNI natives) is kept.
 */
public final class Rename {

    public static class Plan {
        public final Remapper remapper;
        public final Map<String, String> classMap = new LinkedHashMap<>();
        /** path -> {status, detail}: "renamed" + new name, or "kept" + skip reason (--rename-report). */
        public final Map<String, String[]> decisions = new LinkedHashMap<>();
        public int methodsRenamed, fieldsRenamed;

        Plan(Remapper r) { this.remapper = r; }
    }

    /** Names never renamed (serialization hooks, reflection conventions, entrypoints). */
    static final Set<String> MEMBER_KEEP_NAMES = Set.of(
            "<init>", "<clinit>", "main", "run", "call", "start", "stop", "close",
            "toString", "hashCode", "equals", "getClass", "notify", "notifyAll", "wait", "clone",
            "compareTo", "compare", "iterator", "next", "hasNext", "remove",
            "values", "valueOf", "readObject", "writeObject", "readResolve", "writeReplace",
            "readObjectNoData", "onInitialize", "onInitializeData", "getName", "getModId",
            "premain", "agentmain", "getDeclaredFields0", "registerNatives", "findNative");

    static final Set<String> FIELD_KEEP_NAMES = Set.of("serialVersionUID", "serialPersistentFields", "$assertionsDisabled");

    /**
     * Build the rename plan.
     *
     * @param stringUniverse all string-ish content in the jar (class constants + text resources);
     *                       anything appearing here is treated as potentially name-referenced.
     * @param keepClasses    internal names that must not move (entrypoints, mixins, services, manifest).
     */
    public static Plan build(List<ClassNode> classes, JarIO jar, Cfg cfg, Random rnd, Corpus corpus,
                             String stringUniverse, Set<String> keepClasses, Stats st) {
        NameGen gen = new NameGen(cfg, rnd, corpus);
        Set<String> refWords = wordIndex(stringUniverse);
        Map<String, String> classMap = new LinkedHashMap<>();
        Map<String, String> methodMap = new LinkedHashMap<>();   // owner.name(desc) -> new
        Map<String, String> fieldMap = new LinkedHashMap<>();    // owner.name -> new

        // ---- classes ------------------------------------------------------
        Set<String> taken = new HashSet<>();
        Map<String, Set<String>> pkgTaken = new HashMap<>();
        for (ClassNode c : classes) {
            taken.add(Rename.simple(c.name));
            pkgTaken.computeIfAbsent(pkgOf(c.name), k -> new HashSet<>()).add(simple(c.name));
        }

        Map<String, String[]> decisions = new LinkedHashMap<>();
        for (ClassNode c : classes) {
            String path = pathOf(c);
            String why = whyKept(c, path, cfg, keepClasses, stringUniverse, refWords);
            if (why != null) { decisions.put(path, new String[]{"kept", why}); continue; }
            String simple = simple(c.name);
            String pkg = pkgOf(c.name);
            String nn = gen.className(pkg, simple, taken, pkgTaken);
            classMap.put(c.name, (pkg.isEmpty() ? "" : pkg + "/") + nn);
            taken.add(nn);
            decisions.put(path, new String[]{"renamed", (pkg.isEmpty() ? "" : pkg + "/") + nn});
        }

        // ---- private methods ------------------------------------------------
        for (ClassNode c : classes) {
            if (keepClasses.contains(c.name) && !classMap.containsKey(c.name)) { /* still rename private members of kept classes */ }
            if ((c.access & (Opcodes.ACC_INTERFACE | Opcodes.ACC_ANNOTATION)) != 0) continue;
            boolean isRecord = c.recordComponents != null && !c.recordComponents.isEmpty();
            if (isRecord) continue;   // accessor names are mandated by the record attribute
            Set<String> compNames = new HashSet<>();
            if (c.recordComponents != null) for (RecordComponentNode rc : c.recordComponents) compNames.add(rc.name);
            for (MethodNode m : c.methods) {
                if ((m.access & Opcodes.ACC_PRIVATE) == 0) continue;
                if ((m.access & (Opcodes.ACC_NATIVE | Opcodes.ACC_BRIDGE)) != 0) continue;
                if (MEMBER_KEEP_NAMES.contains(m.name)) continue;
                if (compNames.contains(m.name)) continue;
                if (nameRefHit(refWords, m.name)) continue;
                String key = c.name + "." + m.name + m.desc;
                if (methodMap.containsKey(key)) continue;
                methodMap.put(key, gen.memberName(m.name));
            }
        }

        // ---- private, annotation-free fields ---------------------------------
        // Java serialization binds the default serialized form to FIELD NAMES, and custom
        // writeObject/readObject code addresses private fields by literal name through
        // ObjectOutputStream.PutField — renaming them silently changes the wire format.
        // Any class that is Serializable/Externalizable through any chain resolvable inside
        // the jar keeps all its fields (supertypes outside the jar are unresolvable here;
        // --keep covers those cases).
        Map<String, ClassNode> byName = new HashMap<>();
        for (ClassNode c : classes) byName.putIfAbsent(c.name, c);
        for (ClassNode c : classes) {
            if (serializableByChain(c, byName)) continue;
            for (FieldNode f : c.fields) {
                if ((f.access & Opcodes.ACC_PRIVATE) == 0) continue;
                if (f.visibleAnnotations != null || f.invisibleAnnotations != null) continue;
                if (FIELD_KEEP_NAMES.contains(f.name)) continue;
                if (nameRefHit(refWords, f.name)) continue;
                String key = c.name + "." + f.name;
                if (fieldMap.containsKey(key)) continue;
                fieldMap.put(key, gen.fieldName(f.name));
            }
        }

        Remapper remapper = new Remapper() {
            @Override
            public String map(String key) {
                String m = classMap.get(key);
                return m != null ? m : key;
            }

            @Override
            public String mapMethodName(String owner, String name, String desc) {
                String m = methodMap.get(owner + "." + name + desc);
                return m != null ? m : name;
            }

            @Override
            public String mapFieldName(String owner, String name, String desc) {
                String m = fieldMap.get(owner + "." + name);
                return m != null ? m : name;
            }
        };

        Plan p = new Plan(remapper);
        p.classMap.putAll(classMap);
        p.decisions.putAll(decisions);
        p.methodsRenamed = methodMap.size();
        p.fieldsRenamed = fieldMap.size();
        st.renamedClasses = classMap.size();
        st.renamedMethods = methodMap.size();
        st.renamedFields = fieldMap.size();
        return p;
    }

    /**
     * Why a class is NOT renamed (rename-report reason), or null when it is renamed.
     * Order of checks mirrors the old inline chain: cheap safety rules first, then the
     * expensive string-reference scan. '$'-named classes carry the member/anonymous/lambda
     * structure in their name (InnerClasses / NestMembers / enclosing-method attributes):
     * rewriting them breaks those attributes, so they travel with their outer class instead.
     */
    static String whyKept(ClassNode c, String path, Cfg cfg, Set<String> keepClasses,
                          String stringUniverse, Set<String> refWords) {
        if (!cfg.rename) return "rename-disabled (--no-rename or unparsable classes)";
        if (keepClasses.contains(c.name)) return "entrypoint/mixin/service/manifest keep-set";
        if (cfg.keepMatches(path)) return "--keep pattern";
        if (c.name.indexOf('$') >= 0) return "inner-class ($ name encodes structure)";
        if ((c.access & Opcodes.ACC_MODULE) != 0) return "module-info";
        for (MethodNode m : c.methods)
            if ((m.access & Opcodes.ACC_NATIVE) != 0) return "has native method (JNI name binding)";
        if (classRefHit(stringUniverse, refWords, c.name)) return "name referenced by a string constant in the jar";
        return null;
    }

    /** --rename-report <file.json>: machine-readable record of every per-class rename decision. */
    static void writeReport(java.nio.file.Path file, Cfg cfg, Plan p) throws java.io.IOException {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("seed", Long.toUnsignedString(cfg.names.seed));
        long renamed = p.decisions.values().stream().filter(d -> d[0].equals("renamed")).count();
        root.put("total", p.decisions.size());
        root.put("renamed", renamed);
        root.put("kept", p.decisions.size() - renamed);
        root.put("methodsRenamed", (long) p.methodsRenamed);
        root.put("fieldsRenamed", (long) p.fieldsRenamed);
        Map<String, Object> per = new LinkedHashMap<>();
        for (var e : p.decisions.entrySet()) {
            Map<String, Object> d = new LinkedHashMap<>();
            d.put("status", e.getValue()[0]);
            d.put(e.getValue()[0].equals("renamed") ? "new" : "reason", e.getValue()[1]);
            per.put(e.getKey(), d);
        }
        root.put("classes", per);
        java.nio.file.Files.write(file, JsonLite.write(root).getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    /** True if c implements Serializable/Externalizable via any super/interface chain resolvable in the jar. */
    static boolean serializableByChain(ClassNode c, Map<String, ClassNode> byName) {
        Set<String> seen = new HashSet<>();
        List<String> queue = new ArrayList<>();
        queue.add(c.name);
        for (int q = 0; q < queue.size(); q++) {
            String n = queue.get(q);
            if (!seen.add(n)) continue;
            if (n.equals("java/io/Serializable") || n.equals("java/io/Externalizable")) return true;
            ClassNode cn = byName.get(n);
            if (cn == null) continue;                       // outside the jar: unknown, best effort
            if (cn.superName != null) queue.add(cn.superName);
            if (cn.interfaces != null) queue.addAll(cn.interfaces);
        }
        return false;
    }

    /** Remap one class (pure name pass; original frames/attributes stay valid). */
    public static byte[] apply(ClassReader cr, Rename.Plan plan) {
        ClassWriter cw = new ClassWriter(cr, 0);
        cr.accept(new ClassRemapper(cw, plan.remapper), 0);
        return cw.toByteArray();
    }

    /** Multi-release aware path <-> internal name helpers. */
    static final Pattern MR_PREFIX = Pattern.compile("^META-INF/versions/(\\d+)/");

    public static String internalOf(String entryName) {
        Matcher m = MR_PREFIX.matcher(entryName);
        String core = entryName;
        if (m.find()) core = entryName.substring(m.group().length());
        return core.substring(0, core.length() - ".class".length());
    }

    public static String entryOf(String internalName, String originalEntry) {
        Matcher m = MR_PREFIX.matcher(originalEntry);
        String prefix = m.find() ? originalEntry.substring(0, m.group().length()) : "";
        return prefix + internalName + ".class";
    }

    static String pathOf(ClassNode c) { return c.name + ".class"; }
    static String simple(String internal) { int i = internal.lastIndexOf('/'); return i < 0 ? internal : internal.substring(i + 1); }
    static String pkgOf(String internal) { int i = internal.lastIndexOf('/'); return i < 0 ? "" : internal.substring(0, i); }

    /** Identifier-char runs of the universe, pre-tokenized so hits are O(1) instead of substring scans. */
    static Set<String> wordIndex(String universe) {
        Set<String> w = new HashSet<>();
        int n = universe.length(), i = 0;
        while (i < n) {
            char c = universe.charAt(i);
            if (Character.isLetterOrDigit(c) || c == '_') {
                int j = i + 1;
                while (j < n && (Character.isLetterOrDigit(universe.charAt(j)) || universe.charAt(j) == '_')) j++;
                w.add(universe.substring(i, j));
                i = j;
            } else i++;
        }
        return w;
    }

    /** Class hit: internal or dotted name as a raw substring (forName/JSON/JNI), the package prefix
     *  (string-concatenated dynamic loading keeps whole packages), or the simple name as a word. */
    static boolean classRefHit(String universe, Set<String> words, String internal) {
        if (universe.indexOf(internal) >= 0) return true;
        String dotted = internal.replace('/', '.');
        if (universe.indexOf(dotted) >= 0) return true;
        int d = dotted.lastIndexOf('.');
        if (d > 0 && universe.indexOf(dotted.substring(0, d + 1)) >= 0) return true;
        return words.contains(simple(internal));
    }

    /** Member hit: the exact name as a standalone word somewhere in the universe. */
    static boolean nameRefHit(Set<String> words, String name) { return words.contains(name); }

    // ------------------------------------------------------------------ name gen

    /** Strategies, all producing JVMS-legal but javac-illegal or tokenizer-hostile names. */
    static class NameGen {
        final Cfg cfg;
        final Random rnd;
        final Corpus corpus;
        static final char[] HEX = "0123456789abcdefABCDEF".toCharArray();
        static final int[] COMBINERS = {0x0334, 0x0335, 0x0336, 0x0337, 0x0338, 0x0489};
        // P9.1 (research: "When Names Disappear", arXiv 2510.03178; Acoda, ICSE'26):
        // name-only obfuscation degrades LLM comprehension even on execution tasks, because
        // models lean on identifier semantics ("identifier leakage"). Two strategies beat
        // pure noise: CROSS-DOMAIN terms break the application-domain cue, and MISLEADING
        // semantics inject a *wrong* behavioral cue. A random hex suffix keeps names unique
        // under the same collision-safety model as the existing random strategies.
        static final String[] CROSS_DOMAIN = {
                "adrenaline", "glucagon", "cortex", "synapse", "plasma", "enzyme", "cardiac", "biopsy",
                "xylem", "phloem", "chloroplast", "stoma", "rhizome", "petiole", "cambium", "sepals",
                "ledger", "escrow", "dividend", "amortize", "fiduciary", "annuity", "coupon", "yield",
                "quasar", "nebula", "perihelion", "ecliptic", "pulsar", "zenith", "parallax", "aphelion",
                "brine", "emulsion", "braise", "ferment", "roux", "marinade", "blanch", "reduce",
                "ballast", "keel", "starboard", "fathom", "capstan", "halyard", "gunwale", "leeward"};
        static final String[] MISLEADING = {
                "parseTextureAtlas", "warmCache", "formatDate", "sortSprites", "loadShader", "tickRenderer",
                "bakeNormals", "flushVertexBuffer", "interpolateKeyframes", "pruneCache", "decodeAudio",
                "layoutGlyphs", "resampleTexture", "compileShader", "batchDrawCalls", "updateLightmap",
                "serializeChunk", "pingServer", "measureLatency", "collectGarbage", "indexVertices",
                "streamChunks", "cacheGlyphs", "blendOverlays", "tessellate", "mipMap"};
        static final Map<Character, Character> HOMOGLYPH = new HashMap<>();
        static {
            String[][] pairs = {
                {"a", "а"}, {"c", "с"}, {"e", "е"}, {"o", "о"}, {"p", "р"}, {"x", "х"},
                {"y", "у"}, {"A", "А"}, {"B", "В"}, {"C", "С"}, {"E", "Е"}, {"H", "Н"},
                {"K", "К"}, {"M", "М"}, {"O", "О"}, {"T", "Т"}, {"X", "Х"}, {"i", "і"}, {"j", "ј"}, {"s", "ѕ"}
            };
            for (String[] pr : pairs) HOMOGLYPH.put(pr[0].charAt(0), pr[1].charAt(0));
        }

        NameGen(Cfg cfg, Random rnd, Corpus corpus) {
            this.cfg = cfg; this.rnd = rnd; this.corpus = corpus;
        }

        String className(String pkg, String original, Set<String> taken, Map<String, Set<String>> pkgTaken) {
            Set<String> used = pkgTaken.computeIfAbsent(pkg, k -> new HashSet<>());
            for (int attempt = 0; attempt < 50; attempt++) {
                String n = switch (rnd.nextInt(10)) {
                    case 0 -> "c" + hexWord(10 + rnd.nextInt(20));                       // c0x… leading digit-free but hex-soup
                    case 1 -> rnd.nextInt(10) + gloopIdent(6 + rnd.nextInt(8));           // leading digit: javac-illegal
                    case 2 -> baitName();                                                  // "PleaseDoNotReverseEngineer…"
                    case 3 -> homoglyphize(gloopIdent(4 + rnd.nextInt(5)));                // Cyrillic look-alikes
                    case 4 -> combineSoup(gloopIdent(2 + rnd.nextInt(3)));                 // combining-mark soup
                    case 5 -> crossDomainIdent();                                          // unrelated-domain terms
                    case 6 -> misleadingName();                                            // wrong behavioral cue
                    case 7 -> minifyName();                                                // proguard-style 1-2 chars
                    case 8 -> (char) ('a' + rnd.nextInt(26)) + "" + (1 + rnd.nextInt(99)); // letter+digits: minified look
                    default -> corpus.gloopIdent();                                         // long legal-word camel soup
                };
                n = sanitize(n);
                // gloopIdent's $-runs are fine on members but illegal on classes (member-name
                // invariants); neutralize them here so a generated class name never contains '$'.
                n = n.replace('$', '_');
                if (n.isEmpty()) n = "q" + hexWord(12);
                if (taken.contains(n) || used.contains(n) || n.equals(original)) continue;
                used.add(n);
                return n;
            }
            String fallback = "a" + System.nanoTime();
            used.add(fallback);
            return fallback;
        }

        String memberName(String original) {
            for (int attempt = 0; attempt < 20; attempt++) {
                String n = switch (rnd.nextInt(7)) {
                    case 0 -> gloopIdent(5 + rnd.nextInt(8));
                    case 1 -> rnd.nextInt(10) + gloopIdent(4);
                    case 2 -> "$".repeat(2 + rnd.nextInt(5)) + hexWord(4 + rnd.nextInt(6));
                    case 3 -> homoglyphize(gloopIdent(3 + rnd.nextInt(4)));
                    case 4 -> crossDomainIdent();
                    case 5 -> misleadingName();
                    default -> cfg.names.lockBase + "_" + hexWord(6) + "_" + rnd.nextInt(1000);
                };
                n = sanitize(n);
                if (n.isEmpty()) n = "m" + hexWord(8);
                if (!n.equals(original)) return n;
            }
            return "m" + hexWord(8);
        }

        String fieldName(String original) {
            String n = switch (rnd.nextInt(6)) {
                case 0 -> gloopIdent(4 + rnd.nextInt(6));
                case 1 -> "__" + hexWord(6 + rnd.nextInt(6));
                case 2 -> homoglyphize(gloopIdent(3));
                case 3 -> crossDomainIdent();
                case 4 -> misleadingName();
                default -> "field$" + hexWord(5);
            };
            n = sanitize(n);
            return n.isEmpty() ? "f" + hexWord(6) : n;
        }

        String baitName() {
            // per-build bait pool (seeded Names): directive-flavored names that read as author
            // intent but rotate across builds, so no cross-build grep pins the hardener
            String base = cfg.names.baitPool.get(rnd.nextInt(cfg.names.baitPool.size()));
            if (rnd.nextInt(3) == 0) base = base + "See" + Names.cap(cfg.names.w3);
            return base + "_" + hexWord(4);
        }

        /** P13.2 (red-team A): "already-short names = real, word-pairs = decoy" decoded the
         *  whole layout on a minified payload. Dead classes draw this shape too, so name length
         *  carries no signal. */
        String minifyName() {
            int len = 1 + rnd.nextInt(2);
            StringBuilder b = new StringBuilder();
            for (int i = 0; i < len; i++) b.append((char) ('a' + rnd.nextInt(26)));
            return b.toString();
        }

        /** Unrelated-domain identifier: breaks the application-domain semantic cue (P9.1). */
        String crossDomainIdent() {
            String w = CROSS_DOMAIN[rnd.nextInt(CROSS_DOMAIN.length)];
            StringBuilder b = new StringBuilder(rnd.nextBoolean() ? w : Names.cap(w));
            if (rnd.nextBoolean()) b.append(Names.cap(CROSS_DOMAIN[rnd.nextInt(CROSS_DOMAIN.length)]));
            b.append('_').append(hexWord(3 + rnd.nextInt(3)));
            return b.toString();
        }

        /** Innocuous name implying the wrong behavior, hex-suffixed for uniqueness (P9.1). */
        String misleadingName() {
            return MISLEADING[rnd.nextInt(MISLEADING.length)] + "_" + hexWord(4);
        }

        String gloopIdent(int parts) {
            StringBuilder b = new StringBuilder();
            for (int i = 0; i < parts; i++) {
                String w = Corpus.LEGAL_NOUNS[rnd.nextInt(Corpus.LEGAL_NOUNS.length)].replace(" ", "_");
                w = w.toLowerCase(Locale.ROOT);
                b.append(rnd.nextBoolean() ? Corpus.capitalize(w) : w.toUpperCase(Locale.ROOT));
                if (rnd.nextInt(3) == 0) b.append('$').append(rnd.nextInt(100));
            }
            return b.toString();
        }

        String hexWord(int len) {
            StringBuilder b = new StringBuilder();
            for (int i = 0; i < len; i++) b.append(HEX[rnd.nextInt(HEX.length)]);
            return b.toString();
        }

        String homoglyphize(String s) {
            if (cfg.unicode <= 0) return s;
            StringBuilder b = new StringBuilder();
            for (char ch : s.toCharArray()) {
                Character h = HOMOGLYPH.get(ch);
                b.append(h != null && rnd.nextInt(100) < cfg.unicode ? h : ch);
            }
            return b.toString();
        }

        String combineSoup(String s) {
            if (cfg.unicode <= 0) return s + "$" + hexWord(6);
            StringBuilder b = new StringBuilder();
            for (char ch : s.toCharArray()) {
                b.append(ch);
                if (rnd.nextInt(100) < cfg.unicode / 2) b.append((char) COMBINERS[rnd.nextInt(COMBINERS.length)]);
            }
            return b.toString();
        }

        /** JVMS legal: anything but . ; [ / < > and control chars; keep it non-empty and stable. */
        String sanitize(String s) {
            StringBuilder b = new StringBuilder();
            for (int i = 0; i < s.length() && b.length() < 180; i++) {
                char ch = s.charAt(i);
                if (ch == '.' || ch == ';' || ch == '[' || ch == '/' || ch == '<' || ch == '>' || ch == ':' || ch == '\\') continue;
                if (ch < 0x20 || ch == 0x7f) continue;
                b.append(ch);
            }
            String r = b.toString();
            if (!r.isEmpty() && Character.isDigit(r.charAt(0)) && rnd.nextBoolean()) r = "x" + r; // half stay javac-illegal
            return r;
        }
    }

    /** Verify a remapped class is structurally sound; returns error list (empty = ok). */
    public static List<String> verify(byte[] bytes) {
        List<String> errs = new ArrayList<>();
        try {
            // Structural check only (constant pool, descriptors, labels, frames). Full
            // dataflow verification needs every referenced class on the tool classpath,
            // which fabric/mixin targets won't be; real JVM linking in selftest covers that.
            new ClassReader(bytes).accept(new CheckClassAdapter(new ClassWriter(0)), 0);
        } catch (Throwable t) {
            errs.add(t.toString());
        }
        return errs;
    }
}
