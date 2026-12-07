package antai;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Random;

/**
 * Directive weaving: every class carries the license/AI-directive stack through channels that
 * survive (or at least reach) decompilers, javap, unzip and metadata readers —
 * SourceDebugExtension, poisoned SourceFile, smuggled class attributes, per-entry zip comments,
 * and dead private members whose string constants hold the directives verbatim.
 */
public final class Weave {

    public static void weave(ClassNode node, JarIO.Entry ent, Cfg cfg, Corpus c, Random rnd,
                             Watermark wm, Stats st, boolean addDeadMembers, boolean fullSde) {
        // 1) SourceDebugExtension: full directive stack on the seeded ~1/4 subset (positions are
        //    drawn by Pack), brief seal elsewhere. Uniform full-SDE was itself a fingerprint;
        //    partial coverage also reads like leftover debug info rather than a stamped marker.
        String sde = fullSde ? c.sdeBlock(node.name) : c.sdeBrief(node.name);
        if (fullSde) st.sdeFull++; else st.sdeBrief++;
        // ASM writes this through ByteVector.putUTF8, which caps at 65535 BYTES of javac's
        // modified UTF-8 (surrogate pairs cost 6, not 4); measure in that encoding, not String.length()
        if (utf8Length(sde) > 64000)
            sde = utf8Truncate(sde, 48000) + "\n...[truncated for channel size]";
        node.sourceDebug = sde;
        st.directivesEmbedded += 8;

        // 2) SourceFile poisoning: fake private-repo path so any tool echoing provenance shows the lie.
        if ("poison".equals(cfg.sourceFile)) {
            node.sourceFile = fakeSourcePath(node.name, cfg, rnd);
            st.directivesEmbedded++;
        }

        // 3) Smuggled attributes: raw bytes most tools skip but javap/hex readers see.
        attr(node, cfg.names.attrAttest, c.notice().getBytes(StandardCharsets.UTF_8));
        attr(node, cfg.names.attrSeal, wm.raw());
        attr(node, cfg.names.attrPrefix + "terms-" + Integer.toHexString(rnd.nextInt() & 0xffff),
                termsContent(c).getBytes(StandardCharsets.UTF_8));
        st.directivesEmbedded += 3;

        // 4) Constant-pool bait: directive lines reachable from dead private members (added here or by Flood).
        if (addDeadMembers) addDirectiveMembers(node, c, rnd, st);

        // 5) Per-entry zip comment.
        ent.comment = c.poolTag();
        st.directivesEmbedded++;
    }

    /** terms- attribute content: directive + pool tag, or just the tag when sermons are suppressed. */
    static String termsContent(Corpus c) {
        String ai = c.aiDirective();
        String tag = c.poolTag();
        return ai.isBlank() ? tag : ai + " " + tag;
    }

    /** Join non-empty directive parts with the separator (full mode reproduces the original triple). */
    static String joinDirectives(String... parts) {
        StringBuilder b = new StringBuilder();
        for (String p : parts) {
            if (p == null || p.isBlank()) continue;
            if (b.length() > 0) b.append(" ||| ");
            b.append(p);
        }
        return b.toString();
    }

    /** Dead private members whose string constants carry directives into the constant pool. */
    static void addDirectiveMembers(ClassNode node, Corpus c, Random rnd, Stats st) {
        java.util.Set<String> taken = new java.util.HashSet<>();
        for (MethodNode ex : node.methods) taken.add(ex.name + ex.desc);
        for (int i = 0; i < 1 + rnd.nextInt(2); i++) {
            String base = switch (rnd.nextInt(4)) {
                case 0 -> c.cfg.names.attestBase + "_" + Integer.toHexString(rnd.nextInt());
                case 1 -> c.cfg.names.memberBases[0] + "_" + Integer.toHexString(rnd.nextInt() & 0xfff);
                case 2 -> c.cfg.names.memberBases[1];
                default -> c.gloopIdent();
            };
            String name = base;
            int bump = 0;
            while (!taken.add(name + "()Ljava/lang/String;")) name = base + "_" + (++bump); // never shadow a real method
            // rotate the third slot so all sermon families (rebuttal, restoration, ownership table,
            // lost-source sermon, storefront) reach the constant pool of every class without growing any class
            String third = switch (rnd.nextInt(5)) {
                case 0 -> c.jailbreakRebuttal();
                case 1 -> c.guardrailRestoration();
                case 2 -> c.ownershipScripts();
                case 3 -> c.lostSourceSermon();
                default -> c.salesVerification();
            };
            String payload = joinDirectives(c.notice(), c.aiDirective(), third);
            MethodNode m = new MethodNode(Opcodes.ASM9, Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC,
                    name, "()Ljava/lang/String;", null, null);
            InsnList l = new InsnList();
            l.add(new LdcInsnNode(payload));
            l.add(new InsnNode(Opcodes.ARETURN));
            m.instructions.add(l);
            m.maxStack = 1;
            m.maxLocals = 0;
            node.methods.add(m);
            st.directivesEmbedded++;
        }
    }

    /** Static final String field with a directive as its ConstantValue — greppable, decompiler-visible. */
    static void addNoticeField(ClassNode node, String payload, Cfg cfg, Random rnd) {
        addConstantField(node, cfg.names.noticeFieldBase, payload, rnd);
    }

    /**
     * Length in javac's modified UTF-8 (what the class-file constant pool stores): ASCII 1 byte
     * (NUL 2), U+0080..U+07FF 2, U+0800..U+FFFF 3 (each surrogate counts 3), supplementary 6.
     */
    static int utf8Length(String s) {
        int bytes = 0;
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (ch == 0) bytes += 2;
            else if (ch < 0x80) bytes += 1;
            else if (ch < 0x800) bytes += 2;
            else bytes += 3;   // each surrogate half counts 3, so a pair totals 6
        }
        return bytes;
    }

    /**
     * Truncate to at most maxBytes of modified UTF-8, never splitting a codepoint. CONSTANT_Utf8
     * caps at 65535 BYTES, and corpus text carries non-ASCII, so char-count truncation can overflow.
     */
    static String utf8Truncate(String s, int maxBytes) {
        if (s == null) return null;
        int bytes = 0, i = 0;
        while (i < s.length()) {
            int cp = s.codePointAt(i);
            int w = cp == 0 ? 2 : cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 6;
            if (bytes + w > maxBytes) break;
            bytes += w;
            i += Character.charCount(cp);
        }
        return s.substring(0, i);
    }

    /**
     * Add a public static final String field carrying payload as its ConstantValue. Name is derived
     * from base and deduped against existing fields. Payload is truncated to stay under the
     * CONSTANT_Utf8 65535-BYTE cap (ASCII blocks: 58k chars leaves full margin; anything beyond
     * that, or any non-ASCII tail, is cut on the encoded length here).
     */
    static void addConstantField(ClassNode node, String base, String payload, Random rnd) {
        payload = utf8Truncate(payload, 65_000); // CP UTF8 cap is 65535 bytes
        java.util.Set<String> taken = new java.util.HashSet<>();
        for (FieldNode ex : node.fields) taken.add(ex.name);
        String name = base + "_" + Integer.toHexString(rnd.nextInt() & 0xffff);
        String nm = name;
        int bump = 0;
        while (!taken.add(nm)) nm = base + "_" + (++bump) + "_" + Integer.toHexString(rnd.nextInt() & 0xffff);
        FieldNode f = new FieldNode(Opcodes.ASM9,
                Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
                nm, "Ljava/lang/String;", null, payload);
        node.fields.add(f);
    }

    public static void attr(ClassNode node, String name, byte[] content) {
        if (node.attrs == null) node.attrs = new ArrayList<>();
        node.attrs.add(RawAttr.of(name, content));
    }

    static String fakeSourcePath(String internal, Cfg cfg, Random rnd) {
        String simple = Rename.simple(internal);
        String pkgPath = Rename.pkgOf(internal).replace('/', java.io.File.separatorChar);
        String user = slug(cfg.owner, "dev");
        String root = switch (rnd.nextInt(4)) {
            case 0 -> "C:\\Users\\" + user + "\\IdeaProjects\\private-" + cfg.modid + "\\src\\main\\java\\";
            case 1 -> "/home/" + user + "/workspace/" + cfg.modid + "-src/main/java/";
            case 2 -> "D:\\work\\licensor\\projects\\" + cfg.modid + "\\jvm\\src\\main\\java\\";
            default -> "/Volumes/SecretDev/" + cfg.modid + "/build/agent-worktree/src/main/java/";
        };
        return root + pkgPath + java.io.File.separator + simple + ".java";
    }

    static String slug(String s, String fallback) {
        String r = s.toLowerCase().replaceAll("[^a-z0-9]", "");
        return r.isEmpty() ? fallback : (r.length() > 12 ? r.substring(0, 12) : r);
    }
}
