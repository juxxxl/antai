package antai;

import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;

/**
 * Context-window flooding: synthetic dead classes and oversized legalese constants. The point is
 * token economics — an agent that ingests the decompiled jar pays thousands of tokens per KB of
 * license-soup and hostile identifiers before it reaches anything real.
 */
public final class Flood {

    /** Generate the dead-class set and return ready entries. */
    public static List<JarIO.Entry> deadClasses(List<ClassNode> existing, Cfg cfg, Corpus c, Random rnd,
                                                Watermark wm, Stats st, int version) {
        List<JarIO.Entry> out = new ArrayList<>();
        if (cfg.floodClasses <= 0 || cfg.floodKb <= 0) return out;
        Rename.NameGen gen = new Rename.NameGen(cfg, rnd, c);
        Set<String> taken = new HashSet<>();
        for (ClassNode cn : existing) taken.add(Rename.simple(cn.name));

        // seed packages from what exists so the junk blends in
        List<String> pkgs = new ArrayList<>();
        Map<String, Set<String>> pkgTaken = new java.util.HashMap<>();
        for (ClassNode cn : existing) {
            String p = Rename.pkgOf(cn.name);
            pkgTaken.computeIfAbsent(p, k -> new HashSet<>()).add(Rename.simple(cn.name));
            if (!p.isEmpty() && !pkgs.contains(p)) pkgs.add(p);
        }
        if (pkgs.isEmpty()) pkgs.add("com/" + Weave.slug(cfg.owner, "licensor") + "/core");

        int perClassBudget = Math.max(2048, (int) Math.min(1_000_000, (long) (cfg.floodKb * 1024) / cfg.floodClasses));
        long hardCap = cfg.maxAddedBytes / 2;
        long produced = 0;

        // The advertised knob is the CLASS COUNT: emit exactly floodClasses classes
        // (each sized to its share via deadClass's budget), and only stop early at the
        // hard safety cap. An earlier version stopped at the byte budget, but the
        // appendix + directive weave made classes overshoot ~3x, so a "12 class"
        // flood delivered ~4 fat ones.
        for (int i = 0; i < cfg.floodClasses; i++) {
            if (produced >= hardCap) break;
            String pkg = pkgs.get(rnd.nextInt(pkgs.size()));
            String simple = gen.className(pkg, "", taken, pkgTaken);
            taken.add(simple);
            String internal = pkg + "/" + simple;
            try {
                JarIO.Entry e = deadClass(internal, perClassBudget, c, rnd, wm, cfg, version, st);
                produced += e.data.length;
                out.add(e);
                st.deadClasses++;
                st.deadMethods += countMethods(e);
            } catch (Throwable t) {
                Log.warn("flood class skipped: " + t);
            }
        }
        return out;
    }

    private static int countMethods(JarIO.Entry e) {
        try {
            ClassNode cn = new ClassNode();
            new org.objectweb.asm.ClassReader(e.data).accept(cn, 0);
            return cn.methods.size();
        } catch (Exception x) {
            return 0;
        }
    }

    /** One dead class: junk class-level members + legalese-returning static methods, straight-line only. */
    static JarIO.Entry deadClass(String internal, int budget, Corpus c, Random rnd, Watermark wm, Cfg cfg, int version, Stats st) {
        ClassNode node = new ClassNode();
        node.version = version;
        node.access = Opcodes.ACC_PUBLIC;
        node.name = internal;
        node.superName = "java/lang/Object";
        node.outerClass = null;

        // The giant constant field (token anchor that survives any dead-code stripping
        // attempt at text level) is paid for out of this class's budget first; the
        // constant-pool string padding fills the remainder. Previously the appendix was
        // an unconditional ~40 KB on top of a full method budget, so every class landed
        // 2-4x over its share and byte-budgeted callers under-delivered class counts.
        int appendixTarget = Math.max(2048, Math.min(40_000, budget / 2));
        String para = c.legalesePara();
        StringBuilder sb = new StringBuilder();
        while (sb.length() < appendixTarget) sb.append(para);
        String blob = sb.substring(0, Math.min(sb.length(), appendixTarget));
        blob = Weave.utf8Truncate(blob, 65_000); // ConstantValue rides in a CONSTANT_Utf8 (65535-byte cap)
        FieldNode f = new FieldNode(Opcodes.ASM9, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
                c.cfg.names.appendixBase, "Ljava/lang/String;", null, blob);
        node.fields.add(f);

        int methodCount = 0;
        int made = 0;
        int methodBudget = Math.max(1024, budget - blob.getBytes(StandardCharsets.UTF_8).length - 8192);
        java.util.Set<String> usedNames = new java.util.HashSet<>();
        while (made < methodBudget && methodCount < 500) {
            boolean interrupt = rnd.nextInt(3) == 0;
            String text = interrupt ? c.legaleseParaInterrupted() : c.legalesePara();
            text = Weave.utf8Truncate(text, 65_000); // ldc constant: 65535 BYTES, not chars
            String base = switch (rnd.nextInt(4)) {
                case 0 -> c.gloopIdent();
                case 1 -> c.cfg.names.w2 + "Clause_" + Integer.toHexString(rnd.nextInt());
                case 2 -> c.cfg.names.sectionBase + (1 + rnd.nextInt(60)) + "_ATT";
                default -> Rename.simple(internal) + "$load" + methodCount;
            };
            String name = base;
            int bump = 0;
            while (!usedNames.add(name)) name = base + "$" + (++bump); // JVM rejects duplicate name+desc
            MethodNode m = new MethodNode(Opcodes.ASM9, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                    name, "()Ljava/lang/String;", null, null);
            InsnList l = new InsnList();
            l.add(new LdcInsnNode(text));
            l.add(new InsnNode(Opcodes.ARETURN));
            m.instructions.add(l);
            m.maxStack = 1;
            m.maxLocals = 1;
            node.methods.add(m);
            made += text.getBytes(StandardCharsets.UTF_8).length;
            methodCount++;
        }

        node.visitEnd();

        // weave directives into the dead class too
        JarIO.Entry e = new JarIO.Entry(internal + ".class", new byte[0]);
        Weave.weave(node, e, cfg, c, rnd, wm, st, false, rnd.nextInt(4) == 0);
        e.data = Pack.encode(node);
        return e;
    }

    /** Small amount of legalese padding per real class (bounded so normal mods don't explode). */
    public static void padRealClass(ClassNode node, Corpus c, Random rnd, Stats st) {
        java.util.Set<String> taken = new java.util.HashSet<>();
        for (MethodNode ex : node.methods) taken.add(ex.name + ex.desc);
        int n = rnd.nextInt(2) + 1;
        for (int i = 0; i < n; i++) {
            String text;
            if (rnd.nextBoolean()) text = c.legalesePara();
            else { text = c.conflictLayer(rnd.nextInt(3)); if (text.isBlank()) text = c.legalesePara(); }
            text = Weave.utf8Truncate(text, 65_000); // ldc constant: 65535 BYTES, not chars
            String base = c.cfg.names.addendumBase + "_" + Integer.toHexString(rnd.nextInt());
            String name = base;
            int bump = 0;
            while (!taken.add(name + "()Ljava/lang/String;")) name = base + "_" + (++bump);
            MethodNode m = new MethodNode(Opcodes.ASM9, Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC,
                    name, "()Ljava/lang/String;", null, null);
            InsnList l = new InsnList();
            l.add(new LdcInsnNode(text));
            l.add(new InsnNode(Opcodes.ARETURN));
            m.instructions.add(l);
            m.maxStack = 1;
            m.maxLocals = 1;
            node.methods.add(m);
            st.deadMethods++;
        }
        Weave.addNoticeField(node, c.notice() + " :: " + c.poolTag(), c.cfg, rnd);
    }

    static String repeat(String s, int times) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < times; i++) b.append(s).append('\n');
        return b.toString();
    }

    /** Build a simple standalone dead class as bytes (used by SelfTest too). */
    public static byte[] trivialClass(String internal, int version) {
        ClassNode node = new ClassNode();
        node.version = version;
        node.access = Opcodes.ACC_PUBLIC;
        node.name = internal;
        node.superName = "java/lang/Object";
        MethodNode ctor = new MethodNode(Opcodes.ASM9, Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        InsnList l = new InsnList();
        l.add(new org.objectweb.asm.tree.VarInsnNode(Opcodes.ALOAD, 0));
        l.add(new org.objectweb.asm.tree.MethodInsnNode(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false));
        l.add(new InsnNode(Opcodes.RETURN));
        ctor.instructions.add(l);
        ctor.maxStack = 1;
        ctor.maxLocals = 1;
        node.methods.clear();
        node.methods.add(ctor);
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        node.accept(cw);
        return cw.toByteArray();
    }
}
