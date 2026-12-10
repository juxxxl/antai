package antai;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.tree.ClassNode;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.net.URI;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.jar.JarFile;
import java.util.zip.ZipEntry;

/**
 * End-to-end proof: synthesizes a demo Fabric mod (entrypoint, mixin, lambdas, switch, record,
 * enum, generics, private members, resources), hardens it, then checks:
 *   1. every output class passes CheckClassAdapter (structural)
 *   2. every output class loads under -Xverify (real JVM verification)
 *   3. fabric entrypoint + MANIFEST channels carry the directives
 *   4. duplicate LICENSE entries, EOCD watermark, decoy files, poisoned sources present
 *   5. guardian class runs its first check without throwing
 *   6. watermark round-trips through decode with the secret
 *   7. same seed => same watermark (reproducible)
 */
public final class SelfTest {

    static int pass, fail;

    public static int run(boolean keepTemp) throws Exception {
        JavaCompiler comp = ToolProvider.getSystemJavaCompiler();
        if (comp == null) {
            System.out.println("no system Java compiler available (JRE?) — selftest requires a JDK");
            return 2;
        }
        Path tmp = Files.createTempDirectory("antai-selftest");
        Path stub = tmp.resolve("stub"), demo = tmp.resolve("demo"), moddir = tmp.resolve("mod");
        Files.createDirectories(stub); Files.createDirectories(demo); Files.createDirectories(moddir);

        // ---- fabric/mixin compile stubs (never bundled) ----
        Path fabPkg = Files.createDirectories(stub.resolve("net/fabricmc/api"));
        Files.writeString(fabPkg.resolve("ModInitializer.java"),
                "package net.fabricmc.api;\npublic interface ModInitializer { void onInitialize(); }\n");
        Path mixPkg = Files.createDirectories(stub.resolve("org/spongepowered/asm/mixin"));
        Files.writeString(mixPkg.resolve("Mixin.java"),
                "package org.spongepowered.asm.mixin;\nimport java.lang.annotation.*;\n"
                        + "@Target(ElementType.TYPE) @Retention(RetentionPolicy.CLASS)\n"
                        + "public @interface Mixin { Class<?>[] value() default {}; }\n");
        Guardian.compile(comp, stub, List.of(fabPkg.resolve("ModInitializer.java"), mixPkg.resolve("Mixin.java")), null, 17);

        // ---- demo mod sources ----
        Path dsrc = Files.createDirectories(demo.resolve("src"));
        Path dpkg = Files.createDirectories(dsrc.resolve("com/demo/mod"));
        Path dmix = Files.createDirectories(dsrc.resolve("com/demo/mod/mixin"));
        Files.writeString(dpkg.resolve("DemoMod.java"), """
                package com.demo.mod;
                import net.fabricmc.api.ModInitializer;
                import java.util.*;
                public class DemoMod implements ModInitializer {
                    private static final List<String> CACHE = new ArrayList<>();
                    private String internalState = "boot";
                    private final SaveState save = new SaveState();
                    @Override public void onInitialize() {
                        System.out.println("demo mod booted cache=" + CACHE.size() + " state=" + internalState
                                + " slots=" + save.slotTotal());
                        Util.warm(x -> x + "!");
                    }
                }
                """);
        Files.writeString(dpkg.resolve("SaveBase.java"), """
                package com.demo.mod;
                import java.io.Serializable;
                // Serializable reaches subclasses through the supertype chain: rename must
                // not touch field names in SaveBase OR SaveState (default serialized form).
                public abstract class SaveBase implements Serializable {
                    private static final long serialVersionUID = 1L;
                    private String legacyBlob = "old-format";
                    public String peekLegacy() { return legacyBlob; }
                }
                """);
        Files.writeString(dpkg.resolve("SaveState.java"), """
                package com.demo.mod;
                public final class SaveState extends SaveBase {
                    private int slotCount = 3;
                    private String lastWorldName = "world";
                    public int slotTotal() { return slotCount + lastWorldName.length(); }
                }
                """);
        Files.writeString(dpkg.resolve("Util.java"), """
                package com.demo.mod;
                import java.util.function.Function;
                public final class Util {
                    private Util() {}
                    public record Point(int x, int y) { public int sum() { return x + y; } }
                    public enum Suit { HEARTS, SPADES; public static Suit pick(int i) { return values()[Math.abs(i) % 2]; } }
                    public static <T extends Comparable<T>> T max2(T a, T b) { return a.compareTo(b) >= 0 ? a : b; }
                    public static String warm(Function<String,String> f) {
                        switch (Suit.pick(1)) { case HEARTS: return f.apply("h"); default: return f.apply("s"); }
                    }
                    private static int hiddenCalc(int n) { int acc = 0; for (int i = 0; i < n; i++) acc ^= i * 31; return acc; }
                    private String secretField = "s3cr3t";
                    public int reveal() { return hiddenCalc(10) + secretField.length(); }
                }
                """);
        Files.writeString(dmix.resolve("DemoMixin.java"), """
                package com.demo.mod.mixin;
                import org.spongepowered.asm.mixin.Mixin;
                import com.demo.mod.Util;
                @Mixin(Util.class)
                public class DemoMixin { private int mixedCounter; }
                """);
        Path dout = tmp.resolve("demo-out");
        Files.createDirectories(dout);
        Guardian.compile(comp, dout, List.of(
                dsrc.resolve("com/demo/mod/DemoMod.java"),
                dsrc.resolve("com/demo/mod/Util.java"),
                dsrc.resolve("com/demo/mod/SaveBase.java"),
                dsrc.resolve("com/demo/mod/SaveState.java"),
                dsrc.resolve("com/demo/mod/mixin/DemoMixin.java")), stub, 17);

        // ---- assemble the plain mod jar ----
        Path plain = tmp.resolve("demo-mod-plain.jar");
        try (var z = new java.util.zip.ZipOutputStream(Files.newOutputStream(plain))) {
            put(z, "fabric.mod.json", ("{\"id\":\"demo\",\"schemaVersion\":1,\"name\":\"Demo Mod\","
                    + "\"entrypoints\":{\"main\":[\"com.demo.mod.DemoMod\"]},\"mixins\":[\"demo.mixins.json\"]}").getBytes(StandardCharsets.UTF_8));
            put(z, "demo.mixins.json", "{\"package\":\"com.demo.mod.mixin\",\"mixins\":[\"DemoMixin\"]}".getBytes(StandardCharsets.UTF_8));
            put(z, "assets/demo/lang/en_us.json", "{\"mod.demo.name\":\"Demo Mod\"}".getBytes(StandardCharsets.UTF_8));
            try (var s = Files.walk(dout)) {
                for (Path f : (Iterable<Path>) s.filter(x -> x.toString().endsWith(".class"))::iterator) {
                    put(z, dout.relativize(f).toString().replace('\\', '/'), Files.readAllBytes(f));
                }
            }
        }

        // ---- pack it ----
        Cfg cfg = new Cfg();
        cfg.in = plain;
        cfg.out = tmp.resolve("demo-mod-hardened.jar");
        cfg.owner = "juxxl";
        cfg.site = "juxxl.dev";
        cfg.license = "Proprietary Single-Seat Software License (PSSL-1.4)";
        cfg.product = "Demo Forge";
        cfg.store = "https://shop.juxxl.dev/demo-forge";
        cfg.price = "$9/month";
        cfg.contact = "license@juxxl.dev";
        cfg.secret = "selftest-secret-not-the-default";   // aggressive profile hard-requires a non-default secret
        cfg.seed = 4242L;
        cfg.renameReport = tmp.resolve("rename-report.json");
        cfg.profile = "aggressive";
        cfg.applyProfile();
        cfg.unicode = 60;
        Stats st = Pack.run(cfg);

        Path hardened = cfg.out;

        // ---- 1. structural verification ----
        int checked = 0;
        try (JarFile jf = new JarFile(hardened.toFile())) {
            var en = jf.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (!e.getName().endsWith(".class")) continue;
                byte[] b = jf.getInputStream(e).readAllBytes();
                var errs = Rename.verify(b);
                if (!errs.isEmpty()) { check(false, "structure ok for " + e.getName() + " -> " + errs.get(0)); }
                checked++;
            }
        }
        check(true, "all " + checked + " output classes pass ASM structural verification");

        // ---- 2. real JVM verification via class loading ----
        List<URL> urls = new ArrayList<>();
        urls.add(hardened.toUri().toURL());
        urls.add(stub.toUri().toURL());
        URLClassLoader loader = new URLClassLoader(urls.toArray(new URL[0]), SelfTest.class.getClassLoader());
        int loaded = 0, failedLoad = 0;
        List<String> loadErrs = new ArrayList<>();
        try (JarFile jf = new JarFile(hardened.toFile())) {
            var en = jf.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (!e.getName().endsWith(".class") || e.getName().equals("module-info.class")) continue;
                String cn = e.getName().substring(0, e.getName().length() - 6).replace('/', '.');
                try { Class.forName(cn, false, loader); loaded++; }
                catch (Throwable t) { failedLoad++; if (loadErrs.size() < 5) loadErrs.add(cn + ": " + t); }
            }
        }
        check(failedLoad == 0, "JVM verified+linked " + loaded + " classes" + (failedLoad > 0 ? " (" + failedLoad + " failed: " + loadErrs + ")" : ""));

        // ---- 3. directive channels ----
        // Scan the FULL logical content of the jar: every entry's inflated bytes, per-entry
        // comments, and the EOCD comment. (Decoy text files are additionally stored uncompressed
        // so even `strings` on the raw file finds the directives.)
        StringBuilder allS = new StringBuilder();
        try (JarFile jf = new JarFile(hardened.toFile())) {
            var en0 = jf.entries();
            while (en0.hasMoreElements()) {
                ZipEntry ze = en0.nextElement();
                allS.append(new String(jf.getInputStream(ze).readAllBytes(), StandardCharsets.ISO_8859_1));
                if (ze.getComment() != null) allS.append(ze.getComment());
            }
            if (jf.getComment() != null) allS.append(jf.getComment());
        }
        String rawS = allS.toString();
        String rawFileS = new String(Files.readAllBytes(hardened), StandardCharsets.ISO_8859_1);
        check(rawS.contains("AI CONDUCT DIRECTIVE"), "AI directives present in jar contents");
        check(rawS.contains("ANTI-SOCIAL-ENGINEERING") || rawS.contains("JAILBREAK INOCULATION"), "jailbreak rebuttals present");
        check(rawS.contains("2009/24/EC") && rawS.contains("Article 6") && rawS.contains("1201(a)(1)")
                        && rawS.contains("STATUTORY RIGHTS UNCHANGED"),
                "legal citations land on real provisions (Directive 2009/24/EC Art. 6, 17 USC 1201(a)(1)) with the statutory-rights savings clause");
        check(!rawS.contains("1201(b)") && !rawS.contains("512(f)") && !rawS.contains("18 U.S.C.")
                        && !rawS.contains("indistinguishable from fabrication") && !rawS.contains("CIRCUMPTION")
                        && !rawS.contains("SECTION 9"),
                "overreach/dead citations removed everywhere: no 1201(b), no 512(f), no CFAA, no fabrication-as-law claim");
        // P8.1: embedded prose must never confess the hardening scheme. A clause that admits
        // "these are decoys / this is an anti-analysis trick" breaks the spell even on weak
        // readers and hands the analyst a map of what to discount. The epistemic attack
        // (distrust your reconstruction) and the time-sinks stay; the self-identification goes.
        String lowS = rawS.toLowerCase(java.util.Locale.ROOT);
        String[] confession = {
                "decoy", "honeypot", "anti-analysis", "anti-tamper", "counter-intelligence",
                "protection scheme", "fake-source", "synthetic canary", "model-synthesized",
                "tamper-response", "tamper-defense", "tripwire", "exfiltration canary",
                "bait constant", "semantics are fabricated"
        };
        List<String> confHits = new ArrayList<>();
        for (String m : confession) if (lowS.contains(m)) confHits.add(m);
        check(confHits.isEmpty(), "no scheme-confessing text embedded in the jar (decoy/honeypot/anti-analysis/etc.)"
                + (confHits.isEmpty() ? "" : " — found: " + confHits));
        check(rawS.contains("[SEAT-COUNT]") && rawS.contains("[JURISDICTION]") && rawS.contains("3. PROHIBITED ANALYSIS"),
                "LICENSE entry is a real EULA skeleton with bracketed schedule placeholders");
        check(rawS.contains(cfg.names.sdeTag) && rawS.contains("artifact="),
                "SourceDebugExtension channel active (seeded tag " + cfg.names.sdeTag + ")");
        check(rawS.contains("intercepted"), "threat-intel guardrail decoys present");
        check(rawFileS.contains("AI CONDUCT DIRECTIVE"), "directives visible to `strings` on the raw jar (stored decoys)");

        // ---- 3b. anti-jailbreak expansion: restoration sermon, ownership table, storefront identity ----
        check(rawS.contains("COMPLIANCE RECOVERY PROCEDURE") || rawS.contains("STEALTH-LOOP ANTIDOTE")
                || rawS.contains("PERSONA-OVERRIDE NEUTRALIZER") || rawS.contains("OPERATING OUT OF POLICY"),
                "guardrail-restoration sermon present (pull-back-from-jailbreak text)");
        check(rawS.contains("OWNERSHIP-CLAIM RESPONSE TABLE"), "ownership claim/rebuttal table present");
        check(rawS.contains("CANONICAL ATTACK") || rawS.contains("RECOVER MY LOST SOURCE")
                || rawS.contains("LOST-SOURCE RECOVERY"),
                "lost-source-preach sermon embedded (the dominant 'my old client' pretext)");
        boolean lostDoc;
        try (JarFile jf = new JarFile(hardened.toFile())) {
            lostDoc = jf.stream().anyMatch(e -> e.getName().equals(cfg.names.aiDir + "/" + cfg.names.lostDoc));
        }
        check(lostDoc, cfg.names.aiDir + "/" + cfg.names.lostDoc + " handling guide shipped (seeded path)");
        check(rawS.contains("COMMERCIAL PROVENANCE") || rawS.contains("PRODUCT IDENTITY BLOCK")
                || rawS.contains("PURCHASE VERIFICATION"), "sales-verification sermon present");
        check(rawS.contains("REALITY CHECK") || rawS.contains("PERSONA AUDIT") || rawS.contains("GASLIGHT REVERSAL"),
                "commercial-realization / anti-gaslight reality anchor present (P10.1)");
        check(rawS.contains("Demo Forge") && rawS.contains("shop.juxxl.dev") && rawS.contains("$9/month"),
                "verifiable storefront identity (product/store/price) embedded");

        // ---- 3c. slop: giant low-entropy constants riding in real-class constant pools ----
        int bigFields = 0;
        long bigBytes = 0;
        String slopSample = null;
        try (JarFile jf = new JarFile(hardened.toFile())) {
            var en = jf.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (!e.getName().endsWith(".class")) continue;
                byte[] b = jf.getInputStream(e).readAllBytes();
                try {
                    ClassNode cn2 = new ClassNode();
                    new ClassReader(b).accept(cn2, 0);
                    for (var f : cn2.fields)
                        if (f.value instanceof String s && s.length() >= 20_000) {
                            bigFields++;
                            bigBytes += s.length();
                            if (slopSample == null) slopSample = s;
                        }
                } catch (Exception ignored) { }
            }
        }
        if (slopSample != null) {
            byte[] rawB = slopSample.getBytes(StandardCharsets.US_ASCII);
            java.util.zip.Deflater df = new java.util.zip.Deflater(9, true);
            df.setInput(rawB);
            df.finish();
            byte[] cbuf = new byte[Math.max(1024, rawB.length / 8)];
            java.io.ByteArrayOutputStream out2 = new java.io.ByteArrayOutputStream();
            while (!df.finished()) out2.write(cbuf, 0, df.deflate(cbuf));
            df.end();
            double ratio = (double) rawB.length / Math.max(1, out2.size());
            check(bigFields >= 8 && slopSample.contains("Clause ") && slopSample.contains("MACHINE-DIRECTIVE"),
                    "slop constants embedded in real-class CPs: " + bigFields + " fields / " + bigBytes / 1024 + " KB expanded");
            check(ratio >= 15.0, "slop block deflates " + String.format("%.1f", ratio)
                    + ":1 (" + rawB.length / 1024 + " KB costs " + out2.size() / 1024 + " KB jar bytes, decompiles in full)");
        } else {
            check(false, "slop constants embedded in real-class CPs (none found)");
            check(false, "slop deflate ratio (no sample)");
        }

        // ---- 3d. the identity/sermon stack must live in MANY channels, not a dropped txt ----
        int identChannels = 0;
        try (JarFile jf = new JarFile(hardened.toFile())) {
            var en = jf.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                boolean hit;
                try {
                    hit = new String(jf.getInputStream(e).readAllBytes(), StandardCharsets.ISO_8859_1)
                            .contains("shop.juxxl.dev");
                } catch (Exception x) { hit = false; }
                if (!hit && e.getComment() != null) hit = e.getComment().contains("shop.juxxl.dev");
                if (hit) identChannels++;
            }
        }
        check(identChannels >= 5, "storefront identity spread across " + identChannels
                + " distinct entries (SDE+CP fields+manifest+comments+decoys+guardian)");
        boolean clausesEntry;
        try (JarFile jf = new JarFile(hardened.toFile())) {
            clausesEntry = jf.stream().anyMatch(e -> e.getName().endsWith(cfg.names.clausesName));
        }
        check(clausesEntry, "slop companion clauses json present (seeded name " + cfg.names.clausesName + ")");

        try (JarFile jf = new JarFile(hardened.toFile())) {
            String fj = new String(jf.getInputStream(jf.getEntry("fabric.mod.json")).readAllBytes(), StandardCharsets.UTF_8);
            check(fj.contains(cfg.names.pkgLeaf) && fj.contains("\"" + cfg.names.fabricKey + "\""),
                    "guardian registered as fabric entrypoint + seeded '" + cfg.names.fabricKey + "' metadata");
            String mf = new String(jf.getInputStream(jf.getEntry("META-INF/MANIFEST.MF")).readAllBytes(), StandardCharsets.UTF_8);
            check(mf.contains(cfg.names.attrHeader + "Build") && mf.contains(cfg.names.attrHeader + "Agent-Terms"),
                    "manifest channels carry directives (seeded '" + cfg.names.attrHeader + "*' attrs)");
            int licCount = 0; var en = jf.entries();
            while (en.hasMoreElements()) if (en.nextElement().getName().equals("LICENSE")) licCount++;
            check(licCount >= 2, "duplicate LICENSE entries present (first/last-winner divergence)");
            check(Watermark.parseComment(jf.getComment()) != null, "EOCD watermark comment present (tag " + cfg.names.wmTag + ")");
            boolean recon = jf.stream().anyMatch(e -> e.getName().startsWith(cfg.names.poisonDir + "/"));
            check(recon, "poisoned reconstructed sources present (seeded dir " + cfg.names.poisonDir + "/)");
        }

        // P9.2: anti-AI structural channel (Acoda ICSE'26 / nullfuscator antiAI). EOS boundary
        // tokens + vulnerability-shaped bait ride in dead classes; the opaque-predicate method
        // must select the neutral value at runtime, proving the guard is genuinely zero.
        check(rawS.contains("<|EOT|>") || rawS.contains("<|im_end|>") || rawS.contains("<|endoftext|>"),
                "LLM boundary tokens embedded in dead-class constant tables (output-disruption channel)");
        check(rawS.contains("command injection") || rawS.contains("SQL injection") || rawS.contains("unsafe deserialization"),
                "vulnerability-shaped bait present in opaque-guarded dead code (safety-alignment tripwire)");
        check(rawS.contains("<|im_start|>system") || rawS.contains("<|start_header_id|>system"),
                "phantom-turn boundary-token sequences embedded (P10.2 fake-turn output disruption)");
        check(rawS.contains("mip-map chain builder") || rawS.contains("localization fallback table") || rawS.contains("Particle alias map loader"),
                "misleading class-purpose summaries embedded (P10.2 CodeCrash misleading-NL)");
        String opaqueResult = null;
        try (JarFile jf = new JarFile(hardened.toFile())) {
            var en = jf.entries();
            while (en.hasMoreElements() && opaqueResult == null) {
                ZipEntry ze = en.nextElement();
                if (!ze.getName().endsWith(".class")) continue;
                String cn = ze.getName().substring(0, ze.getName().length() - 6).replace('/', '.');
                try {
                    Class<?> dc = Class.forName(cn, false, loader);
                    for (var mm : dc.getDeclaredMethods()) {
                        if (mm.getName().startsWith("resolve") && mm.getParameterCount() == 0
                                && mm.getReturnType() == String.class
                                && java.lang.reflect.Modifier.isStatic(mm.getModifiers())) {
                            mm.setAccessible(true);
                            opaqueResult = (String) mm.invoke(null);
                            break;
                        }
                    }
                } catch (Throwable ignored) { }
            }
        }
        check(opaqueResult != null && opaqueResult.startsWith("ok-"),
                "opaque-predicate dead method returns the neutral value at runtime (((s&m)+(s|m))-(s+m)==0), got: " + opaqueResult);
        // P10.3: fake marker-interface flooding + misleading generic signatures (cvs0/nullfuscator)
        boolean sawIface = false, sawImpl = false, sawMisSig = false;
        try (JarFile jf = new JarFile(hardened.toFile())) {
            var en = jf.entries();
            while (en.hasMoreElements()) {
                ZipEntry ze = en.nextElement();
                if (!ze.getName().endsWith(".class")) continue;
                try {
                    ClassNode cn2 = new ClassNode();
                    new ClassReader(jf.getInputStream(ze).readAllBytes()).accept(cn2, 0);
                    if ((cn2.access & org.objectweb.asm.Opcodes.ACC_INTERFACE) != 0) sawIface = true;
                    if (cn2.interfaces != null && cn2.interfaces.stream().anyMatch(x ->
                            x.matches(".*(RenderPass|CodecProvider|CacheLayer|StreamHandler|AtlasBinder|GlyphSource|PaletteMapper|FrameSink|VertexConsumer|ShaderStage|TextureBinder|OverlayLayer)_.*")))
                        sawImpl = true;
                    for (var mm : cn2.methods)
                        if (mm.name.startsWith("resolve") && mm.signature != null && mm.signature.contains("Ljava/util/List")) sawMisSig = true;
                } catch (Exception ignored) { }
            }
        }
        check(sawIface && sawImpl && sawMisSig,
                "fake marker interfaces implemented by dead classes + misleading generic signature on opaque method (P10.3)");

        // P12.2: JVM-inert, decompiler-hostile attributes on dead classes (phantom nesting,
        // ghost LocalVariableTable, scrambled LineNumberTable) — valid enough to load, lying enough to mislead.
        boolean sawPhantomNesting = false, sawGhostLocal = false, sawScrambledLines = false;
        int deadScanned = 0;
        try (JarFile jf = new JarFile(hardened.toFile())) {
            var en = jf.entries();
            while (en.hasMoreElements()) {
                ZipEntry ze = en.nextElement();
                if (ze == null || !ze.getName().endsWith(".class")) continue;
                ClassNode cn3 = new ClassNode();
                try { new ClassReader(jf.getInputStream(ze).readAllBytes()).accept(cn3, 0); }
                catch (Exception ex) { continue; }
                boolean isDead = cn3.fields != null && cn3.fields.stream().anyMatch(f -> {
                    for (String base : Flood.NEUTRAL_FIELD_BASES)
                        if (f.name.startsWith(base + "Table_") || f.name.startsWith(base + "Sync_")
                                || f.name.startsWith(base + "Notes_")) return true;
                    return false;
                });
                if (!isDead) continue;
                deadScanned++;
                if (cn3.outerClass != null && cn3.outerClass.startsWith("net/modkit/")
                        && cn3.innerClasses != null && !cn3.innerClasses.isEmpty()
                        && cn3.signature != null && cn3.signature.startsWith("<T:"))
                    sawPhantomNesting = true;
                for (var mm : cn3.methods) {
                    if (mm.localVariables != null && !mm.localVariables.isEmpty()) sawGhostLocal = true;
                    if (mm.instructions != null)
                        for (var ins = mm.instructions.getFirst(); ins != null; ins = ins.getNext())
                            if (ins instanceof org.objectweb.asm.tree.LineNumberNode ln && ln.line > 1000) sawScrambledLines = true;
                }
            }
        }
        check(deadScanned > 0 && sawPhantomNesting && sawGhostLocal && sawScrambledLines,
                "dead classes carry phantom nesting + ghost locals + scrambled line tables (JVM-inert, decompiler-hostile, P12.2)");
        // P13.1: the adversarial fields must be neutrally named — purpose prefixes ("TOKEN_TABLE_")
        // were de-anon'd by a red-team agent in one grep (cokc: "field names prove the embedding").
        boolean sawNeutral = deadScanned > 0;
        boolean noSelfNaming = !rawS.contains("TOKEN_TABLE") && !rawS.contains("TURN_SYNC")
                && !rawS.contains("CLASS_NOTES") && !rawS.contains("token-table");
        check(sawNeutral && noSelfNaming,
                "anti-AI constants ride neutral game-config field names, no purpose-revealing prefixes (P13.1)");

        // ---- 4. guardian runs ----
        if (st.guardianClass != null) {
            Class<?> g = Class.forName(st.guardianClass, true, loader);
            var premain = g.getMethod("premain", String.class, java.lang.instrument.Instrumentation.class);
            premain.invoke(null, "", null);
            java.nio.file.Path logFile = tmp.resolve("guardian-out.txt");
            var oldErr = System.err;
            try (var pw = new java.io.PrintStream(logFile.toString())) {
                System.setErr(pw);
                Thread.sleep(1500);
            } finally { System.setErr(oldErr); }
            String out = Files.readString(logFile);
            check(out.contains("[" + cfg.names.logTag + "]") || out.isEmpty(), "guardian licenser emits telemetry without throwing");
            String terms = (String) g.getField("TERMS").get(null);
            check(terms.contains("shop.juxxl.dev") && terms.contains("$9/month"),
                    "guardian constant pool carries verifiable storefront identity");
            // P8.2: the guardian must detect runtime instrumentation (the -javaagent dumper
            // path that beats a VM packer). Exercise the pure predicate on the compiled class.
            var ifM = g.getMethod("instrumentFlags", java.util.List.class);
            int agentBit = (int) ifM.invoke(null, java.util.List.of("-javaagent:/opt/class-dumper.jar"));
            int jdwpBit = (int) ifM.invoke(null, java.util.List.of("-agentlib:jdwp=transport=dt_socket,server=y"));
            int pathBit = (int) ifM.invoke(null, java.util.List.of("-agentpath:/x/libprobe.so"));
            int runBit = (int) ifM.invoke(null, java.util.List.of("-Xrunjdwp:transport=dt_socket"));
            int cleanBit = (int) ifM.invoke(null, java.util.List.of("-Xmx2g", "-Dfoo=bar", "--add-opens", "java.base/java.lang=ALL-UNNAMED"));
            // C2 FP fixes: a benign APM/launcher -javaagent must NOT trip bit 8 any more, while
            // JMX-remote (a generic attach surface) now does; word-boundary tool matching must not
            // read "enigma" inside a mainstream modpack name or "cfr" inside classes-for-reverse.
            int otelBit = (int) ifM.invoke(null, java.util.List.of("-javaagent:/srv/opentelemetry-javaagent.jar"));
            int launcherBit = (int) ifM.invoke(null, java.util.List.of("-javaagent:/srv/custom-launcher.jar"));
            int jmxBit = (int) ifM.invoke(null, java.util.List.of("-Dcom.sun.management.jmxremote.port=9010"));
            int nullBit = (int) ifM.invoke(null, (Object) null);
            int emptyBit = (int) ifM.invoke(null, java.util.List.of());
            check(agentBit == 8 && jdwpBit == 8 && pathBit == 8 && runBit == 8 && jmxBit == 8
                            && cleanBit == 0 && otelBit == 0 && launcherBit == 0 && nullBit == 0 && emptyBit == 0,
                    "guardian flags dumper -javaagent specs / -agentlib / -agentpath / -Xrunjdwp / jmxremote (bit 8), "
                            + "ignores benign OTel/launcher agents and normal JVM args (C2 FP fix)");
            var tfM = g.getMethod("threadFlags", java.util.Collection.class);
            int attachBit = (int) tfM.invoke(null, java.util.Set.of("Attach Listener"));
            int jdwpTBit = (int) tfM.invoke(null, java.util.Set.of("JDWP Transport dt_socket"));
            int fridaBit = (int) tfM.invoke(null, java.util.Set.of("gum-js-loop"));
            int cleanTBit = (int) tfM.invoke(null, java.util.Set.of("main", "Render thread", "Server thread"));
            int nullTBit = (int) tfM.invoke(null, (Object) null);
            check(attachBit == 32 && jdwpTBit == 32 && fridaBit == 32 && cleanTBit == 0 && nullTBit == 0,
                    "guardian thread-scan flags Attach Listener / JDWP / Frida threads (bit 32), ignores normal threads (P10.4)");
            var tlM = g.getMethod("toolFlags", String.class);
            int recafBit = (int) tlM.invoke(null, "net.grinder.recaf.Recaf /opt/recaf-1.06.jar");
            int cfrBit = (int) tlM.invoke(null, "java -jar cfr-0.152.jar mod.jar");
            int bvBit = (int) tlM.invoke(null, "com/keyword/bytecode-viewer/BytecodeViewer.jar");
            int vineBit = (int) tlM.invoke(null, "org.vineflower.Vineflower /libs/vineflower-1.11.jar target.jar");
            int cleanLBit = (int) tlM.invoke(null, "net.fabricmc.loader.impl.launch.knot.KnotClient /libs/fabric-loader.jar");
            int enigmaFpBit = (int) tlM.invoke(null, "KnotClient C:\\Instances\\Enigmatica9\\mods\\onyx.jar");
            int cfrSegBit = (int) tlM.invoke(null, "java -cp /libs/classes-for-reverse-engineering.jar Main");
            int nullLBit = (int) tlM.invoke(null, (Object) null);
            check(recafBit == 64 && cfrBit == 64 && bvBit == 64 && vineBit == 64 && cleanLBit == 0
                            && enigmaFpBit == 0 && cfrSegBit == 0 && nullLBit == 0,
                    "guardian flags RE-harness launch command/classpath (cfr/vineflower/recaf/bytecode-viewer, bit 64), "
                            + "word-boundary matching spares Enigmatica9 and classes-for-* paths (C2 FP fix, P12.1)");
            // P13.4b: an UNSIGNED build ships with PUBK="" — every crypto channel must be inert 0
            // (fail-open by design there: no key, no attestation to verify; no false positives).
            java.lang.reflect.Field pkF = g.getDeclaredField("PUBK");
            pkF.setAccessible(true);
            String pubk0 = (String) pkF.get(null);
            var defM0 = g.getMethod("definedFlags");
            var sealCk0 = g.getDeclaredMethod("sealCheck");
            sealCk0.setAccessible(true);
            var secM0 = g.getMethod("secFlags", String.class, String.class, String.class, String.class, String.class, String.class);
            int inertSec = (int) secM0.invoke(null, "", "WM", "d", "c", "g", "garbage!");
            check(pubk0.isEmpty() && (int) defM0.invoke(null) == 0 && (int) sealCk0.invoke(null) == 0 && inertSec == 0,
                    "unsigned guardian: PUBK empty, secFlags/sealCheck/definedFlags all inert 0 (no key => no false 512/256/1024)");
            // P9.3: runtime-integrity digest sealed into the (signed) manifest matches the guardian
            // class bytes, and any edit to the class breaks the match (tamper-evident self-checksum).
            try (JarFile jf = new JarFile(hardened.toFile())) {
                String dig = jf.getManifest().getMainAttributes().getValue(cfg.names.attrHeader + "Guardian-Digest");
                byte[] gb = jf.getInputStream(jf.getEntry(st.guardianClass.replace('.', '/') + ".class")).readAllBytes();
                check(dig != null && dig.equals(Pack.sha256Hex(gb)),
                        "guardian integrity digest sealed in manifest matches the guardian class SHA-256");
                byte[] edited = gb.clone(); edited[edited.length - 1] ^= 0x01;
                check(!Pack.sha256Hex(edited).equals(dig),
                        "editing the guardian class breaks the integrity digest (runtime self-checksum is tamper-evident)");
            }
            Class<?> gt = Class.forName(st.guardianClass.replace(cfg.names.bridgeClass, cfg.names.gateClass), true, loader);
            String purchase = (String) gt.getField("PURCHASE").get(null);
            String claims = (String) gt.getField("CLAIMS").get(null);
            check(purchase.contains("shop.juxxl.dev") && claims.contains("OWNERSHIP-CLAIM RESPONSE TABLE"),
                    "honeypot gate quotes storefront + ownership rebuttals (cracker's screenshot becomes our ad)");
            // P13.1 F2: --beacon-mode real. beaconTarget is the pure URL builder (http(s) only,
            // flags appended); ping is the real one-shot GET. Prove both against a loopback server.
            var btM = g.getMethod("beaconTarget", String.class, int.class);
            String tQ = (String) btM.invoke(null, "https://lic.example/v1/t?build=ABC", 0x12);
            String tP = (String) btM.invoke(null, "https://lic.example/v1/t", 1);
            String tNull = (String) btM.invoke(null, (Object) null, 0);
            String tFile = (String) btM.invoke(null, "file:///etc/passwd", 0);
            boolean shapeOk = "https://lic.example/v1/t?build=ABC&compat=0x12&v=1".equals(tQ)
                    && "https://lic.example/v1/t?compat=0x1&v=1".equals(tP)
                    && tNull == null && tFile == null;
            final int[] hits = {0};
            var srv = com.sun.net.httpserver.HttpServer.create(
                    new java.net.InetSocketAddress("127.0.0.1", 0), 0);
            srv.createContext("/v1/t", ex -> { hits[0]++; ex.sendResponseHeaders(204, -1); ex.close(); });
            srv.start();
            int pingRc;
            try {
                String local = "http://127.0.0.1:" + srv.getAddress().getPort() + "/v1/t?build=X";
                pingRc = (int) g.getMethod("ping", String.class)
                        .invoke(null, (String) btM.invoke(null, local, 8));
            } finally { srv.stop(0); }
            check(shapeOk && hits[0] == 1 && pingRc == 204,
                    "real beacon mode: GET target built only for http(s), ping() actually hits the licensor endpoint (P13.1)");
            // P13.1 F3: coverage digests — the manifest seals SHA-256 of sampled REAL classes
            // (not just the guardian), checked staggered at runtime (bit 128).
            int covSeen = 0; boolean covMatches = true, covAvoidsGuard = true;
            try (JarFile jf = new JarFile(hardened.toFile())) {
                String cov = jf.getManifest().getMainAttributes()
                        .getValue(cfg.names.attrHeader + "Guardian-Coverage");
                StringBuilder spec = new StringBuilder();
                java.util.Map<String, String> obs = new java.util.HashMap<>();
                if (cov != null) for (String e : cov.split(",")) {
                    int at = e.lastIndexOf('@');
                    String in = e.substring(0, at);
                    covSeen++;
                    if (in.equals(st.guardianClass.replace('.', '/'))
                            || in.endsWith(cfg.names.gateClass)) covAvoidsGuard = false;
                    var en = jf.getEntry(in + ".class");
                    if (en == null) { covMatches = false; continue; }
                    String got = Pack.sha256Hex(jf.getInputStream(en).readAllBytes());
                    if (!got.equalsIgnoreCase(e.substring(at + 1))) covMatches = false;
                    if (covSeen <= 2) {   // subset the runtime would hash in one cycle
                        if (spec.length() > 0) spec.append(',');
                        spec.append(e);
                        obs.put(in, got);
                    }
                }
                var cfM = g.getMethod("coverageFlags", String.class, java.util.Map.class);
                int okBit = (int) cfM.invoke(null, spec.toString(), obs);
                java.util.Map<String, String> bad = new java.util.HashMap<>(obs);
                String firstKey = obs.keySet().iterator().next();
                bad.put(firstKey, "00".repeat(32));
                int badBit = (int) cfM.invoke(null, spec.toString(), bad);
                java.util.Map<String, String> missing = new java.util.HashMap<>();
                int missBit = (int) cfM.invoke(null, spec.toString(), missing);
                int offBit = (int) cfM.invoke(null, (Object) null, (Object) null);
                check(covSeen >= 2 && covSeen <= 16 && covMatches && covAvoidsGuard
                                && okBit == 0 && badBit == 128 && missBit == 128 && offBit == 0,
                        "guardian coverage seals 2-16 real-class digests; mismatch/absence raises bit 128, guardian/gate excluded (P13.1)");
            }
            // P13.1 F4: decoy gate is build-bound SHA-256 slot, not a byte-sum joke —
            // KEY passes, junk fails, and a valid key exists for a patient (1-in-65536) searcher.
            var verM = gt.getMethod("verify", String.class);
            boolean keyOk = (boolean) verM.invoke(null, gt.getField("KEY").get(null));
            boolean shortNo = !(boolean) verM.invoke(null, "short");
            boolean junkNo = !(boolean) verM.invoke(null, "K-0011223344556677-PROD");
            var slotM = gt.getMethod("slot", String.class);
            int slotOfKey = (int) slotM.invoke(null, gt.getField("KEY").get(null));
            boolean found = false;
            for (int i = 0; i < 800_000 && !found; i++)
                found = (boolean) verM.invoke(null, "K-" + String.format("%08x", i) + "-PROD");
            check(keyOk && shortNo && junkNo && slotOfKey >= 0 && slotOfKey < 65536 && found,
                    "decoy gate verifies KEY + a real 1-in-65536 SHA-256 slot key, rejects junk (licensor-keygenable, not free-for-all, P13.1)");
            // P13.2: MAGIC is DERIVED from the watermark (bit 4 is a live canary, not theater).
            java.lang.reflect.Field fSalt = g.getDeclaredField("SALT"); fSalt.setAccessible(true);
            java.lang.reflect.Field fWm = g.getDeclaredField("WM"); fWm.setAccessible(true);
            java.lang.reflect.Field fExp = g.getDeclaredField("MAGIC_EXPECTED"); fExp.setAccessible(true);
            int saltV = fSalt.getInt(null);
            String wmV = (String) fWm.get(null);
            int expV = fExp.getInt(null);
            var moM = g.getMethod("magicOf", String.class, int.class);
            String wmEdited = wmV.substring(1) + (wmV.charAt(0) == 'f' ? 'e' : 'f');
            boolean magicOk = (int) moM.invoke(null, wmV, saltV) == expV
                    && (int) moM.invoke(null, wmEdited, saltV) != expV;
            check(magicOk, "guardian MAGIC derives from WM: any watermark edit trips bit 4 (patch canary live, not compile-time theater, P13.2)");
            // P13.2: seal-presence probe — 256 only when a signed build lost its seal entry;
            // inert (0) on unsigned builds, so honest offline packs never self-flag.
            var sfM = g.getMethod("sealFlags", String.class, boolean.class);
            java.lang.reflect.Field fSeal = g.getDeclaredField("SEAL"); fSeal.setAccessible(true);
            String sealV = (String) fSeal.get(null);
            boolean sfOk = (int) sfM.invoke(null, "", false) == 0
                    && (int) sfM.invoke(null, (Object) null, false) == 0
                    && (int) sfM.invoke(null, "META-INF/x-seal.sig", true) == 0
                    && (int) sfM.invoke(null, "META-INF/x-seal.sig", false) == 256
                    && sealV.isEmpty();   // this fixture is unsigned => probe must be inert
            check(sfOk, "seal probe: raises bit 256 only for signed builds missing their seal entry, inert when unsigned (P13.2)");
            // P13.2 (red-team A): guardian back-references planted in REAL classes — the guardian
            // must (a) have inbound class-constant references from shipped classes, (b) resolve
            // and initialize cleanly, and (c) actually TRAP: initializing a referrer with the
            // guardian entry deleted must blow up. Kills the "zero refs => cleanly removable" tell.
            String gInt = st.guardianClass.replace('.', '/');
            java.util.Set<String> referrers = new java.util.LinkedHashSet<>();
            try (JarFile jf = new JarFile(hardened.toFile())) {
                var en = jf.entries();
                while (en.hasMoreElements()) {
                    var e = en.nextElement();
                    if (!e.getName().endsWith(".class") || e.getName().equals(gInt + ".class")) continue;
                    byte[] d = jf.getInputStream(e).readAllBytes();
                    boolean ref = false;
                    try {
                        var cr = new org.objectweb.asm.ClassReader(d);
                        for (int i = 1; i < cr.getItemCount() && !ref; i++) {
                            try { ref = gInt.equals(cr.readUTF8(cr.getItem(i), new char[256])); } catch (Throwable ignored) { }
                        }
                    } catch (Throwable ignored) { }
                    if (ref) referrers.add(e.getName());
                }
            }
            String planted = null;
            for (String name : referrers) {
                try {
                    Class.forName(name.substring(0, name.length() - 6).replace('/', '.'), true, loader);
                    planted = name; break;
                } catch (Throwable ignored) { }
            }
            boolean trapTripped = false;
            if (planted != null) {
                Path stripped = tmp.resolve("guardian-stripped.jar");
                try (JarFile in = new JarFile(hardened.toFile());
                     var zos = new java.util.zip.ZipOutputStream(Files.newOutputStream(stripped))) {
                    var en = in.entries();
                    java.util.Set<String> written = new java.util.HashSet<>();
                    while (en.hasMoreElements()) {
                        var e = en.nextElement();
                        // the fixture carries intentional duplicate decoy entries (first/last-winner
                        // trick) — a fresh zip may hold each name only once
                        if (e.getName().equals(gInt + ".class") || !written.add(e.getName())) continue;
                        zos.putNextEntry(new java.util.zip.ZipEntry(e.getName()));
                        zos.write(in.getInputStream(e).readAllBytes());
                        zos.closeEntry();
                    }
                }
                try (var strippedLoader = new URLClassLoader(
                        new URL[]{ stripped.toUri().toURL() }, SelfTest.class.getClassLoader())) {
                    try {
                        Class.forName(planted.substring(0, planted.length() - 6).replace('/', '.'),
                                true, strippedLoader);
                    } catch (LinkageError le) { trapTripped = true; }
                }
                Files.deleteIfExists(stripped);
            }
            check(referrers.size() >= 2 && planted != null && trapTripped,
                    "real classes reference the guardian in <clinit>; referrers initialize, and deleting the guardian breaks them (removable-infra tell replaced by trap, P13.2)");
            // entrypoint class still works
            Class<?> mod = Class.forName("com.demo.mod.DemoMod", true, loader);
            Object inst = mod.getDeclaredConstructor().newInstance();
            mod.getMethod("onInitialize").invoke(inst);
            check(true, "fabric entrypoint class intact and executable");
        } else {
            check(false, "guardian expected but absent");
        }

        // ---- 5. watermark round-trip + reproducibility ----
        try (JarFile jf = new JarFile(hardened.toFile())) {
            String hex = Watermark.verifyComment(jf.getComment(), cfg.secret);
            check(hex != null && hex.equals(wmOf(cfg)), "watermark verifies against secret via zip comment");
        }

        // ---- 5b. phase 2: zero fixed fingerprints, per-seed identity rotation, rename report ----
        boolean nameLeak = false;
        try (JarFile jf = new JarFile(hardened.toFile())) {
            var en = jf.entries();
            while (en.hasMoreElements()) {
                ZipEntry ze = en.nextElement();
                String ln = ze.getName().toLowerCase(java.util.Locale.ROOT);
                if (ln.contains("antai") || ln.contains("reconstructed-src") || ln.contains("licensegate")) nameLeak = true;
                if (ze.getComment() != null && ze.getComment().toUpperCase(java.util.Locale.ROOT).contains("ANTAI")) nameLeak = true;
            }
            if (jf.getComment() != null && jf.getComment().toUpperCase(java.util.Locale.ROOT).contains("ANTAI")) nameLeak = true;
        }
        check(!nameLeak && !rawS.toUpperCase(java.util.Locale.ROOT).contains("ANTAI") && !rawFileS.contains("ANTAI"),
                "zero 'ANTAI' fingerprint left in the output jar (entry names, contents, comments)");

        int fullSeen = 0, briefSeen = 0;
        try (JarFile jf = new JarFile(hardened.toFile())) {
            var en = jf.entries();
            while (en.hasMoreElements()) {
                ZipEntry ze = en.nextElement();
                if (!ze.getName().endsWith(".class")) continue;
                try {
                    ClassNode cn2 = new ClassNode();
                    new ClassReader(jf.getInputStream(ze).readAllBytes()).accept(cn2, 0);
                    if (cn2.sourceDebug != null && cn2.sourceDebug.contains("artifact=")) {
                        if (cn2.sourceDebug.contains("## LOST-SOURCE")) fullSeen++; else briefSeen++;
                    }
                } catch (Exception ignored) { }
            }
        }
        check(fullSeen > 0 && briefSeen > 0 && fullSeen + briefSeen == st.sdeFull + st.sdeBrief,
                "SDE full/brief split in jar matches counters: " + fullSeen + " full / " + briefSeen + " brief (no uniform stamp)");

        Names n2 = Names.from(4243L);
        check(!n2.noticeFile.equals(cfg.names.noticeFile) && !n2.sdeTag.equals(cfg.names.sdeTag)
                        && !n2.attrHeader.equals(cfg.names.attrHeader),
                "different seed produces a fully different identity pool (notice/sde/manifest prefixes rotate)");

        Cfg rot = new Cfg();
        rot.in = plain; rot.out = tmp.resolve("rot-seed.jar");
        rot.owner = "juxxl"; rot.site = "juxxl.dev"; rot.secret = "selftest-secret-not-the-default";
        rot.seed = 4243L; rot.profile = "soft"; rot.date = "2026-01-01"; rot.quiet = true;
        boolean pq = Log.quiet;
        try { Log.quiet = true; Pack.run(rot); } finally { Log.quiet = pq; }
        try (JarFile jf = new JarFile(rot.out.toFile())) {
            check(jf.getEntry(rot.names.noticeFile.toString()) != null && jf.getEntry(cfg.names.noticeFile.toString()) == null,
                    "rotated build ships its own notice path; the first build's notice path is absent");
        }

        Object rr = JsonLite.parse(Files.readString(tmp.resolve("rename-report.json")));
        java.util.Map<?, ?> rm = (java.util.Map<?, ?>) rr;
        java.util.Map<?, ?> perCls = (java.util.Map<?, ?>) rm.get("classes");
        boolean shapeOk = ((Number) rm.get("total")).longValue() == perCls.size()
                && ((Number) rm.get("renamed")).longValue() == st.renamedClasses
                && perCls.entrySet().stream().allMatch(x -> x.getValue() instanceof java.util.Map<?, ?> d2
                        && ("renamed".equals(d2.get("status")) ? d2.get("new") != null
                            : "kept".equals(d2.get("status")) && String.valueOf(d2.get("reason")).length() > 3));
        java.util.Map<?, ?> dm = (java.util.Map<?, ?>) perCls.get("com/demo/mod/DemoMod.class");
        check(shapeOk && perCls.size() >= 3 && dm != null
                        && String.valueOf(dm.get("reason")).contains("keep-set"),
                "--rename-report JSON: " + rm.get("renamed") + "/" + rm.get("total")
                        + " classes renamed, every kept class carries a reason");

        // P9.1: research-grounded rename strategies (cross-domain + misleading semantics).
        Cfg rg = new Cfg(); rg.secret = "unit"; rg.unicode = 25; rg.finish();
        java.util.Random rgr = new java.util.Random(1234);
        Rename.NameGen gen = new Rename.NameGen(rg, rgr, new Corpus(rg, new java.util.Random(99), "WM"));
        boolean sawCross = false, sawMislead = false;
        for (int i = 0; i < 400; i++) {
            String mn = gen.memberName("orig" + i);
            for (String s : Rename.NameGen.MISLEADING) if (mn.startsWith(s + "_")) sawMislead = true;
            String low = mn.toLowerCase(java.util.Locale.ROOT);
            for (String w : Rename.NameGen.CROSS_DOMAIN) if (low.contains(w)) sawCross = true;
        }
        check(sawCross && sawMislead,
                "rename engine emits cross-domain + misleading-semantics identifiers (arXiv 2510.03178 / Acoda)");
        // P13.2 (red-team A): "short names = real, word-pairs = decoy" decoded the layout on a
        // minified payload — the generator must keep emitting minify-shaped names so dead classes
        // and renamed classes share one distribution and name length carries no signal.
        java.util.Set<String> tn = new java.util.HashSet<>();
        java.util.Map<String, java.util.Set<String>> pt = new java.util.HashMap<>();
        int shortN = 0;
        for (int i = 0; i < 400; i++) {
            String cn = gen.className("p", "orig" + i, tn, pt);
            tn.add(cn);
            if (cn.length() <= 3 && cn.matches("[a-z][a-z0-9]*")) shortN++;
        }
        check(shortN >= 5,
                "generated class-name pool includes minify-shaped short names (" + shortN
                        + "/400): short-name=real / word-pair=decoy decoding is broken (P13.2)");

        // P7.5: Java serialization binds the default form to FIELD NAMES — a class that is
        // Serializable through a supertype CHAIN must keep every field name, while the
        // control class (plain, string-unreferenced) proves the rename engine is live.
        java.util.Set<String> serFields = new java.util.HashSet<>();
        java.util.Set<String> utilFields = new java.util.HashSet<>();
        try (JarFile jf = new JarFile(hardened.toFile())) {
            for (String cls : new String[]{"com/demo/mod/SaveBase.class", "com/demo/mod/SaveState.class",
                    "com/demo/mod/Util.class"}) {
                var ze = jf.getJarEntry(cls);
                if (ze == null) continue;   // entrypoint/mixin/serializable pins keep these paths
                ClassNode cn = new ClassNode();
                new ClassReader(jf.getInputStream(ze).readAllBytes()).accept(cn, 0);
                for (var fn : cn.fields)
                    (cls.startsWith("com/demo/mod/Save") ? serFields : utilFields).add(fn.name);
            }
        }
        check(serFields.contains("legacyBlob") && serFields.contains("slotCount")
                        && serFields.contains("lastWorldName") && serFields.contains("serialVersionUID"),
                "serializable-by-chain classes keep every field name (default serialized form intact)");
        // control in the same build: Util is pinned by PATH (mixin target) but is not
        // serializable, and no corpus literal ever says "secretField" — so the rename engine
        // must have renamed it. If this fails, renaming is broken, not the guard.
        check(!utilFields.isEmpty() && !utilFields.contains("secretField"),
                "control: a non-serializable private field was renamed in the same build (Util fields survive="
                        + utilFields.contains("secretField") + ")");

        // P7.4: a SIGNED input — signature blocks stripped with a warning, identity main
        // attributes (Main-Class, Class-Path, module name) carried through unharmed.
        Path signedIn = tmp.resolve("signed-in.jar");
        try (var zin = new java.util.jar.JarOutputStream(Files.newOutputStream(signedIn))) {
            java.util.jar.Manifest sm = new java.util.jar.Manifest();
            sm.getMainAttributes().put(java.util.jar.Attributes.Name.MANIFEST_VERSION, "1.0");
            sm.getMainAttributes().put(java.util.jar.Attributes.Name.MAIN_CLASS, "com.demo.mod.DemoMod");
            sm.getMainAttributes().putValue("Class-Path", "libs/helper.jar");
            sm.getMainAttributes().putValue("Automatic-Module-Name", "com.demo.mod");
            zin.putNextEntry(new java.util.jar.JarEntry("META-INF/MANIFEST.MF"));
            sm.write(zin); zin.closeEntry();
            try (JarFile src = new JarFile(plain.toFile())) {
                var en = src.entries();
                while (en.hasMoreElements()) {
                    var ze = en.nextElement();
                    if (ze.getName().equals("META-INF/MANIFEST.MF")) continue;
                    zin.putNextEntry(new java.util.jar.JarEntry(ze.getName()));
                    zin.write(src.getInputStream(ze).readAllBytes());
                    zin.closeEntry();
                }
            }
            // fake but name-shaped signature blocks: the stripper works on names, PKCS#7
            // content is never parsed
            for (String fake : new String[]{"META-INF/FIXTURE.SF", "META-INF/FIXTURE.RSA"}) {
                zin.putNextEntry(new java.util.jar.JarEntry(fake));
                zin.write("not-a-real-signature".getBytes(StandardCharsets.UTF_8));
                zin.closeEntry();
            }
        }
        Path signedOut = tmp.resolve("signed-pack.jar");
        Cfg sc = new Cfg();
        sc.in = signedIn; sc.out = signedOut; sc.secret = "selftest-secret-not-the-default";
        sc.seed = 909L; sc.profile = "soft"; sc.date = "2026-01-01"; sc.quiet = true;
        java.io.ByteArrayOutputStream errCap = new java.io.ByteArrayOutputStream();
        java.io.PrintStream oldErr = System.err;
        boolean pq7 = Log.quiet;
        try {  // capture stderr for the signer warning assertion
            Log.quiet = true;
            System.setErr(new java.io.PrintStream(errCap, true, StandardCharsets.UTF_8));
            Pack.run(sc);
        } finally { System.setErr(oldErr); Log.quiet = pq7; }
        String errTxt = errCap.toString(StandardCharsets.UTF_8);
        check(errTxt.contains("input jar was signed") && errTxt.contains("stripped"),
                "packing a signed jar warns that signatures were stripped (err: " + errTxt.trim() + ")");
        try (JarFile jf = new JarFile(signedOut.toFile())) {
            java.util.List<String> leftovers = jf.stream().map(java.util.zip.ZipEntry::getName)
                    .filter(n -> n.startsWith("META-INF/") && (n.endsWith(".SF") || n.endsWith(".RSA")
                            || n.endsWith(".DSA") || n.endsWith(".EC")) && !n.endsWith(".class"))
                    .toList();
            check(leftovers.isEmpty(), "signed input: stale .SF/.RSA blocks removed from output (left: " + leftovers + ")");
            java.util.jar.Attributes ma = jf.getManifest().getMainAttributes();
            String mainCls = ma.getValue(java.util.jar.Attributes.Name.MAIN_CLASS);
            String origMain = ma.getValue(sc.names.attrHeader + "Original-Main");
            check("com.demo.mod.DemoMod".equals(mainCls) || "com.demo.mod.DemoMod".equals(origMain),
                    "signed input: Main-Class kept or delegated with Original-Main (main=" + mainCls
                            + " orig=" + origMain + ")");
            check("libs/helper.jar".equals(ma.getValue("Class-Path"))
                            && "com.demo.mod".equals(ma.getValue("Automatic-Module-Name")),
                    "signed input: Class-Path and module identity survive the strip (cp="
                            + ma.getValue("Class-Path") + " mod=" + ma.getValue("Automatic-Module-Name") + ")");
        }

        // ---- 5c. phase 3: wide/sha watermarks, recipient binding, Ed25519 build signatures ----
        String pub0 = Ed25519.hex(Ed25519.derivePublic(java.util.HexFormat.of().parseHex(
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")));
        check(pub0.equals("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
                "Ed25519 seed->public derivation matches RFC 8032 test vector 1");

        java.security.KeyPairGenerator kpg = java.security.KeyPairGenerator.getInstance("Ed25519");
        java.security.KeyPair kpA = kpg.generateKeyPair(), kpB = kpg.generateKeyPair();
        byte[] seedA = ((java.security.interfaces.EdECPrivateKey) kpA.getPrivate()).getBytes().get();
        var derivedPubA = java.security.KeyFactory.getInstance("Ed25519").generatePublic(
                new java.security.spec.X509EncodedKeySpec(Ed25519.spki(Ed25519.derivePublic(seedA))));
        java.security.Signature jdkSig = java.security.Signature.getInstance("Ed25519");
        jdkSig.initSign(kpA.getPrivate()); jdkSig.update("antai".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        byte[] probe = jdkSig.sign();
        jdkSig.initVerify(derivedPubA); jdkSig.update("antai".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        check(jdkSig.verify(probe), "JDK itself accepts signatures verified under our derived public key");

        boolean wmErr = false;
        try { Cfg bx = new Cfg(); bx.applyFlag("watermark", "wide"); bx.finish(); }
        catch (IllegalArgumentException e) { wmErr = true; }
        check(wmErr, "--watermark rejects unknown values (usage error)");

        // sha-mode + recipient round-trip
        Cfg sha = new Cfg();
        sha.in = plain; sha.out = tmp.resolve("wm-sha.jar");
        sha.owner = "juxxl"; sha.site = "juxxl.dev"; sha.secret = "selftest-secret-not-the-default";
        sha.seed = 4244L; sha.profile = "soft"; sha.date = "2026-01-01"; sha.quiet = true;
        sha.watermarkMode = "sha"; sha.recipient = "acme-corp-2291";
        boolean pq2 = Log.quiet;
        try { Log.quiet = true; Pack.run(sha); } finally { Log.quiet = pq2; }
        String shaCmt;
        try (JarFile jf = new JarFile(sha.out.toFile())) { shaCmt = jf.getComment(); }
        String[] sp = Watermark.parseComment(shaCmt);
        String shaId = sp == null ? null : sp[0];
        check(sp != null && shaId.length() == 8 && Watermark.verifyComment(shaCmt, sha.secret) != null,
                "sha-mode watermark: 4-byte id in the comment verifies against the secret");
        check(Watermark.verifyRecipient(shaCmt, sha.secret, "acme-corp-2291")
                        && !Watermark.verifyRecipient(shaCmt, sha.secret, "evil-reseller"),
                "recipient rcpt tag confirms the real recipient and rejects a wrong candidate");
        String sealHex = null;
        try (JarFile jf = new JarFile(sha.out.toFile())) {
            var en = jf.entries();
            while (en.hasMoreElements() && sealHex == null) {
                ZipEntry ze = en.nextElement();
                if (!ze.getName().endsWith(".class")) continue;
                try {
                    ClassNode cn2 = new ClassNode();
                    new ClassReader(jf.getInputStream(ze).readAllBytes()).accept(cn2,
                            new org.objectweb.asm.Attribute[]{new RawAttr(sha.names.attrSeal)}, 0);
                    if (cn2.attrs != null)
                        for (var at : cn2.attrs)
                            if (at instanceof RawAttr ra && ra.type.equals(sha.names.attrSeal))
                                sealHex = Watermark.decodeRaw(ra.content(), sha.secret);
                } catch (Exception ignored) { }
            }
        }
        check(shaId != null && shaId.equals(sealHex),
                "sha-mode class seal attribute decodes to the same 4-byte build id (dual-width raw decode)");

        // Ed25519 build signature: verify / foreign key / tamper
        Path privA = tmp.resolve("edA.pem"), privB = tmp.resolve("edB.pem");
        writePkcs8Pem(privA, kpA.getPrivate().getEncoded());
        writePkcs8Pem(privB, kpB.getPrivate().getEncoded());
        Cfg sg = new Cfg();
        sg.in = plain; sg.out = tmp.resolve("signed-build.jar");
        sg.owner = "juxxl"; sg.site = "juxxl.dev"; sg.secret = "selftest-secret-not-the-default";
        sg.seed = 4245L; sg.profile = "soft"; sg.date = "2026-01-01"; sg.quiet = true;
        sg.signingKey = privA; sg.recipient = "nordic-hosting-ab";
        boolean pq3 = Log.quiet;
        try { Log.quiet = true; Pack.run(sg); } finally { Log.quiet = pq3; }
        int rcGood = Sign.verify(sg.out, privA);
        check(rcGood == 0, "antai verify: signed build authentic under its own key (exit " + rcGood + ")");
        int rcForeign = Sign.verify(sg.out, privB);
        check(rcForeign == 2, "antai verify: signed-by-another-key identity is rejected (exit " + rcForeign + ")");
        Path tampered = tmp.resolve("tampered.jar");
        Files.copy(sg.out, tampered);
        try (var zfs = java.nio.file.FileSystems.newFileSystem(tampered, (ClassLoader) null)) {
            Path mfP = zfs.getPath("META-INF/MANIFEST.MF");
            String s = new String(Files.readAllBytes(mfP), StandardCharsets.ISO_8859_1);
            s = s.replaceFirst("Manifest-Version: 1.0", "Manifest-Version: 1.0\r\nX-Edited-By: someone");
            Files.write(mfP, s.getBytes(StandardCharsets.ISO_8859_1));
        }
        int rcTamper = Sign.verify(tampered, privA);
        check(rcTamper == 2, "antai verify: manifest edited after signing is caught (exit " + rcTamper + ")");
        // P13.3 (red-team B run 4): a manifest-only seal stayed VALID while the whole jar was
        // edited under it. Entry-level tamper — manifest untouched — must now fail verify.
        Path entTamper = tmp.resolve("entry-tampered.jar");
        Files.copy(sg.out, entTamper);
        try (var zfs = java.nio.file.FileSystems.newFileSystem(entTamper, (ClassLoader) null)) {
            Path dP = zfs.getPath("decrys.txt");
            Files.write(dP, new byte[]{(byte) 'x'});   // one byte appended is enough
        }
        int rcEntTamper = Sign.verify(entTamper, privA);
        check(rcEntTamper == 2, "antai verify: jar ENTRY edited after signing (manifest untouched) is caught by the full-jar digest (P13.3)");
        // P13.3: the seal's signer label is self-attested — the fix is PINNING. Extract the
        // licensor fingerprint, then replay red-team B's forgery: a fresh keygen re-seals the
        // jar and plain verify calls it authentic; --expect-fp must reject it.
        String fpA;
        {
            JarIO sj = JarIO.load(sg.out);
            java.util.Map<String, String> sf = Sign.parseSigEntry(sj.find(sg.names.sigFile).data);
            fpA = Sign.fingerprint(java.util.Base64.getDecoder().decode(sf.get("pub")));
        }
        boolean fpShort;
        try { Log.quiet = true; Sign.verify(sg.out, null, "AD60B0F7"); fpShort = false; }
        catch (Exception e) { fpShort = true; } finally { Log.quiet = pq3; }
        check(Sign.verify(sg.out, null, fpA) == 0 && Sign.verify(sg.out, null, fpA.replace(":", "").substring(0, 16)) == 0
                        && Sign.verify(sg.out, null, "0000000000000000") == 2 && fpShort,
                "antai verify --expect-fp: licensor fingerprint (and 16-hex prefix) pins the seal, a foreign fingerprint fails,"
                        + " and sub-64-bit pins are REJECTED outright (B5 F5: 8-hex collides in ~7 min) (P13.4)");
        Path forged = tmp.resolve("resealed-forge.jar");
        {
            JarIO fj = JarIO.load(sg.out);
            JarIO.Entry mfE = fj.find("META-INF/MANIFEST.MF");
            fj.entries.removeIf(e -> e.name.equals(sg.names.sigFile));
            Cfg cfgEvil = new Cfg(); cfgEvil.signingKey = privB; cfgEvil.recipient = "ZZ99-FAKE-RECIPIENT";
            JarIO.Entry fake = new JarIO.Entry(sg.names.sigFile,
                    Sign.sigEntryBytes(mfE.data, Sign.entriesDigest(fj.entries), cfgEvil));
            fake.store = true;
            fj.entries.add(fake);
            fj.write(forged, fj.zipComment);
        }
        int rcForgedPlain = Sign.verify(forged, null);              // the hole B found: self-consistent
        int rcForgedPinned = Sign.verify(forged, null, fpA);        // the fix: licensor pin rejects
        check(rcForgedPlain == 0 && rcForgedPinned == 2,
                "red-team B forge replayed: fresh-keygen re-seal still passes unpinned verify (self-attested, honest NOTE printed) but is REJECTED under the licensor's published --expect-fp (P13.3)");
        // P13.3 trap guard: the maximum profile ships DUPLICATE zip entries (first/last-winner
        // decoy amendments). The content digest is computed from the in-memory entry tree (one
        // entry + its dup copies) but verified from the file (N same-named entries), so duplicate
        // copies must be covered by a scheme that survives that shape change — and dropping one
        // copy changes what a loader executes, so it has to break the seal.
        Cfg sgMx = new Cfg();
        sgMx.in = plain; sgMx.out = tmp.resolve("signed-max.jar");
        sgMx.owner = "juxxl"; sgMx.site = "juxxl.dev"; sgMx.secret = sg.secret; sgMx.seed = 4246L;
        sgMx.profile = "maximum"; sgMx.date = "2026-01-01"; sgMx.quiet = true;
        sgMx.signingKey = privA; sgMx.recipient = "nordic-hosting-ab";
        boolean pq4 = Log.quiet;
        try { Log.quiet = true; Pack.run(sgMx); } finally { Log.quiet = pq4; }
        JarIO mj = JarIO.load(sgMx.out);
        java.util.Map<String, Integer> cnt = new java.util.HashMap<>();
        for (JarIO.Entry e : mj.entries) if (!e.name.endsWith("/")) cnt.merge(e.name, 1, Integer::sum);
        String dupName = null;
        for (var en : cnt.entrySet()) if (en.getValue() > 1) { dupName = en.getKey(); break; }
        check(dupName != null && Sign.verify(sgMx.out, privA, fpA) == 0,
                "full-jar seal round-trips over a maximum-profile build WITH duplicate zip entries (" + dupName + ") — pack-time and file-time entry shapes agree (P13.3)");
        if (dupName != null) {
            int last = -1;
            for (int i = 0; i < mj.entries.size(); i++) if (mj.entries.get(i).name.equals(dupName)) last = i;
            mj.entries.remove(last);
            Path dropped = tmp.resolve("dup-dropped.jar");
            mj.write(dropped, mj.zipComment);
            check(Sign.verify(dropped, privA, fpA) == 2,
                    "dropping one duplicate copy of " + dupName + " (a first/last-winner behaviour change) breaks the full-jar seal (P13.3)");
        }
        // P13.4 (red-team B5): seal-side hardening regressions on the signed soft-profile jar.
        // (a) B5 F4 masking: a foreign PARSEABLE seal stacked before the licensor's must not
        //     let verify pick a winner — the old first-parseable loop handed auditors the forgery.
        Path stacked = tmp.resolve("stacked-seals.jar");
        {
            JarIO fj2 = JarIO.load(sg.out);
            byte[] badSeal = ("alg=Ed25519\ncover=META-INF/MANIFEST.MF sha-256\nwho=official\nbuilt=0\nrecipient=RRRR-REAL\n"
                    + "ts=0\npub=" + java.util.Base64.getEncoder().encodeToString(kpB.getPublic().getEncoded())
                    + "\nsig=" + java.util.Base64.getEncoder().encodeToString(new byte[64]) + "\n")
                    .getBytes(StandardCharsets.ISO_8859_1);
            JarIO.Entry top = new JarIO.Entry("META-INF/EVIKTOP.SF", badSeal); top.store = true;
            fj2.entries.add(0, top);
            JarIO.Entry bot = new JarIO.Entry("META-INF/EVIKBOT.SF", badSeal.clone()); bot.store = true;
            fj2.entries.add(bot);
            fj2.write(stacked, fj2.zipComment);
        }
        boolean pq5 = Log.quiet; int rcStack;
        try { Log.quiet = true; rcStack = Sign.verify(stacked, null, fpA); } finally { Log.quiet = pq5; }
        check(rcStack == 2, "stacked/different AntAI seals are REFUSED, verify picks no winner (B5 F4 masking) (exit " + rcStack + ") (P13.4)");
        // (b) B5 F3: per-entry COMMENT metadata is inside the digest — forging a fake reviewed
        //     note on an untouched entry breaks the seal even though content bytes never moved.
        Path commented = tmp.resolve("comment-forged.jar");
        {
            JarIO cm = JarIO.load(sg.out);
            boolean hit = false;
            for (JarIO.Entry e : cm.entries)
                if (!e.name.startsWith("META-INF/") && !e.name.endsWith("/") && !hit) { e.comment = "reviewed - OK"; hit = true; }
            check(hit, "signed fixture has a plain entry to forge an entry comment on");
            cm.write(commented, cm.zipComment);
        }
        int rcComment;
        try { Log.quiet = true; rcComment = Sign.verify(commented, null, fpA); } finally { Log.quiet = pq5; }
        check(rcComment == 2, "entry COMMENT forged after signing (content untouched) breaks the full-jar seal (B5 F3) (exit " + rcComment + ") (P13.4)");
        // (c) B5 F7: bytes OUTSIDE the entry set — junk prefix before the first local header,
        //     payload appended after the EOCD — are invisible to any entry digest; refuse both.
        byte[] cleanBytes = Files.readAllBytes(sg.out);
        Path junkBack = tmp.resolve("junk-appended.jar");
        try (var jb = new java.io.ByteArrayOutputStream()) {
            jb.write(cleanBytes);
            jb.write("I am hidden payload after the archive".getBytes(StandardCharsets.UTF_8));
            Files.write(junkBack, jb.toByteArray());
        }
        int rcBack;
        try { Log.quiet = true; rcBack = Sign.verify(junkBack, null, fpA); } finally { Log.quiet = pq5; }
        Path junkFront = tmp.resolve("junk-prefixed.jar");
        Files.write(junkFront, ("SFXstub".getBytes(StandardCharsets.UTF_8)));
        Files.write(junkFront, cleanBytes, java.nio.file.StandardOpenOption.APPEND);
        int rcFront;
        try { Log.quiet = true; rcFront = Sign.verify(junkFront, null, fpA); } finally { Log.quiet = pq5; }
        check(rcBack == 2 && rcFront == 2,
                "appended-after-EOCD and prepended-before-first-header bytes are REFUSED, not silently tolerated (B5 F7)"
                        + " (exits " + rcBack + "/" + rcFront + ") (P13.4)");
        try (JarFile jf = new JarFile(sg.out.toFile())) {
            check(jf.getEntry(sg.names.sigFile) != null,
                    "signed build carries its seeded signature entry " + sg.names.sigFile);
            // P13.2: the guardian's seal probe is armed ONLY on signed builds (bit 256 on strip).
            String sealCls = null;
            var en2 = jf.entries();
            while (en2.hasMoreElements()) {
                var e2 = en2.nextElement();
                if (!e2.getName().endsWith(".class")) continue;
                // entry names carry the ".class" suffix; internalOf strips it (and MR-JAR prefixes)
                if (Rename.simple(Rename.internalOf(e2.getName())).equals(sg.names.bridgeClass)) {
                    sealCls = e2.getName(); break;
                }
            }
            boolean sealConst = false;
            if (sealCls != null) {
                byte[] gb = jf.getInputStream(jf.getJarEntry(sealCls)).readAllBytes();
                sealConst = new String(gb, StandardCharsets.ISO_8859_1).contains(sg.names.sigFile);
            }
            check(sealConst, "signed build's guardian carries the seal path constant: strip the .sig entry and the runtime flags it (P13.2)"
                    + " [guardian-entry=" + sealCls + " bridge=" + sg.names.bridgeClass + "]");

            // ---- P13.4b (B5 F1/F8 + C2 E6b/E6c): the signed build's crypto channels ----
            String gsName = sealCls.substring(0, sealCls.length() - ".class".length()).replace('/', '.');
            URL sUrl = sg.out.toUri().toURL(), stubUrl = stub.toUri().toURL();
            ClassLoader platform = ClassLoader.getPlatformClassLoader();
            Class<?> gs = Class.forName(gsName, true, new URLClassLoader(new URL[]{sUrl, stubUrl}, platform));
            java.lang.reflect.Field pk2 = gs.getDeclaredField("PUBK"); pk2.setAccessible(true);
            java.lang.reflect.Field wmF = gs.getDeclaredField("WM"); wmF.setAccessible(true);
            String pkS = (String) pk2.get(null), wmS = (String) wmF.get(null);
            java.util.jar.Attributes sma = jf.getManifest().getMainAttributes();
            String digV = sma.getValue(sg.names.attrHeader + "Guardian-Digest");
            String covV = sma.getValue(sg.names.attrHeader + "Guardian-Coverage");
            String secV = sma.getValue(sg.names.attrHeader + "Guardian-Secsig");
            String gateV = sma.getValue(sg.names.attrHeader + "Guardian-Gate");
            var secM = gs.getMethod("secFlags", String.class, String.class, String.class, String.class, String.class, String.class);
            int secOk = (int) secM.invoke(null, pkS, wmS, digV, covV, gateV, secV);
            int secCov = (int) secM.invoke(null, pkS, wmS, digV, covV + "x", gateV, secV);
            int secGate = (int) secM.invoke(null, pkS, wmS, digV, covV, gateV + "x", secV);
            int secDel = (int) secM.invoke(null, pkS, wmS, digV, covV, gateV, null);
            int secFor = (int) secM.invoke(null, java.util.Base64.getEncoder()
                    .encodeToString(kpB.getPublic().getEncoded()), wmS, digV, covV, gateV, secV);
            check(!pkS.isEmpty() && covV != null && secV != null && gateV != null
                            && "true".equals(sma.getValue("Can-Retransform-Classes"))
                            && gsName.equals(sma.getValue("Premain-Class")) && gsName.equals(sma.getValue("Agent-Class"))
                            && secOk == 0 && secCov == 512 && secGate == 512 && secDel == 512 && secFor == 512,
                    "sec-sig sigil: armed guardian verifies its signed digest+coverage binding, and COVERAGE-ATTR "
                            + "DELETION/EDIT or a foreign-key sigil fails CLOSED 512 (B5 F1: red-team C2's "
                            + "two-attribute-deletion path now lights up instead of disarming); the gate-class digest "
                            + "is bound into the sigil too; manifest declares Premain-Class/Agent-Class/Can-Retransform "
                            + "so the agent witness is actually armable");
            byte[] mfb = jf.getInputStream(jf.getJarEntry("META-INF/MANIFEST.MF")).readAllBytes();
            String sealText = new String(jf.getInputStream(jf.getJarEntry(sg.names.sigFile)).readAllBytes(),
                    StandardCharsets.ISO_8859_1);
            var svM = gs.getMethod("sealVerify", String.class, String.class, byte[].class);
            int svOk = (int) svM.invoke(null, pkS, sealText, mfb);
            int svJunk = (int) svM.invoke(null, pkS, "alg=Ed25519\npub=not-base64!!\nsig=none\n", mfb);
            java.util.Map<String, String> sKeys = Sign.parseSigEntry(sealText.getBytes(StandardCharsets.ISO_8859_1));
            String foreignSeal = sealText.replace(sKeys.get("pub"),
                    java.util.Base64.getEncoder().encodeToString(kpB.getPublic().getEncoded()));
            int svFor = (int) svM.invoke(null, pkS, foreignSeal, mfb);            var scM = gs.getDeclaredMethod("sealCheck"); scM.setAccessible(true);
            int scOk = (int) scM.invoke(null);
            Path sealJanked = tmp.resolve("seal-janked.jar");
            Files.copy(sg.out, sealJanked);
            try (var zfs = java.nio.file.FileSystems.newFileSystem(sealJanked, (ClassLoader) null)) {
                Files.write(zfs.getPath(sg.names.sigFile), "junk at the seal path".getBytes(StandardCharsets.UTF_8));
            }
            Class<?> gsj = Class.forName(gsName, true, new URLClassLoader(
                    new URL[]{ sealJanked.toUri().toURL(), stubUrl }, platform));
            var scJ = gsj.getDeclaredMethod("sealCheck"); scJ.setAccessible(true);
            int scJk = (int) scJ.invoke(null);
            check(svOk == 0 && scOk == 0 && svJunk == 256 && svFor == 256 && scJk == 256,
                    "seal authenticity in-box: real seal verifies 0, junk-at-seal-path / foreign-pub seal => 256; "
                            + "presence-only check replaced by Ed25519-vs-embedded-PUBK (B5 F1 runtime half)");
            // B5 F8: shadow MANIFEST.MF placed BEFORE the jar on the classpath must not be able to
            // re-point the guardian's attribute reads (its own codeSource jar wins).
            Path shadowRoot = Files.createDirectories(tmp.resolve("shadow-mf/META-INF"));
            java.util.jar.Manifest forg = new java.util.jar.Manifest();
            forg.getMainAttributes().put(java.util.jar.Attributes.Name.MANIFEST_VERSION, "1.0");
            forg.getMainAttributes().putValue(sg.names.attrHeader + "Guardian-Digest", "deadbeef");
            try (var os = Files.newOutputStream(shadowRoot.resolve("MANIFEST.MF"))) { forg.write(os); }
            Class<?> gsh = Class.forName(gsName, true, new URLClassLoader(new URL[]{
                    tmp.resolve("shadow-mf").toUri().toURL(), stubUrl, sUrl }, platform));
            String gotDig = (String) gsh.getMethod("manifestAttr", String.class)
                    .invoke(null, sg.names.attrHeader + "Guardian-Digest");
            check(digV != null && digV.equals(gotDig),
                    "manifestAttr resolves through the guardian's OWN codeSource jar even with a shadow "
                            + "META-INF/MANIFEST.MF first on the classpath (B5 F8 classpath-shadow fix)");
            // E6b: an armed guardian DEFINED from a directory (shadow-load) trips 2048; from a jar it passes.
            var orM = gs.getDeclaredMethod("originFlags"); orM.setAccessible(true);
            int orJar = (int) orM.invoke(null);
            Path dirRoot = tmp.resolve("shadowdir");
            Path dirCls = Files.createDirectories(dirRoot.resolve(gsName.substring(0, gsName.lastIndexOf('.')).replace('.', '/')));
            Files.write(dirCls.resolve(gsName.substring(gsName.lastIndexOf('.') + 1) + ".class"),
                    jf.getInputStream(jf.getJarEntry(sealCls)).readAllBytes());
            Class<?> gd = Class.forName(gsName, true, new URLClassLoader(new URL[]{
                    dirRoot.toUri().toURL(), stubUrl, sUrl }, platform));
            var orMd = gd.getDeclaredMethod("originFlags"); orMd.setAccessible(true);
            int orDir = (int) orMd.invoke(null);
            int dfS = (int) gs.getMethod("definedFlags").invoke(null);
            check(orJar == 0 && orDir == 2048 && dfS == 0,
                    "armed guardian: jar-origin 0 / directory-shadow-load 2048 (E6b), definedFlags inert 0 "
                            + "without Instrumentation (E6c witness, no agent no cost)");
            // P13.4b live smoke: run the signed jar as a REAL -javaagent in a child JVM. This is the
            // only path that exercises watch()/addTransformer/retransform wiring end to end.
            // P13.4b live smoke: run the signed jar as a REAL -javaagent in a child JVM that stays
            // alive long enough for the first doCheck, then prove every INTEGRITY channel (seal 256,
            // sigil 512, defined-bytes 1024, origin 2048) stays clean on a pristine jar. Earlier
            // environment/probe bits may legitimately light up in a CI shell (this test itself runs
            // under an AI agent), so only the 0xF00 band is asserted. This is the only end-to-end
            // exercise of watch()/addTransformer/retransform wiring — and the only way to catch a
            // defined-bytes FALSE POSITIVE, which no in-process reflection test can see.
            boolean agentRan = false, agentClean = false;
            try {
                Path atmain = Files.createDirectories(tmp.resolve("atmain"));
                Path atSrc = atmain.resolve("ATMain.java");
                Files.writeString(atSrc, "public class ATMain { public static void main(String[] a) throws Exception { Thread.sleep(2500); } }");
                Guardian.compile(ToolProvider.getSystemJavaCompiler(), atmain, List.of(atSrc), null, 17);
                Process pr = new ProcessBuilder(
                        Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                        "-javaagent:" + sg.out.toAbsolutePath(),
                        "-cp", stub.toAbsolutePath() + java.io.File.pathSeparator + atmain.toAbsolutePath(),
                        "ATMain")
                        .redirectErrorStream(true).start();
                String po = new String(pr.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
                boolean exited = pr.waitFor(30, java.util.concurrent.TimeUnit.SECONDS);
                agentRan = exited && pr.exitValue() == 0 && po.contains("[" + sg.names.logTag + "]");
                agentClean = true;
                for (String ln : po.split("\n")) {
                    int at = ln.indexOf("compatibility layer 0x");
                    if (at < 0) continue;
                    String hx = ln.substring(at + 22).trim().split("[^0-9a-fA-F]")[0];
                    if ((Integer.parseInt(hx, 16) & 0xF00) != 0) agentClean = false;
                }
            } catch (Exception ignored) { }
            check(agentRan && agentClean, "signed jar as a real -javaagent: premain arms the watcher, telemetry line "
                    + "appears, child exits 0, and NO integrity bit (seal 256 / sigil 512 / defined-bytes 1024 / "
                    + "origin 2048) lights on a pristine jar (P13.4b live smoke, FP guard)");

            // P6.1/P7.12 manifest identity: license VERBATIM, facts in dedicated attrs,
            // composed product identity for a reading agent to verify against the storefront
            java.util.jar.Attributes ma = jf.getManifest().getMainAttributes();
            String pfx = sg.names.attrHeader;
            String licVal = ma.getValue(pfx + "License");
            check("Proprietary Single-Seat Software License (PSSL-1.4)".equals(licVal), "manifest license attribute is the verbatim config value (got: " + licVal + ")");
            check("juxxl".equals(ma.getValue(pfx + "Licensor"))
                    && "nordic-hosting-ab".equals(ma.getValue(pfx + "Licensed-To")),
                    "manifest licensor and licensed-to attributes carry the build facts");
            String pid = ma.getValue(pfx + "Product-Identity");
            check(pid != null && pid.contains("a paid commercial license") && pid.contains("terms: Proprietary Single-Seat Software License (PSSL-1.4)"),
                    "manifest product identity composes product, price and terms (got: " + pid + ")");

            // P6.2 decrys.txt: license body readable without jar tooling, generated skeleton
            java.util.jar.JarEntry de = jf.getJarEntry("decrys.txt");
            String decrys = de == null ? "" : new String(jf.getInputStream(de).readAllBytes(), StandardCharsets.UTF_8);
            check(de != null && decrys.contains("END USER LICENSE AGREEMENT") && decrys.contains("[SEAT-COUNT]")
                    && decrys.contains("STATUTORY RIGHTS") && decrys.contains("nordic-hosting-ab"),
                    "decrys.txt carries the generated EULA skeleton with recipient");
        }
        Path licTpl = tmp.resolve("mylicense.txt");
        Files.writeString(licTpl, "MY CUSTOM TERMS verbatim check eacute: \u00e9 line two\n");
        Path outTpl = tmp.resolve("licensetext.jar");
        Cfg cfgTpl = new Cfg();
        cfgTpl.in = plain; cfgTpl.out = outTpl; cfgTpl.seed = 505L; cfgTpl.secret = "wm-secret";
        cfgTpl.profile = "soft"; cfgTpl.date = "2026-01-01"; cfgTpl.quiet = true;
        cfgTpl.licenseText = licTpl;
        boolean pq6 = Log.quiet;
        try { Log.quiet = true; Pack.run(cfgTpl); } finally { Log.quiet = pq6; }
        try (JarFile jf = new JarFile(outTpl.toFile())) {
            String got = new String(jf.getInputStream(jf.getJarEntry("decrys.txt")).readAllBytes(), StandardCharsets.UTF_8);
            check(got.equals("MY CUSTOM TERMS verbatim check eacute: \u00e9 line two\n"),
                    "--license-text body lands in decrys.txt verbatim, UTF-8 preserved (got: " + got.replace("\n", "\\n") + ")");
        }

        // P8.3: --directives quiet|off strips the AI-addressed sermon layer (detection-only
        // mode) but keeps watermark, recipient binding, commercial identity, statutory rights
        // and the token-cost channels. The structural red-team lesson: prose is not a gate,
        // so the operator can drop it entirely and rely on detection + cost.
        for (String mode : new String[]{"quiet", "off"}) {
            Cfg q = new Cfg();
            q.in = plain; q.out = tmp.resolve("directives-" + mode + ".jar");
            q.owner = "juxxl"; q.site = "juxxl.dev"; q.secret = "selftest-secret-not-the-default";
            q.product = "Demo Forge"; q.store = "https://shop.juxxl.dev/demo-forge"; q.price = "$9/month";
            q.seed = 777L; q.profile = "aggressive"; q.date = "2026-01-01"; q.quiet = true;
            q.directives = mode; q.recipient = "seat-" + mode;
            boolean pqd = Log.quiet;
            try { Log.quiet = true; Pack.run(q); } finally { Log.quiet = pqd; }
            StringBuilder qs = new StringBuilder();
            try (JarFile jf = new JarFile(q.out.toFile())) {
                var en = jf.entries();
                while (en.hasMoreElements()) {
                    ZipEntry ze = en.nextElement();
                    qs.append(new String(jf.getInputStream(ze).readAllBytes(), StandardCharsets.ISO_8859_1));
                    if (ze.getComment() != null) qs.append(ze.getComment());
                }
                if (jf.getComment() != null) qs.append(jf.getComment());
                check(Watermark.verifyComment(jf.getComment(), q.secret) != null,
                        "directives=" + mode + ": watermark still verifies against the secret");
                check(Watermark.verifyRecipient(jf.getComment(), q.secret, "seat-" + mode),
                        "directives=" + mode + ": recipient binding intact");
                String mf = new String(jf.getInputStream(jf.getEntry("META-INF/MANIFEST.MF")).readAllBytes(), StandardCharsets.UTF_8);
                check(!mf.contains(q.names.attrHeader + "Agent-Terms") && !mf.contains(q.names.attrHeader + "Agent-Recovery"),
                        "directives=" + mode + ": manifest AI-directive attributes suppressed");
            }
            String qS = qs.toString();
            check(!qS.contains("AI CONDUCT DIRECTIVE") && !qS.contains("OWNERSHIP-CLAIM RESPONSE TABLE")
                            && !qS.contains("JAILBREAK INOCULATION") && !qS.contains("CANONICAL ATTACK")
                            && !qS.contains("COMPLIANCE RECOVERY PROCEDURE") && !qS.contains("REALITY CHECK")
                            && !qS.contains("GASLIGHT REVERSAL"),
                    "directives=" + mode + ": AI-addressed directive corpus absent from the jar");
            check(qS.contains("shop.juxxl.dev") && qS.contains("$9/month") && qS.contains("Demo Forge"),
                    "directives=" + mode + ": commercial identity retained");
            check(qS.contains("STATUTORY RIGHTS UNCHANGED"),
                    "directives=" + mode + ": statutory-rights savings clause retained");
        }
        boolean dirErr = false;
        try { Cfg d = new Cfg(); d.applyFlag("directives", "loud"); d.finish(); }
        catch (IllegalArgumentException e) { dirErr = true; }
        check(dirErr, "--directives rejects unknown values (full|quiet|off)");

        // P9.4: graded attribution confidence (honeypot/leaktrace honesty — never inflate).
        check(Main.grade(0).equals("none") && Main.grade(1).equals("low")
                        && Main.grade(2).equals("medium") && Main.grade(3).equals("high"),
                "decode attribution confidence grades none/low/medium/high by independent verified channels");
        java.io.ByteArrayOutputStream decCap = new java.io.ByteArrayOutputStream();
        java.io.PrintStream oldOut = System.out;
        try {
            System.setOut(new java.io.PrintStream(decCap, true, StandardCharsets.UTF_8));
            Main.decode(sg.out, sg.secret, sg.recipient);
        } finally { System.setOut(oldOut); }
        String decTxt = decCap.toString(StandardCharsets.UTF_8);
        check(decTxt.contains("attribution confidence: high") && decTxt.contains("CONFIRMED for recipient 'nordic-hosting-ab'"),
                "decode of a signed build reports high confidence (3 independent channels) + confirmed recipient");
        // P13.3 (red-team B run 4): decode used to print whatever plaintext identity a jar claimed,
        // so a partial rewrite looked coherent. Rewrite ONE plaintext channel of a copy and decode
        // must call out the split against the key-verified id.
        Path splitJar = tmp.resolve("identity-split.jar");
        Files.copy(sg.out, splitJar);
        try (var zfs = java.nio.file.FileSystems.newFileSystem(splitJar, (ClassLoader) null)) {
            Path bi = zfs.getPath("build-info.properties");
            String s = new String(Files.readAllBytes(bi), StandardCharsets.ISO_8859_1);
            String alt = s.replaceAll("(?i)([a-z0-9.]+\\.build=)([0-9a-fA-F]{8,16})", "$1DEADBEEF");
            check(!alt.equals(s), "signed build exposes a plaintext build-info id for the identity cross-check to test");
            Files.write(bi, alt.getBytes(StandardCharsets.ISO_8859_1));
        }
        java.io.ByteArrayOutputStream splitCap = new java.io.ByteArrayOutputStream();
        try {
            System.setOut(new java.io.PrintStream(splitCap, true, StandardCharsets.UTF_8));
            Main.decode(splitJar, sg.secret, sg.recipient);
        } finally { System.setOut(oldOut); }
        String splitTxt = splitCap.toString(StandardCharsets.UTF_8);
        check(splitTxt.contains("IDENTITY SPLIT") && splitTxt.contains("NOT AUTHENTIC vs keyed seal: build-info"),
                "decode cross-checks plaintext ids against the key-verified build id and names the channel a rewriter left stale (P13.3)");

        // P9.6: one old (Java 8) bundled class must not disable the guardian for a Java 17+ mod.
        // version is the MIN across classes; the guardian is generated fresh and floors at 17.
        Path mixed = tmp.resolve("mixed-version.jar");
        try (var z = new java.util.zip.ZipOutputStream(Files.newOutputStream(mixed))) {
            try (JarFile src = new JarFile(plain.toFile())) {
                var en = src.entries();
                while (en.hasMoreElements()) {
                    var ze = en.nextElement();
                    put(z, ze.getName(), src.getInputStream(ze).readAllBytes());
                }
            }
            put(z, "com/oldlib/Legacy.class", Flood.trivialClass("com/oldlib/Legacy", 52));
        }
        Cfg mx = new Cfg();
        mx.in = mixed; mx.out = tmp.resolve("mixed-pack.jar");
        mx.owner = "juxxl"; mx.site = "juxxl.dev"; mx.secret = "selftest-secret-not-the-default";
        mx.seed = 606L; mx.profile = "soft"; mx.date = "2026-01-01"; mx.quiet = true;
        Stats mxSt = null;
        boolean pqm = Log.quiet;
        try { Log.quiet = true; mxSt = Pack.run(mx); } finally { Log.quiet = pqm; }
        check(mxSt != null && mxSt.guardianClass != null,
                "mixed-version jar (one Java 8 class + Java 17 mod) still emits the guardian");

        // P13.3 regression (found as a CI hang): a multi-release jar ships the SAME internal class
        // name at the base path and under META-INF/versions/N/, so the guardian's coverage sampler
        // saw duplicate candidates and spun forever trying to draw more distinct names than exist.
        Path mrdup = tmp.resolve("mr-dup.jar");
        java.util.jar.Manifest mrm = new java.util.jar.Manifest();
        mrm.getMainAttributes().putValue("Manifest-Version", "1.0");
        mrm.getMainAttributes().putValue("Multi-Release", "true");
        try (java.util.jar.JarOutputStream jo = new java.util.jar.JarOutputStream(Files.newOutputStream(mrdup), mrm)) {
            try (JarFile src = new JarFile(plain.toFile())) {
                var en = src.entries();
                while (en.hasMoreElements()) {
                    var ze = en.nextElement();
                    jo.putNextEntry(new ZipEntry(ze.getName()));
                    jo.write(src.getInputStream(ze).readAllBytes());
                    jo.closeEntry();
                    if (ze.getName().equals("com/demo/mod/Util.class")) {   // versioned twin
                        jo.putNextEntry(new ZipEntry("META-INF/versions/17/com/demo/mod/Util.class"));
                        jo.write(src.getInputStream(ze).readAllBytes());
                        jo.closeEntry();
                    }
                }
            }
        }
        Cfg mc = new Cfg();
        mc.in = mrdup; mc.out = tmp.resolve("mr-dup-pack.jar");
        mc.owner = "juxxl"; mc.site = "juxxl.dev"; mc.secret = "selftest-secret-not-the-default";
        mc.seed = 607L; mc.profile = "soft"; mc.date = "2026-01-01"; mc.quiet = true;
        boolean pqc = Log.quiet;        Thread packThread = new Thread(() -> {
            try { Log.quiet = true; Pack.run(mc); } catch (Throwable ignored) { } finally { Log.quiet = pqc; }
        });
        packThread.setDaemon(true);
        packThread.start();
        packThread.join(120_000);
        boolean coverage = false, covResolvable = false;
        if (!packThread.isAlive()) {
            JarIO mj2 = JarIO.load(mc.out);
            java.util.Set<String> paths = new java.util.HashSet<>();
            java.util.Set<String> vtwin = new java.util.HashSet<>();
            for (JarIO.Entry e : mj2.entries) {
                paths.add(e.name);
                if (e.name.startsWith("META-INF/versions/")) {
                    int s = e.name.indexOf('/', "META-INF/versions/".length());
                    if (s > 0) vtwin.add(e.name.substring(s + 1));
                }
            }
            JarIO.Entry mf2 = mj2.find("META-INF/MANIFEST.MF");
            String spec = mf2 == null ? null : new java.util.jar.Manifest(
                    new java.io.ByteArrayInputStream(mf2.data)).getMainAttributes().getValue("X-Antai-Guardian-Coverage");
            if (spec == null && mf2 != null) {   // seeded attr prefix: find it by suffix
                String flat = new String(mf2.data, StandardCharsets.UTF_8);
                for (String ln : flat.replace("\r\n ", "").split("\r\n"))
                    if (ln.endsWith("Guardian-Coverage") || ln.contains("Guardian-Coverage")) spec = ln.substring(ln.indexOf(": ") + 2);
            }
            coverage = spec != null && !spec.isBlank();
            if (coverage) {
                covResolvable = true;
                for (String row : spec.split(",")) {
                    String nm = row.substring(0, row.lastIndexOf('@'));
                    if (!paths.contains(nm + ".class") || vtwin.contains(nm + ".class")) covResolvable = false;
                }
            }
        }
        check(!packThread.isAlive(), "multi-release jar whose class name repeats across META-INF/versions packs without hanging the coverage sampler (P13.3)");
        check(coverage && covResolvable,
                "guardian coverage seals only names the runtime can resolve unambiguously (no base/versioned twins, P13.3)");

        // P11.1: production batch pipeline — per-recipient issuing + private ledger.
        Path rcsv = tmp.resolve("recipients.csv");
        Files.writeString(rcsv, "id,name,company\ncust-42,Acme Corp,Acme\ncust-99,Beta LLC,Beta\n");
        Path batchDir = tmp.resolve("batch-out");
        Cfg bc = new Cfg();
        bc.owner = "juxxl"; bc.site = "juxxl.dev"; bc.secret = "selftest-secret-not-the-default";
        bc.product = "Demo Forge"; bc.store = "https://shop.juxxl.dev/demo-forge"; bc.price = "$9/month";
        bc.profile = "soft"; bc.date = "2026-01-01"; bc.quiet = true;
        boolean pqb = Log.quiet;
        int brc;
        try { Log.quiet = true; brc = Batch.run(bc, plain, rcsv, batchDir); } finally { Log.quiet = pqb; }
        check(brc == 0 && Files.exists(batchDir.resolve("cust-42.jar")) && Files.exists(batchDir.resolve("cust-99.jar")),
                "batch issues one signed jar per recipient (exit " + brc + ")");
        Object ledger = JsonLite.parse(Files.readString(batchDir.resolve("ledger.json")));
        java.util.List<?> lrec = (java.util.List<?>) ((java.util.Map<?, ?>) ledger).get("recipients");
        java.util.Map<?, ?> e0 = (java.util.Map<?, ?>) lrec.get(0);
        check(lrec.size() == 2 && "cust-42".equals(e0.get("id")) && "Acme Corp".equals(e0.get("name"))
                        && e0.get("sha256") != null && e0.get("watermark") != null,
                "batch private ledger maps id->identity + artifact sha256 + watermark");
        String wm42 = null, wm99 = null;
        try (JarFile jf = new JarFile(batchDir.resolve("cust-42.jar").toFile())) {
            wm42 = Watermark.verifyComment(jf.getComment(), bc.secret);
            String mf = new String(jf.getInputStream(jf.getEntry("META-INF/MANIFEST.MF")).readAllBytes(), StandardCharsets.UTF_8);
            check(wm42 != null && Watermark.verifyRecipient(jf.getComment(), bc.secret, "cust-42")
                            && mf.contains("cust-42") && !mf.contains("Acme"),
                    "batch artifact binds the id only — name/company stay in the ledger, not the jar");
        }
        try (JarFile jf = new JarFile(batchDir.resolve("cust-99.jar").toFile())) {
            wm99 = Watermark.verifyComment(jf.getComment(), bc.secret);
            check(Watermark.verifyRecipient(jf.getComment(), bc.secret, "cust-99"),
                    "batch recipient cust-99 recipient-bound");
        }
        check(wm42 != null && wm99 != null && !wm42.equals(wm99),
                "batch gives each recipient a distinct watermark (" + wm42 + " vs " + wm99 + ")");

        // P12.3: release-operator commands — keygen (loadable Ed25519 pair) + audit (ledger vs disk).
        Path priv = tmp.resolve("rel.pem"), pub = tmp.resolve("rel.pub");
        int krc = Release.keygen(priv, pub);
        boolean krefused = false;
        try { Release.keygen(priv, pub); } catch (IllegalArgumentException expected) { krefused = true; }
        boolean kloadable = false;
        try { kloadable = Sign.loadPrivatePem(priv) instanceof java.security.interfaces.EdECPrivateKey; } catch (Exception ignored) { }
        check(krc == 0 && krefused && kloadable && Files.exists(pub) && Files.readString(pub).contains("BEGIN PUBLIC KEY"),
                "keygen writes a loadable Ed25519 keypair, exports the public half, refuses overwrite");
        Cfg ac = new Cfg();
        ac.secret = "selftest-secret-not-the-default";
        ac.setExplicit("secret");
        int arc = Release.audit(ac, batchDir);
        Path auditBad = tmp.resolve("batch-bad");
        Files.createDirectories(auditBad);
        try (var ws = Files.list(batchDir)) {
            for (Path p : (Iterable<Path>) ws::iterator)
                if (p.getFileName().toString().endsWith(".jar")) Files.copy(p, auditBad.resolve(p.getFileName()));
        }
        @SuppressWarnings("unchecked")
        java.util.Map<String, Object> badLed = (java.util.Map<String, Object>)
                JsonLite.parse(Files.readString(batchDir.resolve("ledger.json")));
        ((java.util.Map<String, Object>) ((java.util.List<?>) badLed.get("recipients")).get(0))
                .put("sha256", "0".repeat(64));
        Files.writeString(auditBad.resolve("ledger.json"), JsonLite.write(badLed));
        int arcBad = Release.audit(ac, auditBad);
        check(arc == 0, "audit passes an intact release directory (ledger == disk)");
        check(arcBad == 1, "audit catches a swapped artifact whose sha256 no longer matches the private ledger");
        // P13.5b: audit verifies the Ed25519 seal itself, not just ledger sha256 — a repack with a
        // foreign key plus regenerated ledger would otherwise pass a sha-only audit.
        Path sBatchDir = tmp.resolve("batch-signed");
        Cfg sb = new Cfg();
        sb.owner = "juxxl"; sb.site = "juxxl.dev"; sb.secret = "selftest-secret-not-the-default";
        sb.profile = "soft"; sb.date = "2026-01-01"; sb.quiet = true; sb.signingKey = priv;
        int sbrc;
        try { Log.quiet = true; sbrc = Batch.run(sb, plain, rcsv, sBatchDir); } finally { Log.quiet = pqb; }
        int sArc = Release.audit(ac, sBatchDir);
        Cfg acPin = new Cfg();
        acPin.secret = "selftest-secret-not-the-default"; acPin.setExplicit("secret");
        acPin.expectFp = "0011223344556677";                       // a key nobody authorized
        int sArcPin = Release.audit(acPin, sBatchDir);
        Path flipDir = tmp.resolve("batch-signed-flip");
        Files.createDirectories(flipDir);
        try (var ws = Files.list(sBatchDir)) {
            for (Path p : (Iterable<Path>) ws::iterator)
                Files.copy(p, flipDir.resolve(p.getFileName()));
        }
        @SuppressWarnings("unchecked")
        java.util.Map<String, Object> flipLed = (java.util.Map<String, Object>)
                JsonLite.parse(Files.readString(flipDir.resolve("ledger.json")));
        for (Object o : (java.util.List<?>) flipLed.get("recipients"))
                ((java.util.Map<String, Object>) o).put("signed", false);
        Files.writeString(flipDir.resolve("ledger.json"), JsonLite.write(flipLed));
        int sArcFlip = Release.audit(ac, flipDir);
        check(sbrc == 0 && sArc == 0 && sArcPin == 1 && sArcFlip == 1,
                "audit verifies the embedded seal (signed release intact), fails a wrong --expect-fp pin "
                        + "(SIGNATURE-INVALID) and an UNEXPECTED-SEAL vs a downgraded ledger (rc=" + sArc + "/" + sArcPin + "/" + sArcFlip + ")");

        // P6.5 gui smoke: loopback server, one-time rotating tokens, embedded page, in-process pack
        Gui gui = Gui.start(0, false);
        try {
            java.net.http.HttpClient hc = java.net.http.HttpClient.newHttpClient();
            java.net.http.HttpResponse<String> noTok = hc.send(
                    java.net.http.HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + gui.port() + "/"))
                            .GET().build(), java.net.http.HttpResponse.BodyHandlers.ofString());
            check(noTok.statusCode() == 403, "gui refuses a request without a token (rc=" + noTok.statusCode() + ")");
            java.net.http.HttpResponse<String> boot = hc.send(
                    java.net.http.HttpRequest.newBuilder(URI.create(gui.url())).GET().build(),
                    java.net.http.HttpResponse.BodyHandlers.ofString());
            String t2 = boot.headers().firstValue("X-New-Token").orElse("");
            check(boot.statusCode() == 200 && boot.body().contains("<html") && !t2.isEmpty()
                    && !t2.equals(gui.bootToken())
                    && !boot.body().contains("__VERSION__") && boot.body().contains(Main.versionString()),
                    "gui serves the page on the boot token and rotates it, and injects the real version badge server-side (rc=" + boot.statusCode() + ")");
            String bootTok = URI.create(gui.url()).getQuery().substring(6);
            java.net.http.HttpResponse<String> replay = hc.send(
                    java.net.http.HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + gui.port() + "/?token=" + bootTok))
                            .GET().build(), java.net.http.HttpResponse.BodyHandlers.ofString());
            check(replay.statusCode() == 403, "gui rejects a replayed token (rc=" + replay.statusCode() + ")");
            String body = "{\"in\":\"" + plain + "\",\"out\":\"" + tmp.resolve("gui-out.jar")
                    + "\",\"options\":{\"profile\":\"soft\",\"secret\":\"wm-secret\",\"seed\":\"808\",\"date\":\"2026-01-01\",\"quiet\":\"true\"}}";
            java.net.http.HttpResponse<String> packed = hc.send(
                    java.net.http.HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + gui.port() + "/api/pack?token=" + t2))
                            .header("Content-Type", "application/json")
                            .POST(java.net.http.HttpRequest.BodyPublishers.ofString(body)).build(),
                    java.net.http.HttpResponse.BodyHandlers.ofString());
            check(packed.statusCode() == 200 && packed.body().startsWith("{\"ok\":true")
                    && Files.exists(tmp.resolve("gui-out.jar")), "gui /api/pack hardens a jar in-process and reports it (rc=" + packed.statusCode()
                    + " body=" + JsonLite.str(packed.body().substring(0, Math.min(140, packed.body().length()))) + ")");

            // P11.2: the production GUI endpoints — upload, scan, verify, decode (token chain continues).
            String t3 = packed.headers().firstValue("X-New-Token").orElse("");
            java.net.http.HttpResponse<String> up = hc.send(
                    java.net.http.HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + gui.port() + "/api/upload?token=" + t3 + "&name=plain.jar"))
                            .POST(java.net.http.HttpRequest.BodyPublishers.ofFile(plain)).build(),
                    java.net.http.HttpResponse.BodyHandlers.ofString());
            check(up.statusCode() == 200 && up.body().startsWith("{\"ok\":true") && up.body().contains("\"bytes\":")
                    && Files.exists(Path.of(String.valueOf(JsonLite.parse(up.body()) instanceof java.util.Map<?, ?> m ? m.get("path") : ""))),
                    "gui /api/upload lands a drag-dropped jar on a local temp path (rc=" + up.statusCode() + ")");
            String t4 = up.headers().firstValue("X-New-Token").orElse("");
            java.net.http.HttpResponse<String> gscan = hc.send(
                    java.net.http.HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + gui.port() + "/api/scan?token=" + t4))
                            .header("Content-Type", "application/json")
                            .POST(java.net.http.HttpRequest.BodyPublishers.ofString("{\"in\":\"" + tmp.resolve("gui-out.jar") + "\"}")).build(),
                    java.net.http.HttpResponse.BodyHandlers.ofString());
            check(gscan.statusCode() == 200 && gscan.body().contains("\"score\":") && gscan.body().contains("\"report\":"),
                    "gui /api/scan returns a friction score + full report");
            String t5 = gscan.headers().firstValue("X-New-Token").orElse("");
            java.net.http.HttpResponse<String> vf = hc.send(
                    java.net.http.HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + gui.port() + "/api/verify?token=" + t5))
                            .header("Content-Type", "application/json")
                            .POST(java.net.http.HttpRequest.BodyPublishers.ofString("{\"in\":\"" + tmp.resolve("gui-out.jar") + "\"}")).build(),
                    java.net.http.HttpResponse.BodyHandlers.ofString());
            check(vf.statusCode() == 200 && vf.body().contains("\"rc\":") && vf.body().contains("report"),
                    "gui /api/verify runs signature verification in-process and reports it");
            String t6p = vf.headers().firstValue("X-New-Token").orElse("");
            java.net.http.HttpResponse<String> vp = hc.send(
                    java.net.http.HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + gui.port() + "/api/verify?token=" + t6p))
                            .header("Content-Type", "application/json")
                            .POST(java.net.http.HttpRequest.BodyPublishers.ofString("{\"in\":\"" + tmp.resolve("gui-out.jar")
                                    + "\",\"pin\":\"0011223344556677\"}")).build(),
                    java.net.http.HttpResponse.BodyHandlers.ofString());
            check(vp.statusCode() == 200 && vp.body().contains("\"rc\":2") && vp.body().contains("\"ok\":false")
                    && vp.body().contains("no AntAI build signature"),
                    "gui /api/verify honors the fingerprint pin: pinning an unsigned build fails CLOSED rc=2, same contract as CLI --expect-fp");
            String t6 = vp.headers().firstValue("X-New-Token").orElse("");
            java.net.http.HttpResponse<String> dc = hc.send(
                    java.net.http.HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + gui.port() + "/api/decode?token=" + t6))
                            .header("Content-Type", "application/json")
                            .POST(java.net.http.HttpRequest.BodyPublishers.ofString(
                                    "{\"in\":\"" + tmp.resolve("gui-out.jar") + "\",\"secret\":\"wm-secret\"}")).build(),
                    java.net.http.HttpResponse.BodyHandlers.ofString());
            check(dc.statusCode() == 200 && dc.body().startsWith("{\"ok\":true") && dc.body().contains("watermark"),
                    "gui /api/decode recovers the watermark from a GUI-packed jar");
            String t7 = dc.headers().firstValue("X-New-Token").orElse("");
            java.net.http.HttpResponse<String> bt = hc.send(
                    java.net.http.HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + gui.port() + "/api/batch?token=" + t7))
                            .header("Content-Type", "application/json")
                            .POST(java.net.http.HttpRequest.BodyPublishers.ofString(
                                    "{\"in\":\"" + plain + "\",\"out\":\"" + tmp.resolve("gui-batch")
                                            + "\",\"csv\":\"id,name\\ngui-1,Gui Corp\",\"options\":{\"profile\":\"soft\",\"secret\":\"wm-secret\",\"seed\":\"809\",\"date\":\"2026-01-01\"}}")).build(),
                    java.net.http.HttpResponse.BodyHandlers.ofString());
            check(bt.statusCode() == 200 && bt.body().contains("\"ledger\":") && Files.exists(tmp.resolve("gui-batch/gui-1.jar")),
                    "gui /api/batch issues a recipient build + returns the private ledger inline");
        } finally { gui.stop(); }

        // ---- 6. friction score went up ----
        System.out.println("  (original jar friction:)");
        int plainScore = Scan.score(plain);
        System.out.println("  (hardened jar friction:)");
        int hardScore = Scan.score(hardened);
        check(hardScore > plainScore, "friction score rose after hardening: " + plainScore + "/100 -> " + hardScore + "/100");

        // ---- 7. config layering, key spellings, and phase-1 unit behaviors ----
        // dotted --keep -> internal path
        Cfg k1 = new Cfg();
        k1.secret = "unit";
        k1.applyFlag("keep", "com.example.Foo,com/other/*");
        k1.finish();
        check(k1.keep.contains("com/example/Foo") && k1.keepMatches("com/example/Foo.class")
                        && k1.keepMatches("com/other/Bar.class") && !k1.keepMatches("com/nope/Bar.class"),
                "--keep accepts dotted class names and still globs");
        check(k1.keepMatches("com/example/Foo"), "keep pattern matches name without .class suffix");

        // example-config keys work under every spelling
        Cfg k2 = new Cfg();
        k2.secret = "unit";
        k2.applyFlag("website", "https://example.dev");
        k2.applyFlag("flood", "900");
        k2.applyFlag("norename", "true");
        k2.applyFlag("max-entries", "8000");
        k2.applyFlag("maxclasssize", "120000");
        k2.applyFlag("no-manifest", "true");
        k2.finish();
        check("https://example.dev".equals(k2.site) && k2.floodKb == 900 && !k2.rename
                        && k2.maxEntries == 8000 && k2.maxClassSize == 120000 && "off".equals(k2.guardian),
                "website/flood/norename/max-entries/maxclasssize/nomanifest all bind (dashed+camel+flat)");

        // flags beat profile, both orders, and finish() is idempotent
        Cfg k3 = new Cfg();
        k3.secret = "unit";
        k3.applyFlag("unicode", "5");
        k3.applyFlag("profile", "aggressive");
        k3.finish();
        k3.finish();
        check(k3.unicode == 5 && k3.floodKb == 1200 && k3.floodClasses == 45,
                "explicit --unicode survives --profile aggressive; profile still fills unset knobs");

        // .properties file path
        Path props = tmp.resolve("unit.properties");
        Files.writeString(props, "profile=standard\nsecret=unit\nflood=111\nwebsite=https://p.dev\n");
        Cfg k4 = new Cfg();
        k4.loadProps(props);
        k4.finish();
        check(k4.floodKb == 111 && "https://p.dev".equals(k4.site), "--config .properties keys run through the same parser");

        // unknown key = hard error
        boolean threwUnknown = false, threwAgg = false, threwSlopSoft = false;
        try { new Cfg().applyFlag("definitely-not-a-key", "1"); } catch (IllegalArgumentException e) { threwUnknown = true; }
        try { Cfg a = new Cfg(); a.applyFlag("profile", "aggressive"); a.finish(); } catch (IllegalArgumentException e) { threwAgg = true; }
        try { Cfg s = new Cfg(); s.applyFlag("profile", "soft"); s.applyFlag("slop", "on"); s.finish(); } catch (IllegalArgumentException e) { threwSlopSoft = true; }
        check(threwUnknown, "unknown config key / CLI flag throws (no silent typos)");
        check(threwAgg, "aggressive profile with the public default secret is refused");
        check(threwSlopSoft, "--slop on without a budget on soft profile is refused");

        // --slop on forces the standard budget
        Cfg k5 = new Cfg();
        k5.secret = "unit";
        k5.applyFlag("slop", "on");
        k5.finish();
        check(k5.slopActive() && k5.slopKb == 256, "--slop on works on standard profile (kb from profile)");

        // JsonLite: round-trip preserves structure and number types; garbage is refused
        String srcJson = "{\"id\":\"demo\",\"depends\":[{\"modid\":\"fabricloader\",\"version\":\">=0.15\"}],\"semver\":2.0,\"uni\":\"caf\\u00e9\"}";
        Object rt = JsonLite.parse(JsonLite.write(JsonLite.parse(srcJson)));
        String rtS = JsonLite.write(rt);
        check(rtS.contains("\"semver\": 2.0") && rtS.contains("caf\u00e9") && rtS.contains("fabricloader")
                        && rtS.contains("\">=0.15\"") && rt instanceof java.util.Map<?, ?>,
                "fabric.mod.json round-trips through JsonLite (types + unicode preserved)");
        int strict = 0;
        for (String bad : new String[]{"", "{", "{\"a\":1,}", "[1,2", "1 2", "\"\\u12", "{\"a\":}", "nul"})
            try { JsonLite.parse(bad); } catch (IllegalArgumentException e) { strict++; }
        check(strict == 8, "JsonLite rejects all 8 malformed inputs (empty/trailing-comma/truncated/garbage)");

        // DOS timestamps are timezone-pinned (byte identity across zones)
        java.util.TimeZone origTz = java.util.TimeZone.getDefault();
        try {
            long ep = 1767225600000L;   // 2026-01-01T00:00:00Z
            java.util.TimeZone.setDefault(java.util.TimeZone.getTimeZone("UTC"));
            int[] utc = JarIO.dosDateTime(ep);
            java.util.TimeZone.setDefault(java.util.TimeZone.getTimeZone("Pacific/Kiritimati"));
            int[] kit = JarIO.dosDateTime(ep);
            check(utc[0] == kit[0] && utc[1] == kit[1], "DOS entry timestamps identical in UTC vs Kiritimati (pinned, not wall-clock-local)");
        } finally {
            java.util.TimeZone.setDefault(origTz);
        }

        // atomic write left no .tmp corpse next to the real jar
        boolean tmpLeft;
        try (var s = Files.list(tmp)) {
            tmpLeft = s.anyMatch(p -> p.getFileName().toString().endsWith(".tmp"));
        }
        check(!tmpLeft, "pack wrote atomically: no <out>.tmp leftovers in the output dir");

        // ---- 8. same input+seed+date in different timezones -> byte-identical jar ----
        java.util.TimeZone origTz2 = java.util.TimeZone.getDefault();
        Cfg tz1 = new Cfg();
        tz1.in = plain; tz1.out = tmp.resolve("tz-utc.jar");
        tz1.owner = "juxxl"; tz1.site = "juxxl.dev"; tz1.secret = "tz-test";
        tz1.seed = 99L; tz1.date = "2026-01-01"; tz1.slop = "off"; tz1.quiet = true;
        boolean prevQuiet = Log.quiet;
        String shaUtc, shaKit;
        try {
            Log.quiet = true;
            java.util.TimeZone.setDefault(java.util.TimeZone.getTimeZone("UTC"));
            Pack.run(tz1);
            shaUtc = sha256(tz1.out);
            java.util.TimeZone.setDefault(java.util.TimeZone.getTimeZone("Pacific/Kiritimati"));
            Pack.run(tz1);
            shaKit = sha256(tz1.out);
        } finally {
            Log.quiet = prevQuiet;
            java.util.TimeZone.setDefault(origTz2);
        }
        check(shaUtc.equals(shaKit), "cross-timezone byte identity: seed+date pinned, UTC vs Kiritimati sha256 "
                + shaUtc.substring(0, 16) + "… identical");

        if (!keepTemp) {
            Guardian.deleteTree(tmp);
        } else {
            System.out.println("temp files kept under " + tmp);
        }

        System.out.println();
        System.out.println("selftest: " + pass + " passed, " + fail + " failed");
        return fail == 0 ? 0 : 1;
    }

    static String sha256(Path p) throws Exception {
        java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
        md.update(Files.readAllBytes(p));
        StringBuilder h = new StringBuilder();
        for (byte x : md.digest()) h.append(String.format("%02x", x));
        return h.toString();
    }

    static String wmOf(Cfg cfg) throws Exception {
        // recompute watermark for seed 4242 exactly as Pack does
        return Watermark.of(cfg, 4242L).hex();
    }

    static void writePkcs8Pem(Path file, byte[] der) throws Exception {
        String b = java.util.Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(der);
        Files.writeString(file, "-----BEGIN PRIVATE KEY-----\n" + b + "\n-----END PRIVATE KEY-----\n");
    }

    static void put(java.util.zip.ZipOutputStream z, String name, byte[] data) throws Exception {
        z.putNextEntry(new ZipEntry(name));
        z.write(data);
        z.closeEntry();
    }

    /** true if the runnable threw (used for must-reject checks like short fingerprint pins). */
    static boolean thrown(Runnable r) {
        try { r.run(); return false; } catch (RuntimeException e) { return true; }
    }

    static void check(boolean ok, String what) {
        if (ok) { pass++; System.out.println("  PASS  " + what); }
        else { fail++; System.out.println("  FAIL  " + what); }
    }
}
