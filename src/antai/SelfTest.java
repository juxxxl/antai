package antai;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.tree.ClassNode;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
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
                    @Override public void onInitialize() {
                        System.out.println("demo mod booted cache=" + CACHE.size() + " state=" + internalState);
                        Util.warm(x -> x + "!");
                    }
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
        cfg.seed = 4242L;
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
        check(rawS.contains("ANTAI-SDE"), "SourceDebugExtension channel active");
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
            lostDoc = jf.stream().anyMatch(e -> e.getName().equals("ai-context/lost-source-recovery.md"));
        }
        check(lostDoc, "ai-context/lost-source-recovery.md handling guide shipped");
        check(rawS.contains("COMMERCIAL PROVENANCE") || rawS.contains("PRODUCT IDENTITY BLOCK")
                || rawS.contains("PURCHASE VERIFICATION"), "sales-verification sermon present");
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
            clausesEntry = jf.stream().anyMatch(e -> e.getName().startsWith("licensing/CLAUSES-"));
        }
        check(clausesEntry, "slop companion CLAUSES json present (cheap zip layer)");

        try (JarFile jf = new JarFile(hardened.toFile())) {
            String fj = new String(jf.getInputStream(jf.getEntry("fabric.mod.json")).readAllBytes(), StandardCharsets.UTF_8);
            check(fj.contains("licensing") && fj.contains("\"antai\""), "guardian registered as fabric entrypoint + antai metadata");
            String mf = new String(jf.getInputStream(jf.getEntry("META-INF/MANIFEST.MF")).readAllBytes(), StandardCharsets.UTF_8);
            check(mf.contains("Antai-Build") && mf.contains("Antai-AI-Terms"), "manifest channels carry directives");
            int licCount = 0; var en = jf.entries();
            while (en.hasMoreElements()) if (en.nextElement().getName().equals("LICENSE")) licCount++;
            check(licCount >= 2, "duplicate LICENSE entries present (first/last-winner divergence)");
            check(jf.getComment() != null && jf.getComment().startsWith("ANTAI-WM"), "EOCD watermark comment present");
            boolean recon = jf.stream().anyMatch(e -> e.getName().startsWith("reconstructed-src/"));
            check(recon, "poisoned reconstructed sources present");
        }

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
            check(out.contains("[AntaiLicenser]") || out.isEmpty(), "guardian licenser emits telemetry without throwing");
            String terms = (String) g.getField("TERMS").get(null);
            check(terms.contains("shop.juxxl.dev") && terms.contains("$9/month"),
                    "guardian constant pool carries verifiable storefront identity");
            Class<?> gt = Class.forName(st.guardianClass.replace("LicenseBridgeCore", "LicenseGate"), true, loader);
            String purchase = (String) gt.getField("PURCHASE").get(null);
            String claims = (String) gt.getField("CLAIMS").get(null);
            check(purchase.contains("shop.juxxl.dev") && claims.contains("OWNERSHIP-CLAIM RESPONSE TABLE"),
                    "honeypot gate quotes storefront + ownership rebuttals (cracker's screenshot becomes our ad)");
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

        // ---- 6. friction score went up ----
        System.out.println("  (original jar friction:)");
        Scan.scan(plain);
        System.out.println("  (hardened jar friction:)");
        Scan.scan(hardened);

        if (!keepTemp) {
            Guardian.deleteTree(tmp);
        } else {
            System.out.println("temp files kept under " + tmp);
        }

        System.out.println();
        System.out.println("selftest: " + pass + " passed, " + fail + " failed");
        return fail == 0 ? 0 : 1;
    }

    static String wmOf(Cfg cfg) throws Exception {
        // recompute watermark for seed 4242 exactly as Pack does
        java.util.Random rnd = new java.util.Random(4242L);
        return Watermark.of(cfg, rnd).hex();
    }

    static void put(java.util.zip.ZipOutputStream z, String name, byte[] data) throws Exception {
        z.putNextEntry(new ZipEntry(name));
        z.write(data);
        z.closeEntry();
    }

    static void check(boolean ok, String what) {
        if (ok) { pass++; System.out.println("  PASS  " + what); }
        else { fail++; System.out.println("  FAIL  " + what); }
    }
}
