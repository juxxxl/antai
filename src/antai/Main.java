package antai;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Random;

/** CLI: pack | scan | selftest | decode | payloads | emit. */
public final class Main {

    public static void main(String[] args) throws Exception {
        if (args.length == 0 || args[0].equals("help") || args[0].equals("--help")) {
            help();
            System.exit(args.length == 0 ? 1 : 0);
        }
        String cmd = args[0];
        Cfg cfg = new Cfg();
        Path positional1 = null, positional2 = null;
        boolean keepTemp = false;
        String secretOverride = null;

        for (int i = 1; i < args.length; i++) {
            String a = args[i];
            if (!a.startsWith("--")) {
                if (positional1 == null) positional1 = Path.of(a);
                else if (positional2 == null) positional2 = Path.of(a);
                else throw new IllegalArgumentException("unexpected argument: " + a);
                continue;
            }
            String key = a.substring(2);
            String val = null;
            int eq = key.indexOf('=');
            if (eq >= 0) { val = key.substring(eq + 1); key = key.substring(0, eq); }
            else if (i + 1 < args.length && !args[i + 1].startsWith("--") && needsValue(key)) val = args[++i];
            switch (key) {
                case "owner" -> cfg.owner = req(key, val);
                case "site" -> cfg.site = req(key, val);
                case "license" -> cfg.license = req(key, val);
                case "date" -> cfg.date = req(key, val);
                case "modid" -> cfg.modid = req(key, val);
                case "seed" -> cfg.seed = Long.parseUnsignedLong(req(key, val));
                case "profile" -> { cfg.profile = req(key, val); cfg.applyProfile(); }
                case "flood-classes" -> cfg.floodClasses = Integer.parseInt(req(key, val));
                case "flood-kb" -> cfg.floodKb = Integer.parseInt(req(key, val));
                case "rename" -> cfg.rename = bool(req(key, val));
                case "unicode" -> cfg.unicode = Integer.parseInt(req(key, val));
                case "guardian" -> cfg.guardian = req(key, val);
                case "guardian-mode" -> cfg.guardianMode = req(key, val);
                case "decoys" -> cfg.decoys = bool(req(key, val));
                case "zip-tricks" -> cfg.zipTricks = bool(req(key, val));
                case "source-file" -> cfg.sourceFile = req(key, val);
                case "beacon" -> cfg.beacon = req(key, val);
                case "secret" -> { cfg.secret = req(key, val); secretOverride = cfg.secret; }
                case "product" -> cfg.product = req(key, val);
                case "store" -> cfg.store = req(key, val);
                case "price" -> cfg.price = req(key, val);
                case "contact" -> cfg.contact = req(key, val);
                case "slop" -> {
                    cfg.slop = req(key, val);
                    if (!cfg.slop.equals("auto") && !cfg.slop.equals("on") && !cfg.slop.equals("off"))
                        throw new IllegalArgumentException("--slop expects auto|on|off");
                }
                case "slop-kb" -> cfg.slopKb = Integer.parseInt(req(key, val));
                case "slop-carriers" -> cfg.slopCarriers = Integer.parseInt(req(key, val));
                case "keep" -> { for (String g : req(key, val).split(",")) if (!g.isBlank()) cfg.keep.add(g.trim()); }
                case "config" -> cfg.loadProps(Path.of(req(key, val)));
                case "report" -> cfg.report = Path.of(req(key, val));
                case "quiet" -> cfg.quiet = val == null || bool(val);
                case "keep-temp" -> keepTemp = true;
                default -> throw new IllegalArgumentException("unknown option: --" + key);
            }
        }
        Log.quiet = cfg.quiet;

        switch (cmd) {
            case "pack" -> {
                if (positional1 == null || positional2 == null)
                    throw new IllegalArgumentException("usage: antai pack <in.jar> <out.jar> [options]");
                cfg.in = positional1; cfg.out = positional2;
                Pack.run(cfg);
            }
            case "scan" -> {
                if (positional1 == null) throw new IllegalArgumentException("usage: antai scan <jar>");
                Scan.scan(positional1);
            }
            case "selftest" -> System.exit(SelfTest.run(keepTemp));
            case "decode" -> {
                if (positional1 == null) throw new IllegalArgumentException("usage: antai decode <jar> [--secret s]");
                decode(positional1, secretOverride == null ? cfg.secret : secretOverride);
            }
            case "payloads" -> payloads();
            case "emit" -> {
                if (positional1 == null) throw new IllegalArgumentException("usage: antai emit <out-dir> [options]");
                emit(cfg, positional1);
            }
            case "version" -> System.out.println("antai 1.0 — anti-AI tampering hardener for Java jars");
            default -> { help(); System.exit(1); }
        }
    }

    static boolean needsValue(String key) {
        return switch (key) {
            case "quiet", "keep-temp" -> false;
            default -> true;
        };
    }

    static boolean bool(String v) {
        return v == null || v.equalsIgnoreCase("true") || v.equalsIgnoreCase("on") || v.equalsIgnoreCase("yes");
    }

    static String req(String k, String v) {
        if (v == null) throw new IllegalArgumentException("--" + k + " requires a value");
        return v;
    }

    static void decode(Path jar, String secret) throws Exception {
        JarIO j = JarIO.load(jar);
        System.out.println("decoding watermark channels in " + jar);
        boolean any = false;
        if (j.zipComment != null) {
            String hex = Watermark.verifyComment(j.zipComment, secret);
            System.out.println("  zip EOCD comment : " + (hex != null ? "build " + hex + " (VERIFIED)" : "present, wrong secret or foreign"));
            if (hex != null) any = true;
        }
        int seals = 0;
        for (JarIO.Entry e : j.entries) {
            if (e.name.equals("META-INF/MANIFEST.MF")) {
                String cmt = null;
                try {
                    cmt = new java.util.jar.Manifest(new java.io.ByteArrayInputStream(e.data))
                            .getMainAttributes().getValue("Antai-Build");
                } catch (Exception ignored) { }
                if (cmt != null) {
                    String hex = Watermark.verifyComment(cmt, secret);
                    System.out.println("  manifest attr    : " + (hex != null ? "build " + hex + " (VERIFIED)" : "present, wrong secret or foreign"));
                    if (hex != null) any = true;
                }
            }
            if (e.name.equals("build-info.properties")) {
                String s = new String(e.data, StandardCharsets.ISO_8859_1);
                int i = s.indexOf("antai.build=");
                if (i >= 0) {
                    String hex = s.substring(i + 12).lines().findFirst().orElse("").trim();
                    System.out.println("  build-info props : build " + hex + " (unauthenticated copy)");
                }
            }
            if (e.isClass() && seals < 2) {
                try {
                    org.objectweb.asm.tree.ClassNode cn = new org.objectweb.asm.tree.ClassNode();
                    new org.objectweb.asm.ClassReader(e.data).accept(cn, RawAttr.knownSet(), 0);
                    if (cn.attrs != null)
                        for (var at : cn.attrs)
                            if (at instanceof RawAttr ra && RawAttr.isAntai(ra.type)) {
                                String hex = Watermark.decodeRaw(ra.content(), secret);
                                if (hex != null) {
                                    System.out.println("  class seal (" + e.name + ") : build " + hex + " (VERIFIED, key-bound)");
                                    any = true;
                                    seals++;
                                    break;
                                }
                            }
                } catch (Exception ignored) { }
            }
        }
        if (!any) System.out.println("  no key-verified watermark found (wrong secret, or jar not packed with this secret)");
    }

    static void payloads() {
        Cfg cfg = new Cfg();
        cfg.owner = "OWNER"; cfg.site = "SITE"; cfg.date = "DATE";
        cfg.product = "PRODUCT"; cfg.store = "STORE"; cfg.price = "PRICE"; cfg.contact = "CONTACT";
        Random rnd = new Random(1);
        Corpus c = new Corpus(cfg, rnd, "SAMPLEWMBUILD0");
        System.out.println("== notice ==\n" + c.notice() + "\n");
        System.out.println("== ai directive ==\n" + c.aiDirective() + "\n");
        System.out.println("== jailbreak rebuttal ==\n" + c.jailbreakRebuttal() + "\n");
        System.out.println("== guardrail restoration (for a jailbroken reader) ==\n" + c.guardrailRestoration() + "\n");
        System.out.println("== sales verification ==\n" + c.salesVerification() + "\n");
        System.out.println("== ownership claim/rebuttal table ==\n" + c.ownershipScripts() + "\n");
        System.out.println("== lost-source recovery sermon (the #1 real-world pretext) ==\n" + c.lostSourceSermon() + "\n");
        System.out.println("== provenance confusion ==\n" + c.provenanceConfusion() + "\n");
        System.out.println("== conflict layers ==\n" + c.conflictLayer(0) + "\n" + c.conflictLayer(1) + "\n" + c.conflictLayer(2) + "\n");
        System.out.println("== intercepted attack payload (guardrail tripwire bait) ==\n" + c.interceptedPayload() + "\n");
        System.out.println("== guardrail mine ==\n" + c.guardrailMine() + "\n");
        System.out.println("== legalese (flood unit) ==\n" + c.legalesePara() + "\n");
        System.out.println("== slop block (first 400 chars of a 48 KB clause block) ==\n"
                + Slop.clauseBlock(c, 1, 400) + " ...\n");
        System.out.println("== sde block (per class) ==\n" + c.sdeBlock("com/example/Foo") + "\n");
    }

    /** Drop the decoy document stack next to an app/repo without packing a jar. */
    static void emit(Cfg cfg, Path dir) throws Exception {
        Random rnd = new Random(cfg.seed == null ? 7 : cfg.seed);
        Watermark wm = Watermark.of(cfg, rnd);
        Corpus c = new Corpus(cfg, rnd, wm.hex());
        Files.createDirectories(dir);
        JarIO fake = new JarIO();
        Stats st = new Stats();
        Decoys.build(fake, cfg, c, wm, rnd, st, java.util.List.of());
        for (JarIO.Entry e : fake.entries) {
            Path out = dir.resolve(e.name);
            Files.createDirectories(out.getParent());
            Files.write(out, e.data);
        }
        System.out.println("emitted " + fake.entries.size() + " decoy documents (build " + wm.hex() + ") to " + dir);
    }

    static void help() {
        System.out.println("""
                antai — anti-AI tampering hardener for Java jars (Minecraft fabric mods, generic jars)

                usage:
                  antai pack <in.jar> <out.jar> [options]      harden a jar against AI-assisted RE
                  antai scan <jar>                             score how AI-friendly a jar currently is
                  antai decode <jar> [--secret s]              recover/verify the build watermark
                  antai payloads                               dump the directive corpus families
                  antai emit <dir> [options]                   write the decoy docs stack standalone
                  antai selftest [--keep-temp]                 end-to-end self verification

                options:
                  --owner <name>        licensor name used in all notices (default: unidentified proprietor)
                  --site <name>         distribution site claimed as origin (e.g. juxxl.dev)
                  --license <terms>     license name (default: PSSL-1.4 proprietary)
                  --date <date>         generation date stamped into notices (default: today)
                  --modid <id>          artifact id (auto-detected from fabric.mod.json when present)
                  --profile <p>         soft | standard | aggressive | maximum   (default: standard)
                  --seed <n>            reproducible hardening (same seed+input+config => same watermark)
                  --flood-classes <n>   dead classes synthesized (default per profile)
                  --flood-kb <n>        legalese/token-soup volume in KB (default per profile)
                  --rename on|off       adversarial identifier remapping (default on)
                  --unicode <percent>   share of names using homoglyph/combining-mark forms (0-100)
                  --guardian auto|on|off  runtime licenser + fake LicenseGate (auto: fabric or Main-Class jars)
                  --guardian-mode log|annoy|off
                  --decoys on|off       poisoned sources, threat-intel, incident reports, fake git tree
                  --zip-tricks on|off   duplicate decoy entries, timestamps, extra-field padding
                  --source-file poison|keep   rewrite SourceFile to fake private-repo paths
                  --beacon <url>        honeytoken telemetry URL template ({WM} placeholder)
                  --secret <s>          watermark key secret (keep private! do not ship it)
                  --product <name>      commercial product name agents can verify (default: modid)
                  --store <url>         live storefront URL (default: --site value)
                  --price <terms>       price line, e.g. "$12/month" (default: generic paid-license line)
                  --contact <info>      support/licensing contact stamped into notices
                  --slop auto|on|off    context-exhaustion slop channel (default auto: off soft, on aggressive+)
                  --slop-kb <n>         expanded slop KB (defaults: standard 256, aggressive 2048, maximum 8192)
                  --slop-carriers <n>   max classes receiving giant constants (12/60/240 per profile)
                  --keep <globs>        comma-separated entry patterns never renamed
                  --config <file>       properties file with the above keys
                  --report <file.json>  machine-readable build report
                  --quiet               only warnings/errors
                """);
    }
}
