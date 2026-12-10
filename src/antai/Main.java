package antai;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Random;

/** CLI: pack | scan | selftest | decode | payloads | emit. */
public final class Main {

    public static void main(String[] args) {
        try {
            run(args);
        } catch (IllegalArgumentException usage) {
            System.err.println("antai: " + usage.getMessage());
            System.err.println("antai: see `antai help` for usage; exit 2 = bad input/config");
            System.exit(2);
        } catch (Throwable t) {
            System.err.println("antai: " + (t.getMessage() == null ? t.getClass().getName() : t.getMessage()));
            if (Boolean.getBoolean("antai.debug")) t.printStackTrace(System.err);
            System.exit(1);
        }
    }

    static void run(String[] args) throws Exception {
        if (args.length == 0 || args[0].equals("help") || args[0].equals("--help")) {
            help();
            System.exit(args.length == 0 ? 1 : 0);
        }
        if (args[0].equals("--version") || args[0].equals("-v")) { args = new String[]{"version"}; }
        String cmd = args[0];
        Cfg cfg = new Cfg();
        Path positional1 = null, positional2 = null, positional3 = null;
        boolean keepTemp = false;

        for (int i = 1; i < args.length; i++) {
            String a = args[i];
            if (!a.startsWith("--")) {
                if (positional1 == null) positional1 = Path.of(a);
                else if (positional2 == null) positional2 = Path.of(a);
                else if (positional3 == null) positional3 = Path.of(a);
                else throw new IllegalArgumentException("unexpected argument: " + a);
                continue;
            }
            String key = a.substring(2);
            String val = null;
            int eq = key.indexOf('=');
            if (eq >= 0) { val = key.substring(eq + 1); key = key.substring(0, eq); }
            else if (i + 1 < args.length && !args[i + 1].startsWith("--") && needsValue(key)) val = args[++i];
            if (key.equals("keep-temp")) { keepTemp = true; continue; }
            if (key.equals("config")) {
                cfg.loadProps(Path.of(Cfg.str("config", val)));
                cfg.setExplicit("config");
                continue;
            }
            cfg.applyFlag(key, val);
        }
        Log.quiet = cfg.quiet;
        cfg.finish();

        switch (cmd) {
            case "pack" -> {
                if (positional1 == null || positional2 == null)
                    throw new IllegalArgumentException("usage: antai pack <in.jar> <out.jar> [options]");
                cfg.in = positional1; cfg.out = positional2;
                Pack.run(cfg);
            }
            case "batch" -> {
                if (positional1 == null || positional2 == null || positional3 == null)
                    throw new IllegalArgumentException("usage: antai batch <in.jar> <recipients.csv> <out-dir> [options]");
                System.exit(Batch.run(cfg, positional1, positional2, positional3));
            }
            case "scan" -> {
                if (positional1 == null) throw new IllegalArgumentException("usage: antai scan <jar>");
                Scan.scan(positional1);
            }
            case "selftest" -> System.exit(SelfTest.run(keepTemp));
            case "decode" -> {
                if (positional1 == null) throw new IllegalArgumentException("usage: antai decode <jar> [--secret s]");
                if (!cfg.isExplicit("secret"))
                    System.out.println("note: decoding with the built-in default secret — pass --secret for real builds");
                decode(positional1, cfg.secret, cfg.recipient);
            }
            case "verify" -> {
                if (positional1 == null) throw new IllegalArgumentException("usage: antai verify <jar> [--signing-key <pem>] [--expect-fp <hex>]");
                System.exit(Sign.verify(positional1, cfg.signingKey, cfg.expectFp));
            }
            case "keygen" -> {
                if (positional1 == null) throw new IllegalArgumentException("usage: antai keygen <private.pem> [public.pub]");
                System.exit(Release.keygen(positional1, positional2));
            }
            case "audit" -> {
                if (positional1 == null) throw new IllegalArgumentException("usage: antai audit <release-dir> --secret <s>");
                System.exit(Release.audit(cfg, positional1));
            }
            case "payloads" -> payloads();
            case "emit" -> {
                if (positional1 == null) throw new IllegalArgumentException("usage: antai emit <out-dir> [options]");
                emit(cfg, positional1);
            }
            case "gui" -> {
                Gui g = Gui.start(cfg.guiPort);
                Thread.currentThread().join();   // serve until killed; daemon executor never blocks exit on its own
            }
            case "version" -> System.out.println("antai " + versionString()
                    + " — anti-AI tampering hardener for Java jars");
            default -> { help(); System.exit(1); }
        }
    }

    /** Version from the VERSION resource baked into the jar by build.sh; "dev" when run loose. */
    static String versionString() {
        try (var in = Main.class.getResourceAsStream("/VERSION")) {
            if (in != null) return new String(in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8).trim();
        } catch (Exception ignore) { }
        return "dev";
    }

    static boolean needsValue(String key) {
        return switch (Cfg.normKey(key)) {
            case "quiet", "keeptemp" -> false;
            default -> true;
        };
    }

    /**
     * Watermark recovery without any fixed product literal: every channel is found by SHAPE
     * (comment id/chk format, attribute-name shape, properties key shape), so a build whose
     * names were seeded still decodes. Sealed channels are verified against the secret.
     */
    static void decode(Path jar, String secret, String recipient) throws Exception {
        JarIO j = JarIO.load(jar);
        System.out.println("decoding watermark channels in " + jar);
        boolean any = false;
        boolean zipV = false, mfV = false, sealV = false;   // P9.4: independent key-verified channels
        String firstVerified = null;   // P13.3: first key-verified build id = the ground truth for cross-checking
        java.util.Set<String> attrNames = new java.util.LinkedHashSet<>();
        java.util.Set<String> rcpts = new java.util.LinkedHashSet<>();
        if (j.zipComment != null) {
            String hex = Watermark.verifyComment(j.zipComment, secret);
            System.out.println("  zip EOCD comment : " + (hex != null ? "build " + hex + " (VERIFIED)" : "present, wrong secret or foreign"));
            if (hex != null) { any = true; zipV = true; if (firstVerified == null) firstVerified = hex; }
            collectCommentHints(j.zipComment, attrNames);
            String rt = Watermark.commentRecipient(j.zipComment);
            if (rt != null) rcpts.add(rt);
        }
        for (JarIO.Entry e : j.entries) {
            if (e.name.equals("META-INF/MANIFEST.MF")) {
                try {
                    java.util.jar.Manifest mf = new java.util.jar.Manifest(new java.io.ByteArrayInputStream(e.data));
                    // scan EVERY main attribute value for the comment shape — attribute names rotate per build
                    for (var key : mf.getMainAttributes().keySet()) {
                        String v = mf.getMainAttributes().getValue(String.valueOf(key));
                        if (v != null && Watermark.parseComment(v) != null) {
                            String hex = Watermark.verifyComment(v, secret);
                            System.out.println("  manifest attr (" + key + ") : "
                                    + (hex != null ? "build " + hex + " (VERIFIED)" : "present, wrong secret or foreign"));
                            if (hex != null) { any = true; mfV = true; if (firstVerified == null) firstVerified = hex; }
                            collectCommentHints(v, attrNames);
                            String rt = Watermark.commentRecipient(v);
                            if (rt != null) rcpts.add(rt);
                        }
                    }
                } catch (Exception ignored) { }
            }
            if (e.name.equals("build-info.properties")) {
                java.util.regex.Matcher m = PROPS_BUILD.matcher(new String(e.data, StandardCharsets.ISO_8859_1));
                if (m.find())
                    System.out.println("  build-info props : build " + m.group(1) + " (unauthenticated copy)");
            }
            if (e.isClass()) {
                // attribute smugglers name themselves by shape in the constant pool; harvest names
                String raw = new String(e.data, StandardCharsets.ISO_8859_1);
                java.util.regex.Matcher m = ATTR_SHAPE.matcher(raw);
                while (m.find()) attrNames.add(m.group());
            }
        }
        java.util.List<org.objectweb.asm.Attribute> set = new java.util.ArrayList<>();
        for (org.objectweb.asm.Attribute a : RawAttr.knownSet()) set.add(a);
        for (String n : attrNames) set.add(new RawAttr(n));
        int seals = 0;
        for (JarIO.Entry e : j.entries) {
            if (!e.isClass() || seals >= 2) continue;
            try {
                org.objectweb.asm.tree.ClassNode cn = new org.objectweb.asm.tree.ClassNode();
                new org.objectweb.asm.ClassReader(e.data).accept(cn, set.toArray(new org.objectweb.asm.Attribute[0]), 0);
                if (cn.attrs != null)
                    for (var at : cn.attrs)
                        if (at instanceof RawAttr ra && isSealShape(ra.type)) {
                            String hex = Watermark.decodeRaw(ra.content(), secret);
                            if (hex != null) {
                                System.out.println("  class seal (" + e.name + ") : build " + hex + " (VERIFIED, key-bound)");
                                any = true;
                                sealV = true;
                                if (firstVerified == null) firstVerified = hex;
                                seals++;
                                break;
                            }
                        }
            } catch (Exception ignored) { }
        }
        for (String rt : rcpts) {
            if (recipient != null) {
                String expect = Watermark.recipientTag(secret, recipient);
                System.out.println("  recipient binding: tag " + rt + (expect.equalsIgnoreCase(rt)
                        ? " CONFIRMED for recipient '" + recipient + "' (secret-bound)"
                        : " does NOT match recipient '" + recipient + "'"));
                if (expect.equalsIgnoreCase(rt)) any = true;
            } else {
                System.out.println("  recipient binding: build carries rcpt tag " + rt
                        + " (pass --recipient <id> with --secret to test a candidate)");
                any = true;
            }
        }
        // P13.3 (red-team B run 4): forged/stripped jars passed every reader because no tool
        // compared the identity the channels PRINT against the identity the keyed tags CRYPT.
        // Cross-check now: plaintext build ids per channel + how many real classes carry each
        // candidate in their constant pool. Disagreement = partial rewrite, said out loud.
        crossCheckIdentity(j, secret, firstVerified);
        int verified = (zipV ? 1 : 0) + (mfV ? 1 : 0) + (sealV ? 1 : 0);
        System.out.println("  attribution confidence: " + grade(verified)
                + " (" + verified + "/3 independent channels key-verified; zip comment / manifest / class seal)");
        if (!any) System.out.println("  no key-verified watermark found (wrong secret, or jar not packed with this secret)");
    }

    /** P9.4: graded attribution confidence (prompt-injection-honeypot / leaktrace honesty).
     *  More independent key-verified channels => higher confidence; never inflate a single
     *  unverified hit into an attribution. */
    static String grade(int channels) {
        return switch (channels) {
            case 0 -> "none";
            case 1 -> "low";
            case 2 -> "medium";
            default -> "high";
        };
    }

    /**
     * P13.3 (red-team B run 4): identity cross-check. The keyed channels (chk/rcpt/class seal)
     * are the only tamper-evident identity; every OTHER channel prints a build id in plaintext
     * that an attacker rewrites for free. Compare them: plaintext ids that disagree with the
     * keyed truth (or with each other) mean a partial rewrite or a forged identity label. The
     * constant pool acts as the witness population — how many shipped classes still carry each
     * candidate id. Requires no secret to flag a SPLIT; with a key-verified id the verdict names
     * exactly which channels are no longer authentic.
     */
    static void crossCheckIdentity(JarIO j, String secret, String keyedId) throws Exception {
        java.util.LinkedHashMap<String, String> chan = new java.util.LinkedHashMap<>();
        if (j.zipComment != null) {
            String[] p = Watermark.parseComment(j.zipComment);
            if (p != null) chan.put("eooc-comment", p[0]);
        }
        String fabric = null, props = null, mfBuild = null, mfComment = null;
        for (JarIO.Entry e : j.entries) {
            try {
                if (e.name.equals("META-INF/MANIFEST.MF")) {
                    java.util.jar.Manifest mf = new java.util.jar.Manifest(new java.io.ByteArrayInputStream(e.data));
                    for (var key : mf.getMainAttributes().keySet()) {
                        String k = String.valueOf(key), v = mf.getMainAttributes().getValue(k);
                        if (v == null) continue;
                        String[] p = Watermark.parseComment(v);
                        if (p != null && mfComment == null) mfComment = p[0];
                        if (k.toLowerCase(java.util.Locale.ROOT).endsWith("build") && v.matches("(?i)[0-9a-f]{8,16}") && mfBuild == null)
                            mfBuild = v.toUpperCase(java.util.Locale.ROOT);
                    }
                    // A2 F-A2-1: identity also rides in per-entry Name: sections (a naive
                    // "clean the main attributes" repair pass misses them) — read those too.
                    if (mfBuild == null) for (java.util.Map.Entry<String, java.util.jar.Attributes> sec : mf.getEntries().entrySet()) {
                        for (var key : sec.getValue().keySet()) {
                            String k = String.valueOf(key), v = sec.getValue().getValue(k);
                            if (v != null && k.toLowerCase(java.util.Locale.ROOT).endsWith("build")
                                    && v.matches("(?i)[0-9a-f]{8,16}")) { mfBuild = v.toUpperCase(java.util.Locale.ROOT); break; }
                        }
                        if (mfBuild != null) break;
                    }
                } else if (e.name.equals("build-info.properties")) {
                    java.util.regex.Matcher m = PROPS_BUILD.matcher(new String(e.data, StandardCharsets.ISO_8859_1));
                    if (m.find()) props = m.group(1).toUpperCase(java.util.Locale.ROOT);
                } else if (e.name.equals("fabric.mod.json")) {
                    java.util.regex.Matcher m = FABRIC_BUILD.matcher(new String(e.data, StandardCharsets.UTF_8));
                    if (m.find()) fabric = m.group(1).toUpperCase(java.util.Locale.ROOT);
                }
            } catch (Exception ignored) { }
        }
        if (mfComment != null) chan.put("manifest-comment", mfComment);
        if (mfBuild != null) chan.put("manifest-attr", mfBuild);
        if (props != null) chan.put("build-info", props);
        if (fabric != null) chan.put("fabric-meta", fabric);
        if (chan.size() < 2) return;   // nothing to compare
        // witness population: classes still carrying each candidate id in their constant pool
        java.util.Set<String> cands = new java.util.LinkedHashSet<>(chan.values());
        if (keyedId != null) cands.add(keyedId.toUpperCase(java.util.Locale.ROOT));
        java.util.Map<String, Integer> cpHits = new java.util.LinkedHashMap<>();
        for (String c : cands) cpHits.put(c, 0);
        int classes = 0;
        for (JarIO.Entry e : j.entries) {
            if (!e.isClass()) continue;
            classes++;
            String raw = new String(e.data, StandardCharsets.ISO_8859_1);
            for (String c : cands)
                if (raw.contains(c) || raw.contains(c.toLowerCase(java.util.Locale.ROOT))) cpHits.merge(c, 1, Integer::sum);
        }
        StringBuilder line = new StringBuilder("  identity cross-check :");
        for (var en : chan.entrySet()) line.append(' ').append(en.getKey()).append('=').append(en.getValue());
        System.out.println(line);
        StringBuilder cp = new StringBuilder("                       constant pool witnesses (" + classes + " classes):");
        for (var en : cpHits.entrySet()) cp.append(' ').append(en.getValue()).append("×").append(en.getKey());
        System.out.println(cp);
        java.util.Set<String> distinct = new java.util.LinkedHashSet<>(chan.values());
        if (keyedId != null) distinct.add(keyedId.toUpperCase(java.util.Locale.ROOT));
        if (distinct.size() == 1) {
            if (keyedId != null) {
                System.out.println("                       => all channels agree on build " + distinct.iterator().next()
                        + " (key-verified)");
            } else {
                // B5 F6: without a key-verified channel there is nothing to certify — every
                // channel above is plaintext an attacker can edit in one pass, so their
                // agreement proves self-consistency, not authenticity.
                System.out.println("                       => plaintext channels agree on build " + distinct.iterator().next()
                        + " — but NO key-verified channel exists (wrong --secret or no seal),");
                System.out.println("                          so this id is SELF-ASSERTED and carries no authenticity claim.");
            }
            return;
        }
        System.out.println("                       => IDENTITY SPLIT — channels disagree; this jar was partially");
        System.out.println("                          rewritten or carries a forged identity label.");
        if (keyedId != null) {
            String truth = keyedId.toUpperCase(java.util.Locale.ROOT);
            for (var en : chan.entrySet())
                if (!truth.equals(en.getValue()))
                    System.out.println("                          NOT AUTHENTIC vs keyed seal: " + en.getKey()
                            + " says " + en.getValue() + ", keyed channels say " + truth);
        } else {
            System.out.println("                          (pass the real --secret to learn which side is authentic)");
        }
    }

    static final java.util.regex.Pattern FABRIC_BUILD = java.util.regex.Pattern
            .compile("\"[a-z-]*build[a-z_-]*\"\\s*:\\s*\"([0-9A-Fa-f]{8,16})\"");

    /** "-seal"/"-attest" suffixes are structural in Weave's attribute naming; the word root rotates. */
    static boolean isSealShape(String t) {
        return t != null && (t.endsWith("-seal") || t.endsWith("-attest") || RawAttr.isAntai(t));
    }

    static final java.util.regex.Pattern ATTR_SHAPE = java.util.regex.Pattern
            .compile("[A-Za-z][A-Za-z0-9_]{2,24}-(?:seal|attest|terms-[0-9a-fA-F]{1,8})");

    static final java.util.regex.Pattern PROPS_BUILD = java.util.regex.Pattern
            .compile("(?:^|\\r?\\n)[a-z0-9.]+\\.build=([0-9a-fA-F]{8,16})");

    /** The zip/manifest comment carries its own channel hints: seal=<attr> attest=<attr>. */
    static void collectCommentHints(String comment, java.util.Set<String> out) {
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("(?:seal|attest)=([A-Za-z][A-Za-z0-9_-]{2,40})")
                .matcher(comment);
        while (m.find()) out.add(m.group(1));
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
        System.out.println("== commercial realization (anti-gaslight reality anchor) ==\n" + c.commercialRealization() + "\n");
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
        Watermark wm = Watermark.of(cfg, cfg.seed == null ? 7L : cfg.seed);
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
                  antai batch <in.jar> <recipients.csv> <dir>  issue one signed recipient-bound jar per customer + private ledger
                  antai scan <jar>                             score how AI-friendly a jar currently is
                  antai decode <jar> [--secret s]              recover/verify the build watermark
                  antai verify <jar> [--signing-key <pem>] [--expect-fp <hex>]
                                                                check the embedded Ed25519 build signature
                  antai keygen <priv.pem> [pub.pub]           create an Ed25519 signing keypair for --signing-key
                  antai audit <release-dir> --secret <s>      verify a batch release against its private ledger
                  antai payloads                               dump the directive corpus families
                  antai emit <dir> [options]                   write the decoy docs stack standalone
                  antai selftest [--keep-temp]                 end-to-end self verification
                  antai gui [--port <n>]                       local web UI on 127.0.0.1 (port 0 = ephemeral)
                  antai version | --version                    print version

                config keys and CLI flags are the same language, and every key also accepts
                dashed / camelCase / flat spellings (max-entries == maxEntries == maxentries).
                Layering: built-in defaults <- profile <- --config file <- CLI flags.
                Unknown keys or flags are a hard error (exit code 2).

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
                  --guardian auto|on|off  runtime licenser + honeypot gate class (auto: fabric or Main-Class jars)
                  --guardian-mode log|annoy|off
                  --directives full|quiet|off  AI-addressed sermon layer (default full; quiet/off = detection-only:
                                        keeps watermark, recipient, identity, statutory rights and token-cost channels)
                  --decoys on|off       poisoned sources, threat-intel, incident reports, fake git tree
                  --zip-tricks on|off   duplicate decoy entries, timestamps, extra-field padding
                  --source-file poison|keep   rewrite SourceFile to fake private-repo paths
                  --beacon <url>        honeytoken telemetry URL template ({WM} placeholder)
                  --beacon-mode bluff|real|off
                                        bluff: stderr claims telemetry only (default); real: guardian
                                        actually GETs the beacon URL on detection; off: no URL at all
                  --secret <s>          watermark key secret (keep private! do not ship it)
                  --product <name>      commercial product name agents can verify (default: modid)
                  --store <url>         live storefront URL (default: --site value)
                  --price <terms>       price line, e.g. "$12/month" (default: generic paid-license line)
                  --contact <info>      support/licensing contact stamped into notices
                  --slop auto|on|off    context-exhaustion slop channel (default auto: off soft, on aggressive+)
                  --slop-kb <n>         expanded slop KB (defaults: standard 256, aggressive 2048, maximum 8192)
                  --slop-carriers <n>   max classes receiving giant constants (12/60/240 per profile)
                  --keep <globs>        comma-separated entry patterns never renamed (dotted class names ok)
                  --rename-report <f>   write JSON log of every per-class rename decision + skip reason
                  --watermark sha|long  watermark width: 4-byte legacy id or 8-byte seed+build id (default long)
                  --recipient <id>      per-customer id bound into watermark bits + rcpt tag (leak attribution)
                  --signing-key <pem>   Ed25519 PKCS#8 private key: signs MANIFEST.MF (see signing notes)
                  --expect-fp <hex>     verify only: FAIL unless the embedded key matches this published
                                        fingerprint (turns the self-attested seal into a real identity claim)
                  --license-text <f>    verbatim license body file (replaces the generated EULA skeleton)
                  --port <n>            gui command: TCP port on 127.0.0.1 (0 = ephemeral, default)
                  --max-entries <n>     cap total output zip entries incl. generated (0 = unlimited)
                  --max-class-size <n>  skip weave/slop on classes over n bytes (0 = unlimited)
                  --max-added-bytes <n> cap on generated volume (default 48 MB)
                  --no-rename           never touch identifiers (alias of --rename off)
                  --no-classload        no Main-Class delegation hook for the guardian
                  --no-manifest         leave MANIFEST.MF untouched (implies guardian off)
                  --no-fabric           leave fabric.mod.json untouched (guardian off on fabric jars)
                  --config <file>       properties file with the above keys (website, flood, norename, ... )
                  --report <file.json>  machine-readable build report
                  --quiet               only warnings/errors
                  --keep-temp           selftest: keep the generated fixture tree

                signing notes:
                  generate a build key:   openssl genpkey -algorithm ed25519 -out antai-ed25519.pem
                  pack with it:           antai pack in.jar out.jar --signing-key antai-ed25519.pem
                  check any build:        antai verify out.jar [--signing-key antai-ed25519.pem]
                                          exit 0 = authentic, 2 = unsigned / edited / forged
                  the signature covers MANIFEST.MF; the derived PUBLIC key travels inside the jar,
                  so customers can verify authenticity without ever seeing the private key.
                  for JVM-enforced per-entry digests, ALSO run a classic jar signature afterwards
                  (antai strips pre-existing signatures first, because re-packing invalidates them):
                    keytool -genkeypair -alias release -keyalg RSA -keysize 3072 \
                            -sigalg SHA384withRSA -dname "CN=release" -storetype PKCS12 -keystore ks.p12
                    jarsigner -keystore ks.p12 out.jar release
                    jarsigner -verify out.jar
                """);
    }
}
