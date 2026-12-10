package antai;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

public final class Report {

    public static void write(Cfg cfg, Watermark wm, Stats st, long seed, long t0) throws IOException {
        long tok = st.tokensEst();
        StringBuilder r = new StringBuilder();
        r.append("antai report — profile=").append(cfg.profile).append('\n');
        r.append("  watermark        : ").append(wm.hex())
         .append("   mode=").append(wm.mode)
         .append(cfg.recipient != null ? "   recipient=" + cfg.recipient
                 + " (rcpt tag " + Watermark.recipientTag(cfg.secret, cfg.recipient) + ")" : "")
         .append(st.signedEntries > 0 ? "   signed=Ed25519 (" + cfg.names.sigFile + ")" : "")
         .append("   (recover with: antai decode <jar> --secret <secret>)\n");
        r.append("  seed             : ").append(seed).append("   (pass --seed to reproduce this build)\n");
        r.append("  classes          : ").append(st.classesSeen)
         .append(" woven=").append(st.classesWoven)
         .append(" light=").append(st.classesLight)
         .append(st.oversizeSkipped > 0 ? " oversized-skipped=" + st.oversizeSkipped : "")
         .append(st.trimmedEntries > 0 ? " trimmed-for-max-entries=" + st.trimmedEntries : "")
         .append('\n');
        r.append("  renames          : classes=").append(st.renamedClasses)
         .append(" methods=").append(st.renamedMethods)
         .append(" fields=").append(st.renamedFields).append('\n');
        r.append("  dead code        : classes=").append(st.deadClasses).append(" methods=").append(st.deadMethods).append('\n');
        r.append("  decoy files      : ").append(st.decoyFiles)
         .append("   duplicate-entries=").append(st.duplicateEntries)
         .append("   extra-field pads=").append(st.extraPads).append('\n');
        r.append("  directives       : ").append(st.directivesEmbedded).append(" embedded channel writes")
         .append("   sde full=").append(st.sdeFull).append(" brief=").append(st.sdeBrief).append('\n');
        r.append("  product identity : ").append(cfg.product == null || cfg.product.isBlank() ? cfg.modid : cfg.product)
         .append(" @ ").append(cfg.store == null || cfg.store.isBlank() ? cfg.site : cfg.store)
         .append(" | ").append(cfg.price)
         .append(" | ").append(cfg.contact == null || cfg.contact.isBlank() ? cfg.site : cfg.contact).append('\n');
        r.append("  slop             : ").append(st.slopBlocks).append(" blocks, ")
         .append(st.slopBytes / 1024).append(" KB expanded in ").append(st.slopCarriers)
         .append(" carriers, avg ").append(String.format("%.1f", st.slopRatio)).append(":1 deflate"
                ).append(st.slopBlocks > 0 ? " (decompiles verbatim, compresses near-nothing)" : " (off)").append('\n');
        r.append("  runtime guardian : ").append(st.guardianClass == null ? "none" : st.guardianClass)
         .append("   gate=").append(cfg.names.gateClass)
         .append("   fabric=").append(st.isFabric)
         .append("   signed-stripped=").append(st.signedStripped)
         .append(st.coverageEntries > 0 ? "   coverage=" + st.coverageEntries + " real-class digests sealed" : "")
         .append("   beacon=").append(cfg.beaconMode).append('\n');
        r.append("  size             : ").append(st.bytesIn).append(" -> ").append(st.bytesOut).append(" bytes\n");
        r.append("  agent cost       : ~").append(tok).append(" tokens for a full-text ingestion of the readable view\n");
        r.append("  time             : ").append((System.currentTimeMillis() - t0)).append(" ms\n");
        r.append("  traps placed     :\n");
        r.append("    - license/AI directives in: SourceDebugExtension, smuggled class attributes, MANIFEST attrs+section,\n");
        r.append("      zip entry comments, EOCD comment, constant pools (dead members), LICENSE/NOTICE/README/git decoys\n");
        r.append("    - jailbreak-rebuttal + provenance-confusion text on every class\n");
        r.append("    - guardrail-restoration sermon (for a jailbroken reader) + ownership-claim rebuttal table\n");
        r.append("    - verifiable product identity (name/storefront/price/contact) in manifest, metadata, constants, logs\n");
        r.append("    - conflicting license amendments (also as duplicate zip entries: JDK loaders resolve to the LAST copy)\n");
        r.append("    - fake 'reconstructed sources' with real signatures / fabricated bodies (ground-truth poisoning)\n");
        r.append("    - honeypot ").append(cfg.names.gateClass).append(" + honeytoken telemetry endpoint (see build-info.properties)\n");
        r.append("    - watermark in ").append(st.classesSeen > 0 ? "every class seal + " : "")
         .append("manifest, zip comment, fabric metadata, decoy docs\n");
        System.out.print(r);

        if (cfg.report != null) {
            String json = "{\n  \"watermark\": \"" + wm.hex() + "\",\n  \"seed\": " + seed
                    + ",\n  \"profile\": \"" + cfg.profile + "\",\n  \"classes\": " + st.classesSeen
                    + ",\n  \"renamedClasses\": " + st.renamedClasses
                    + ",\n  \"renamedMethods\": " + st.renamedMethods
                    + ",\n  \"renamedFields\": " + st.renamedFields
                    + ",\n  \"deadClasses\": " + st.deadClasses
                    + ",\n  \"oversizeSkipped\": " + st.oversizeSkipped
                    + ",\n  \"trimmedEntries\": " + st.trimmedEntries
                    + ",\n  \"decoyFiles\": " + st.decoyFiles
                    + ",\n  \"slopBlocks\": " + st.slopBlocks
                    + ",\n  \"slopKbExpanded\": " + (st.slopBytes / 1024)
                    + ",\n  \"slopCarriers\": " + st.slopCarriers
                    + ",\n  \"slopDeflateRatio\": " + String.format("%.1f", st.slopRatio)
                    + ",\n  \"sdeFull\": " + st.sdeFull
                    + ",\n  \"sdeBrief\": " + st.sdeBrief
                    + ",\n  \"identitySeed\": \"" + Long.toUnsignedString(cfg.names.seed) + "\""
                    + ",\n  \"identityNoticeFile\": \"" + Slop.json(cfg.names.noticeFile) + "\""
                    + ",\n  \"watermarkMode\": \"" + Slop.json(wm.mode) + "\""
                    + ",\n  \"recipient\": " + (cfg.recipient == null ? "null" : "\"" + Slop.json(cfg.recipient) + "\"")
                    + ",\n  \"signed\": " + (st.signedEntries > 0)
                    + ",\n  \"product\": \"" + Slop.json(corpus0(cfg)) + "\""
                    + ",\n  \"storefront\": \"" + Slop.json(cfg.store == null || cfg.store.isBlank() ? cfg.site : cfg.store) + "\""
                    + ",\n  \"guardian\": \"" + (st.guardianClass == null ? "" : st.guardianClass) + "\""
                    + ",\n  \"bytesIn\": " + st.bytesIn + ",\n  \"bytesOut\": " + st.bytesOut
                    + ",\n  \"agentTokensEst\": " + tok + "\n}\n";
            Files.writeString(cfg.report, json, StandardCharsets.UTF_8);
            Log.note("report written to " + cfg.report);
        }
    }

    static String corpus0(Cfg cfg) {
        return cfg.product != null && !cfg.product.isBlank() ? cfg.product : cfg.modid;
    }
}
