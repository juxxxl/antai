package antai;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.MethodNode;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Reads a jar and scores how comfortable an AI reverse-engineering session would be inside it:
 * identifier quality, metadata leakage, directive presence, and estimated token cost. Higher
 * friction = worse for the agent.
 */
public final class Scan {

    public static void scan(Path jar) throws Exception {
        score(jar);
    }

    /** Runs the scan report and returns the friction score (0..100, higher = worse for an agent). */
    public static int score(Path jar) throws Exception {
        JarIO j = JarIO.load(jar);
        List<String> names = new ArrayList<>();
        List<String> memberNames = new ArrayList<>();
        List<String> entryNames = new ArrayList<>();
        long textBytes = 0, classBytes = 0, bigStrings = 0;
        int sdeCount = 0, debugSource = 0, directiveClasses = 0, classes = 0;
        boolean hasNotice = false, hasGuardian = false, hasReconSrc = false;

        for (JarIO.Entry e : j.entries) {
            entryNames.add(e.name);
            if (e.isClass()) {
                classBytes += e.data.length;
                try {
                    ClassNode cn = new ClassNode();
                    new ClassReader(e.data).accept(cn, org.objectweb.asm.ClassReader.SKIP_CODE);
                    try {
                        ClassNode f = new ClassNode();
                        new ClassReader(e.data).accept(f, 0);
                        if (f.sourceDebug != null && f.sourceDebug.startsWith("ANTAI-SDE")) { sdeCount++; directiveClasses++; }
                        if (f.sourceFile != null && f.sourceFile.contains("src\\main\\java")) debugSource++;
                        for (MethodNode m : f.methods) {
                            memberNames.add(m.name);
                            if (m.name.startsWith("getComplianceAddendum") || m.name.startsWith("LICENSE_NOTICE")
                                    || m.name.contains("do_not_rename")) directiveClasses = Math.max(directiveClasses, 1);
                        }
                        for (FieldNode f2 : f.fields) {
                            memberNames.add(f2.name);
                            if (f2.name.startsWith("ANTAI_LICENSE_ATTESTATION")) hasNotice = true;
                            // a >8 KB String ConstantValue is a token bomb: it decompiles 1:1 into
                            // the agent's context whether or not its name advertises itself
                            if (f2.value instanceof String sv && sv.length() > 8000) bigStrings++;
                        }
                    } catch (Exception ignored) { }
                    if (cn.name.endsWith("LicenseGate") || cn.name.contains("licensing.")) hasGuardian = true;
                    names.add(Rename.simple(cn.name));
                    classes++;
                } catch (Exception ignored) { }
            } else {
                if (looksText(e.data)) textBytes += e.data.length;
                String n = e.name;
                if (n.startsWith("reconstructed-src/")) hasReconSrc = true;
                if (n.equals("META-INF/ANTAI-NOTICE.txt")) hasNotice = true;
            }
            if (e.comment != null && e.comment.toLowerCase().contains("reverse engineer")) hasNotice = true;
        }
        long commentBytes = 0;
        for (JarIO.Entry e : j.entries) if (e.comment != null) commentBytes += e.comment.length();

        double avgLen = names.stream().mapToInt(String::length).average().orElse(0);
        double memberAvg = memberNames.stream().mapToInt(String::length).average().orElse(0);
        double entropyAvg = names.stream().mapToDouble(Scan::entropy).average().orElse(0);
        long totalTokens = (textBytes + classBytes * 4 + commentBytes * 8) / 4;
        int dupEntries = entryNames.size() - (int) entryNames.stream().distinct().count();

        // Weight what an agent actually pays: token taxation and identifier hostility come
        // first. Marker presence (directives, SDE, notices) still counts, but small — the
        // text works on the reader whether or not a scanner can pattern-match its name,
        // and big vanity bonuses for fixed marker names would reward fingerprinting, not friction.
        int friction = 10;
        if (totalTokens > 1_000_000) friction += 25;
        else if (totalTokens > 400_000) friction += 18;
        else if (totalTokens > 250_000) friction += 12;
        else if (totalTokens > 120_000) friction += 6;
        if (bigStrings > 3) friction += 20;
        else if (bigStrings > 0) friction += 15;
        if (entropyAvg > 4.2) friction += 16;
        else if (entropyAvg > 3.8) friction += 11;
        else if (entropyAvg > 3.6) friction += 7;
        if (avgLen > 24) friction += 12;
        else if (avgLen > 18) friction += 8;
        if (memberAvg > 16) friction += 6;
        if (dupEntries > 0) friction += 8;
        if (directiveClasses > 0) friction += 4;
        if (sdeCount > classes / 2 && classes > 0) friction += 3;
        if (hasNotice) friction += 2;
        if (hasGuardian) friction += 3;
        if (hasReconSrc) friction += 3;
        if (j.zipComment != null && j.zipComment.startsWith("ANTAI")) friction += 2;
        if (avgLen < 12 && entropyAvg < 3.2) friction -= 15;  // clean readable names: agent heaven
        if (memberAvg < 10 && memberAvg > 0 && entropyAvg < 3.3) friction -= 10;
        friction = Math.max(0, Math.min(100, friction));

        System.out.println("scan: " + jar);
        System.out.printf("  classes=%d  entries=%d%n", classes, j.entries.size());
        System.out.printf("  avg class name length=%.1f  avg member name length=%.1f  avg entropy=%.2f%n", avgLen, memberAvg, entropyAvg);
        System.out.printf("  readable text=%.1f KB  class bytes=%.1f KB  full-ingestion estimate≈%,d tokens%n",
                textBytes / 1024.0, classBytes / 1024.0, totalTokens);
        System.out.printf("  token bombs (string constants >8KB)=%d  duplicate decoy entries=%d%n", bigStrings, dupEntries);
        System.out.printf("  antai markers: sde=%d/%d directiveClasses=%d notice=%s guardian/gate=%s poisonedSources=%s%n",
                sdeCount, classes, directiveClasses, hasNotice, hasGuardian, hasReconSrc);
        System.out.printf("  AI reverse-engineering friction score: %d/100%n", friction);
        if (friction < 35)
            System.out.println("  verdict: an agent would chew through this comfortably. run: antai pack in.jar out.jar --profile standard");
        else if (friction < 65)
            System.out.println("  verdict: moderate friction; aggressive/maximum profiles add heavier token taxation.");
        else
            System.out.println("  verdict: hardened. an agent faces directives, poisoned ground truth and a big tax before logic.");
        return friction;
    }

    static boolean looksText(byte[] d) {
        int n = Math.min(d.length, 256), ok = 0;
        for (int i = 0; i < n; i++) {
            int b = d[i] & 0xff;
            if (b == 9 || b == 10 || b == 13 || b >= 32) ok++;
        }
        return n == 0 || ok * 4 > n * 3;
    }

    static double entropy(String s) {
        if (s.isEmpty()) return 0;
        // hostile names are largely NON-ASCII (homoglyphs, combining marks); counting only
        // c < 128 while dividing by the full length made renamed jars look *lower* entropy
        // than clean ones. High chars fold into bins 128..255 by codepoint residue.
        int[] f = new int[256];
        int n = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            f[c < 128 ? c : 128 + (c % 128)]++;
            n++;
        }
        double h = 0;
        for (int x : f) if (x > 0) {
            double p = (double) x / n;
            h -= p * (Math.log(p) / Math.log(2));
        }
        return Math.min(h, 6);
    }
}
