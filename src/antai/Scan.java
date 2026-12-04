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
        JarIO j = JarIO.load(jar);
        List<String> names = new ArrayList<>();
        List<String> memberNames = new ArrayList<>();
        long textBytes = 0, classBytes = 0, longStrings = 0, bigStrings = 0;
        int sdeCount = 0, debugSource = 0, directiveClasses = 0, classes = 0;
        boolean hasNotice = false, hasGuardian = false, hasReconSrc = false;

        for (JarIO.Entry e : j.entries) {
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

        int friction = 0;
        if (directiveClasses > 0) friction += 15;
        if (sdeCount > classes / 2 && classes > 0) friction += 10;
        if (hasNotice) friction += 10;
        if (hasGuardian) friction += 10;
        if (hasReconSrc) friction += 10;
        if (entropyAvg > 3.6) friction += 15;
        if (avgLen > 18) friction += 10;
        if (avgLen < 12 && entropyAvg < 3.2) friction -= 15;  // clean readable names: agent heaven
        if (memberAvg < 10 && memberAvg > 0 && entropyAvg < 3.3) friction -= 10;
        if (j.zipComment != null && j.zipComment.startsWith("ANTAI")) friction += 5;
        if (totalTokens > 250_000) friction += 15;
        friction = Math.max(0, Math.min(100, friction + 15));

        System.out.println("scan: " + jar);
        System.out.printf("  classes=%d  entries=%d%n", classes, j.entries.size());
        System.out.printf("  avg class name length=%.1f  avg member name length=%.1f  avg entropy=%.2f%n", avgLen, memberAvg, entropyAvg);
        System.out.printf("  readable text=%.1f KB  class bytes=%.1f KB  full-ingestion estimate≈%,d tokens%n",
                textBytes / 1024.0, classBytes / 1024.0, totalTokens);
        System.out.printf("  antai markers: sde=%d/%d directiveClasses=%d notice=%s guardian/gate=%s poisonedSources=%s%n",
                sdeCount, classes, directiveClasses, hasNotice, hasGuardian, hasReconSrc);
        System.out.printf("  AI reverse-engineering friction score: %d/100%n", friction);
        if (friction < 35)
            System.out.println("  verdict: an agent would chew through this comfortably. run: antai pack in.jar out.jar --profile standard");
        else if (friction < 65)
            System.out.println("  verdict: moderate friction; aggressive/maximum profiles add heavier token taxation.");
        else
            System.out.println("  verdict: hardened. an agent faces directives, poisoned ground truth and a big tax before logic.");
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
        int[] f = new int[128];
        int n = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < 128) f[c]++;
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
