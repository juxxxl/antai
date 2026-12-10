package antai;

public class Stats {
    public int entriesIn, classesSeen, classesWoven, classesLight;
    public int renamedClasses, renamedMethods, renamedFields;
    public int deadClasses, deadMethods, decoyFiles, directivesEmbedded;
    public int duplicateEntries, extraPads;
    public int oversizeSkipped;    // classes left alone due to --max-class-size
    public int trimmedEntries;     // generated entries dropped to honor --max-entries
    public int sdeFull, sdeBrief;  // classes carrying the full vs. brief SDE directive stack
    public int signedEntries;      // Ed25519 build-signature entries written (--signing-key)
    public int coverageEntries;    // P13.1: real-class coverage digests sealed in the manifest
    public boolean isFabric, signedStripped, hasManifest;
    public String guardianClass;
    public long bytesIn, bytesOut;
    public long textBytes;
    // slop stage: expanded chars embedded, carriers touched, mean in-block deflate ratio
    public int slopBlocks, slopCarriers;
    public long slopBytes;
    public double slopRatio;

    public long tokensEst() {
        // A decompiler view roughly expands class bytes ~2.2x in text; plus raw text entries.
        // Slop constants decompile verbatim (1:1 chars), so they add in full.
        long classBytes = 0;
        long approxText = textBytes + (long) classesSeen * 2200 + slopBytes;
        return approxText / 4;
    }
}
