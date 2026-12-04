package com.mr;

/**
 * Fixture Java-17 override of com.mr.Base, shipped under META-INF/versions/17/.
 * Uses a switch expression so the class carries version-sensitive syntax.
 * MIT-licensed (see testdata/LICENSE).
 */
public class Base {
    public String who() {
        int mode = 2;
        return switch (mode) {
            case 1 -> "base-one";
            default -> "versions-17";
        };
    }

    private int secret() {
        return 41;
    }

    public int report() {
        return secret() + 1;
    }
}
