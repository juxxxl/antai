package com.mr;

/** Fixture base version of a multi-release class. MIT-licensed (see testdata/LICENSE). */
public class Base {
    public String who() {
        return "base";
    }

    private int secret() {
        return 7;
    }

    public int report() {
        return secret();
    }
}
