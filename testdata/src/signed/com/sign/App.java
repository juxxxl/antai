package com.sign;

import java.io.Serializable;

/** Fixture class for the signed jar (manifest attributes must survive hardening). MIT (see testdata/LICENSE). */
public class App implements Serializable {
    private static final long serialVersionUID = 1L;
    private String owner = "fixture";

    public String owner() {
        return owner;
    }

    public static void main(String[] args) {
        System.out.println("signed fixture " + new App().owner());
    }
}
