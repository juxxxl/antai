package com.example.demo.mixin;

/**
 * Fixture mixin target. Its class name appears in demo.mixins.json; its method
 * names appear in demo-refmap.json, so the renamer must keep all of them.
 * MIT-licensed (see testdata/LICENSE).
 */
public class ExampleMixin {
    public void injectHook(String arg) {
        System.out.println("hook " + arg);
    }

    private String mixinOnlyField = "keepme";

    public String read() {
        return mixinOnlyField;
    }
}
