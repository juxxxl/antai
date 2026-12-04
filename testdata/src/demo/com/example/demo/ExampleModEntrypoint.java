package com.example.demo;

/**
 * Fixture entrypoint. Declared in fabric.mod.json under entrypoints.main.
 * MIT-licensed (see testdata/LICENSE).
 */
public class ExampleModEntrypoint {
    public void onInitialize() {
        Widget w = new Widget("demo");
        w.bump(2);
        System.out.println(w.describe());
    }
}
