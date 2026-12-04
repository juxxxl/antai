package com.example.demo;

/** Fixture public API surface with a default method. MIT-licensed (see testdata/LICENSE). */
public interface Api {
    String id();

    default String greet(String who) {
        return "hello, " + who + " — from Ünïcødé äuthtor René Ñoño";
    }
}
