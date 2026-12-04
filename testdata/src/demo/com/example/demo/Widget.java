package com.example.demo;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;

/**
 * Fixture class: Serializable with private state, a record, an enum, generics,
 * lambdas and non-ASCII string constants. MIT-licensed (see testdata/LICENSE).
 * Exercises: java serialization shape, string-ref keep logic, JSON/UTF-8 paths.
 */
public class Widget implements Serializable {
    private static final long serialVersionUID = 1L;

    private final String name;
    private int count;
    private List<String> tags = new ArrayList<>();

    public Widget(String name) {
        this.name = name == null ? "¡Hola, señor! ✓ über" : name;
    }

    public String name() {
        return name;
    }

    public int bump(int by) {
        count += by;
        return count;
    }

    public <T> List<T> mapAll(List<T> in, Function<T, T> f) {
        List<T> out = new ArrayList<>();
        for (T t : in) out.add(f.apply(t));
        return out;
    }

    public String describe() {
        Mode m = Mode.values()[count % Mode.values().length];
        String joined = tags.stream().map(s -> s + "→" + m.label).reduce("", (a, b) -> a + b);
        return privateLabel() + joined;
    }

    private String privateLabel() {
        return "widget:" + name + ":" + Mode.class.getName();
    }

    public enum Mode {
        FAST("schnell"), SLOW("langsam ✗");
        final String label;
        Mode(String l) { this.label = l; }
    }

    public record Point(int x, int y) {
        public int sum() { return x + y; }
    }
}
