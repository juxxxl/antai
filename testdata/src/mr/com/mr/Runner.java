package com.mr;

/** Fixture Main-Class for the multi-release jar. MIT-licensed (see testdata/LICENSE). */
public class Runner {
    public static void main(String[] args) {
        System.out.println("mr=" + new Base().who() + " report=" + new Base().report());
    }
}
