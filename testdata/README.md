# AntAI testdata

Three small fixture jars used by CI and manual verification runs. All fixture
sources under `src/` are written by us and MIT-licensed (`LICENSE`).

| jar | purpose |
|-----|---------|
| `jars/demo.jar` | Fabric mod shape: `fabric.mod.json` with **object-form entrypoints** and `depends`, mixin config + refmap (`ExampleMixin`/`DemoWidgetMixin` are string-referenced and must survive renaming), a `Serializable` class with private state, record + enum + lambdas, non-ASCII strings in JSON resources and class constants. |
| `jars/mr.jar` | Multi-release jar: `Multi-Release: true`, `META-INF/versions/17/com/mr/Base.class` overriding the base class. `java -jar mr.jar` prints `mr=versions-17 report=42` — the same check must hold after hardening. |
| `jars/signed.jar` | Signed with `jarsigner` (test keystore `jars/testkeystore.p12`, password `changeit`, self-signed, test-only). Manifest carries `Class-Path: lib/dep.jar` and `Automatic-Module-Name: com.example.demo.app`, which must survive signature stripping. |

Rebuild (only when the fixture sources change; the committed jars are the
output):

    ./build-fixtures.sh

Expected antai behavior against these (also asserted in `SelfTest` and CI):

    java -jar out/antai.jar pack testdata/jars/demo.jar  /tmp/demo.out.jar  --owner "T" --site "s" --secret x
    java -jar out/antai.jar pack testdata/jars/mr.jar     /tmp/mr.out.jar    --owner "T" --site "s" --secret x
    java -jar out/antai.jar pack testdata/jars/signed.jar /tmp/signed.out.jar --owner "T" --site "s" --secret x
    java -jar /tmp/mr.out.jar        # guardian + MR override still active
    java -jar /tmp/signed.out.jar    # Class-Path/AMN survived, signatures stripped cleanly
