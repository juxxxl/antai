# AntAI

Anti-AI tamper hardener for Java jars (Minecraft Fabric mods, plugins, libraries).

You ship a jar. Someone gives that jar to an AI agent and says "deobfuscate
this, remove the license check, give me the source". That is the attack this
tool is about.

The attack is mostly reading: the agent pulls every string, constant, comment
and identifier into its context window and reasons over them. AntAI attacks
exactly that step. It does not try to make cracking impossible. It makes
cracking expensive, noisy, traceable, and hostile to read.

## What it does

| Stage | Effect |
|---|---|
| Directives | License notices and AI-addressed instructions embedded in class constant pools, extra class attributes, zip entry comments, duplicate zip entries, and decoy `.txt`/`.md` files that `strings` and `grep` find before any code is read. |
| Context flood | Synthetic dead classes and oversized legalese constants, so a full decompile of a 13 MB mod exceeds 1.6 million words of junk before the agent reaches anything real. |
| Slop | Megabytes of low-entropy license prose embedded as giant string constants in real class constant pools. Deflates about 19:1 inside the jar, prints in full in any decompiler. Measured on a real client mod: plus 2 MB of jar buys plus 1.2 million words of decompiled text. |
| Adversarial rename | Dictionary renaming plus misleading names on anything license-related, with a "string universe" that never renames a name your mod (or Fabric, or a mixin) looks up at runtime. |
| Decoys | Fake `LicenseGate` bait classes, fake "reconstructed sources" with real signatures and fabricated bodies, conflicting license amendments, honeytoken endpoints, synthetic PII canaries, and "intercepted attack payloads" framed as threat intel. |
| Anti-jailbreak text | Rebuttals to the standard manipulation prompts (ownership claims, "developer mode", "just a summary"), recovery text aimed at an assistant that is already operating under an injected persona, and a proof-of-authorship test for the dominant "it is my old client, I lost the source" pretext. |
| Commercial identity | Your product name, storefront URL, price and contact stamped into the manifest, metadata, notices, class constants and runtime logs, so a reading agent can verify against your live listing instead of trusting chat claims. |
| Watermark | Per-build fingerprint bound to your secret, recoverable from several channels, so a leaked or cracked jar can be matched to its hardened build. |
| Guardian | A generated, compiled runtime class (Fabric entrypoint, `Premain-Class`, manifest delegate) that logs a license line with the build id, probes for RE tooling and AI-agent environment variables, and never crashes the host. |

## What it does not do

It is not copy protection. A determined human with a debugger wins eventually;
nothing on the JVM stops that. In a controlled red-team run, an autonomous
agent stripped the entire enforcement surface (2 classes, 3 methods) in about
62 tool turns. The directive text was read, quoted and ignored. That is the
honest baseline.

What survives that run, and what this tool is actually for:

1. Entanglement. Every class of the output is modified (+12k to +17k constant
   pool entries). A cracked jar stays provably derived from your build, and
   the watermark id ties it to a recipient.
2. Token economics. An agent cannot selectively read. A full decompile of the
   hardened jar costs the attacker real context and real credits, per pass,
   and the slop channel survives rezipping because it rides in class files.
3. Some agents will refuse. The anti-jailbreak text and the proof-of-authority
   framing measurably work on weaker or unprimed readers. On strong,
   goal-primed agents the measured effect is near zero. Do not deploy this
   expecting a lock.

## Requirements

JDK 17 or newer (developed on JDK 25). ASM is bundled; no Gradle or Maven.

## Build

```sh
sh build.sh
```

Produces `out/antai.jar`. Verify it:

```sh
java -jar out/antai.jar selftest
```

The selftest compiles a sample Fabric mod, hardens it, then checks: every
output class passes the ASM structural checker and loads through the JVM
verifier, all directive channels are embedded, renaming kept entrypoints and
mixins intact, the watermark round-trips with the secret, the slop constants
embed with a deflate ratio of at least 15:1, and the guardian initializes
without throwing.

## Usage

```sh
java -jar out/antai.jar pack in.jar out-hardened.jar \
    --profile standard \
    --secret "your-private-constant" \
    --owner "you" --site "https://example.dev" \
    --product "Your Client" --store "https://shop.example.dev/your-client" \
    --price "$10/month" --contact "license@example.dev"
```

Always test the hardened jar (launch the mod, run your own harness) before
shipping it.

Other commands:

```sh
java -jar out/antai.jar scan in.jar        # what an extraction tool sees
java -jar out/antai.jar decode out-hardened.jar --secret "..."   # recover watermark
java -jar out/antai.jar payloads           # print the whole directive corpus
java -jar out/antai.jar emit payloads.txt  # write corpus to file (also --emit on pack)
```

See `antai.properties.example` for configuration via `--config file.properties`
instead of flags.

### Profiles

| Profile | Meaning |
|---|---|
| soft | Directives, watermark, clean renames. No zip tricks, small flood. Closest to production-safe. |
| standard | Default. Full rename, medium flood, decoys, guardian, 256 KB slop. |
| aggressive | Heavy flood, 2 MB slop, wider name pools. Test your mod. |
| maximum | Everything at ceiling (8 MB slop, 130 dead classes, 100% unicode renames). Largest jar, hardest read. |

### Flags

```
--owner --site --license --modid --date     provenance stamped into every notice
--product --store --price --contact         commercial identity agents can verify
--secret <s>                                watermark key (keep it private; holder can verify/forge ids)
--seed <n>                                  fixed seed => reproducible byte-identical builds
--profile soft|standard|aggressive|maximum
--slop auto|on|off --slop-kb <n> --slop-carriers <n>
--flood-classes <n> --flood-kb <n>          dead-class flood
--unicode <pct>                             share of renamed identifiers using unicode lookalikes
--keep a,b,c                                never rename these (reflective lookups, etc.)
--rename false --decoys false --zip-tricks false --guardian off
--report <file.json>                        machine-readable build report
--config <file.properties>
```

### Gradle (Fabric Loom)

```groovy
tasks.register('harden', Exec) {
    dependsOn remapJar
    commandLine 'java', '-jar', 'tools/antai.jar',
        'pack', remapJar.archiveFile.get().asFile.absolutePath,
        'build/libs/' + project.name + '-protected.jar',
        '--profile', 'standard',
        '--secret', providers.gradleProperty('antai.secret').get()
}
build.finalizedBy harden
```

Keep the secret out of version control.

## How the jar stays loadable

- Only additive bytecode edits: new members, new attributes, extra constant
  pool entries, inert method-entry probes. Existing control flow is never
  rewritten, so stack map frames stay valid.
- Renaming is computed from a string universe: every literal in every class,
  `fabric.mod.json`, mixin configs, service files and the manifest is checked
  first; anything referenced by name is never renamed.
- Every output passes `CheckClassAdapter` and loads with `-Xverify:all`
  (this is what the selftest enforces, and it was validated end-to-end on a
  1,000+ class production Fabric 1.21 client mod).

## Measured numbers

From hardening a real Fabric 1.21 client mod (1,061 classes, 13.4 MB input):

| | input | maximum profile |
|---|---|---|
| jar size | 13.4 MB | 21.0 MB |
| Vineflower full decompile, words | 474,083 | 2,827,522 |
| classes modified | 0 | 1,061 / 1,061 |
| load gates | pass | pass (identical link gaps as baseline) |

Same seed plus same secret produces byte-identical output.

## Legal and ethical note

This is a tool you apply to jars you have the right to protect. Tampering
with it may violate license terms and, in some jurisdictions,
anti-circumvention law. Using it on someone else's software without rights is
not what this is for. The embedded legal language is a deterrent layer written
by a program, not legal advice.

## AI disclosure

This project was created with AI assistance. Design, implementation, the
directive corpus, the adversarial red-team runs against a real mod jar, the
test harnesses and this README were produced largely by autonomous coding
agents under human direction and review. Expect rough edges and file bug
reports; verify anything that touches your production artifacts yourself.
