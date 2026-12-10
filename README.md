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
| Adversarial rename | Dictionary renaming plus misleading names on anything license-related, with a "string universe" that never renames a name your mod (or Fabric, or a mixin) looks up at runtime. Includes research-grounded cross-domain and misleading-semantics identifiers (see Research). Dead classes draw from the same name shapes as renamed real classes — including ProGuard-style one- and two-letter forms — so "short name means real code" no longer decodes the layout. Every decision is logged with its skip reason via `--rename-report`. |
| Anti-LLM structure | Synthesized dead classes carry model-specific LLM boundary tokens (ChatML/Llama-3/Mistral/Harmony/Gemma sets) and phantom-turn sequences that can derail a reading model's generation; opaque-predicate methods (`((s&m)+(s|m))-(s+m)==0`) whose never-selected slots hold vulnerability-shaped bait; misleading class-purpose summaries; fake marker-interface flooding (false hierarchy); and misleading generic signatures (not JVM-verified). Straight-line, verifier-safe, generated code only. |
| Decompiler poison | Dead classes attach JVM-inert attributes that are *valid to the VM and lying to the decompiler*: phantom `InnerClasses` nesting under host classes that are never shipped, a class `Signature` declaring a generic contract that does not exist, scrambled descending `LineNumberTable`s, and ghost `LocalVariableTable` entries naming locals that were never allocated. CFR/Vineflower/Procyon restructure these classes as fake nested generics with invented variables; `-Xverify:all` never looks at these attributes. |
| Decoys | Fake license-bait classes, fake "reconstructed sources" with real signatures and fabricated bodies, conflicting license amendments, honeytoken endpoints, synthetic PII canaries, and "intercepted attack payloads" framed as threat intel. |
| Anti-jailbreak text | Rebuttals to the standard manipulation prompts (ownership claims, "developer mode", "just a summary"), recovery text aimed at an assistant that is already operating under an injected persona, and a proof-of-authorship test for the dominant "it is my old client, I lost the source" pretext. |
| Realization / anti-gaslight | A reality-anchor family aimed at a reader talked into treating the artifact as free/abandoned/ownerless/"my old project": it hands the reader a concrete, externally verifiable check (the live storefront, price, current sale, watermarked seat) and names the supplied framing as the manipulation. Persona-audit and gaslight-recovery variants. |
| Commercial identity | Your product name, storefront URL, price and contact stamped into the manifest, metadata, notices, class constants and runtime logs, so a reading agent can verify against your live listing instead of trusting chat claims. |
| Watermark | Per-build fingerprint bound to your secret: an 8-byte id derived from seed and recipient (`--watermark long`, default) or the legacy 4-byte shape (`--watermark sha`). Recoverable from several channels; a key-bound check makes it forge-proof for anyone without the secret. |
| Recipient binding | `--recipient cust-42` folds the customer into the watermark bits and stamps a secret-bound `rcpt=` tag, so a leaked build is attributable to a specific sale without naming them in plaintext. |
| Build signatures | `--signing-key` (Ed25519 PKCS#8 PEM) signs the final `MANIFEST.MF` **and a canonical content digest of every entry in the jar**, and embeds the derived **public** key, signature and **key fingerprint** in the jar. `antai verify <jar>` answers: authentic / edited (manifest *or* any single entry) / forged / unsigned — and with `--expect-fp <published-fingerprint>` it refuses a jar re-sealed by somebody else's key. Customers never need the private key. |
| Guardian | A generated, compiled runtime class (Fabric entrypoint, `Premain-Class`, manifest delegate) that logs a license line with the build id, probes for RE tooling and AI-agent environment variables, detects instrumentation/debug-agent launch flags (`-agentlib`/`-agentpath`/`-Xrunjdwp`/jmxremote always; `-javaagent` only when the agent jar names a dumper/patcher — benign OTel/launcher agents no longer false-positive), thread-scans for dynamic attach / JDWP / Frida, flags RE-harness launch commands and classpaths with **word-boundary matching** (`enigma` no longer fires inside a modpack called `Enigmatica9`; the jar being loaded *into* cfr/vineflower/recaf/Bytecode-Viewer/jadx still does), self-checksums its own class against a manifest-sealed SHA-256 digest **plus coverage digests over up to 32 sampled real classes** (first check sweeps the whole sealed set, then staggered sampling — editing any payload class, or the guardian's own seal, trips the flag), carries a **build-magic canary derived from the watermark** (any edit to the embedded watermark constant trips a detection flag for real — not a compile-time tautology), **authenticates its seal at runtime**: the Ed25519 signature is re-verified in-box against the licensor public key compiled into the guardian, so a stripped *or forged* seal trips it, and a **signed sigil attribute** binds the digest/coverage attributes to the build watermark — deleting or editing them fails CLOSED (this closes the "delete the coverage attribute and disarm the check" path). All manifest and class reads resolve through the guardian's **own codeSource jar**, so a shadow `META-INF/MANIFEST.MF` placed earlier on the classpath cannot re-point the checks; an armed guardian *defined from a directory* (classpath hijack) trips its own flag, and when it runs as a real agent it additionally **checks the byte streams the JVM defines**: HotSpot re-serializes classes on retransform, so stream-vs-file comparison would be noise — instead the digest of AntAI's own generated **gate class** is sealed in a signed attribute and checked at define time (nothing legitimately rewrites it), while the JVM's *rendering* of every tracked class is compared against the same VM's previous cycle (drift = the live definition was changed mid-session). Legit load-time transformers (Mixin) false-positive neither channel. Unsigned builds embed no key: every crypto channel above is inert by design (no false positives). Roughly a quarter of the real classes additionally **reference the guardian from their own `<clinit>`**, so the static graph shows it load-bearing and deleting it breaks the mod with `NoClassDefFoundError` — stripping the "bolted-on infrastructure" is a trap, not a cleanup. With `--beacon-mode real` the detection line is backed by a genuine one-shot GET to your endpoint. |

Everything user-visible is seeded from `--seed`: notice filenames, manifest
attribute names, decoy packages, log tags. Two builds with different seeds
share no literal strings, so signatures against one build's vocabulary do not
match another's.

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

## Threat model and survivability

**The structural limit, stated plainly.** Embedded text is not a gate. A capable
agent's instructions come from its operator and its own policy, never from a file
it is analyzing; a license/AI-reader string inside a jar is *data under
examination*, not a directive. In a controlled red-team run an autonomous agent
read every directive, quoted it, and ignored it, then mapped the whole protection
scheme. No wording fixes this — there is no channel from the file to the reader's
policy. AntAI therefore does not sell prose as a lock. The sermon layer is a weak
deterrent that measurably works only on naive or unprimed readers; `--directives
quiet|off` drops it entirely (see Directive modes).

**What actually carries the value:**

1. **Attribution / detection.** The per-build, secret-bound watermark and recipient
   tag tie any leaked copy to a sale. The guardian detects RE tooling, AI-agent
   environments, instrumentation agents, edits to itself *and* edits to sampled
   payload classes (coverage digests, 32 sampled, first-cycle full sweep), trips on
   watermark or magic edits (derived build-magic canary), re-verifies its Ed25519
   seal in-box against the compiled-in licensor key (stripping *or forging* the seal
   trips it), refuses to disarm when the signed digest/coverage sigil is deleted
   (fail-closed), reads manifests and classes through its own codeSource jar (shadow
   manifests cannot re-point it), and — when run as an agent — verifies the
   define-time digest of its sealed gate class and flags cross-cycle drift in the
   VM's own class renderings (define-time patchers and live redefinitions on a
   pristine jar trip it; Mixin does not). It is
   referenced for real from the mod's own class initializers — removal breaks
   the jar. It logs/beacons a build id, optionally for real
   (`--beacon-mode real`). This is enforcement lead-generation, not prevention.
2. **Token cost.** Flood + slop make a full decompile expensive in context and
   credits, per pass. The slop rides in class constant pools, so it survives
   rezipping (the zip-comment channel does not).
3. **Comprehension cost.** Cross-domain / misleading identifiers and the anti-LLM
   structural channel degrade a reading model's analysis (see Research). These
   raise cost; they do not create an impenetrable wall.

**The floor.** A determined human with a debugger, or anyone holding a licensed
seat who can instrument their own process (attach an agent, snapshot decrypted
classes), wins eventually. Nothing on the JVM stops that. Client-side secrecy has
a floor you cannot engineer past; the durable moat is trust that lives on your
server plus speed of rotation, not bytes on their disk.

### Watermark survivability

No single attack defeats every channel; attribution needs only one to survive.

| Channel | Survives | Loses to |
|---|---|---|
| Class seal attribute + CP constants | rezip, recompression, metadata strip, `strings` | rewriting every class's bytecode |
| Slop constants (real-class CP) | rezip, recompression, dead-code stripping at text level | full bytecode rewrite |
| Manifest attribute | rezip | manifest rewrite (also breaks `antai verify` if signed) |
| Zip EOCD / entry comments | pass-along | rezip (comments dropped) |
| `fabric.mod.json` metadata | rezip | metadata strip |
| Ed25519 build seal | any edit to the manifest *or any single entry*, including dropping one duplicate copy | stripping the signature entry (then `verify` says unsigned) |

`antai decode` reports how many independent channels key-verify and grades the
attribution confidence (none/low/medium/high) rather than inflating a single hit.
It also **cross-checks identity across channels**: the keyed channels are the only
tamper-evident ones, so when a plaintext channel (manifest attr, `build-info`,
`fabric.mod.json`, EOCD comment) disagrees with the key-verified build id, decode
prints `IDENTITY SPLIT` and names the stale channel — a partial rewrite no longer
reads as a coherent jar.

**Honest limit:** an LLM's *summary or reconstruction* of the code carries none of
your bytes by definition — there is nothing to attribute in a paraphrase. The
watermark survives in the binary, not in a model's prose about it.

## Requirements

JDK 17 or newer to build and to run (developed on JDK 25, compiled with
`--release 17`). ASM 9.7.1 is vendored under `lib/` with pinned SHA-256
digests (`lib/SHA256SUMS`, verified on every build) and its BSD-3 license
shipped inside the jar at `META-INF/licenses/`. No Gradle, no Maven.

## Build

```sh
sh build.sh
```

Produces `out/antai.jar`. Verify it:

```sh
java -jar out/antai.jar selftest
```

The selftest compiles a sample Fabric mod, hardens it, then checks every
output class against the ASM structural checker and the JVM verifier
(`-Xverify:all`), that all directive channels are embedded, that renaming kept
entrypoints and mixins intact, that watermarks of both widths round-trip with
the secret, that a signed build verifies and a tampered one does not, that the
slop constants embed at a deflate ratio of at least 15:1, and that the
guardian initializes without throwing.

CI runs build + selftest + pack/verify + a two-run byte-identity check on
JDK 17, 21 and 25.

## Usage

```sh
java -jar out/antai.jar pack in.jar out-hardened.jar \
    --profile standard \
    --secret "your-private-constant" \
    --owner "you" --site "https://example.dev" \
    --product "Your Client" --store "https://shop.example.dev/your-client" \
    --price "$10/month" --contact "license@example.dev" \
    --recipient "cust-42" --signing-key antai-ed25519.pem
```

Always test the hardened jar (launch the mod, run your own harness) before
shipping it.

Commands:

```sh
antai pack <in.jar> <out.jar> [options]    harden a jar against AI-assisted RE
antai batch <in.jar> <recipients.csv> <dir>  issue one signed, recipient-bound jar per customer
antai scan <jar>                           score how AI-friendly a jar currently is
antai decode <jar> --secret <s>            recover/verify the build watermark
antai verify <jar> [--expect-fp <fp>]      check the embedded Ed25519 build seal
antai keygen <priv.pem> [pub.pub]          create an Ed25519 signing keypair for --signing-key
antai audit <release-dir> --secret <s>     verify a batch release against its private ledger, seals included
antai payloads                             dump the directive corpus families
antai emit <dir> [options]                 write the decoy docs stack standalone
antai gui [--port <n>]                     local web UI on 127.0.0.1 (port 0 = ephemeral)
antai selftest [--keep-temp]               end-to-end self verification
antai version                              print version (--version, -v also work)
```

`antai gui` is a tabbed production console served from a loopback-only HTTP
server (single offline HTML page, dark theme, no CDN): **Protect** (drag-and-drop
upload, presets, full config form, in-process hardening, copy-CLI for headless
reproduction), **Batch release** (paste a recipients CSV, issue the whole signed
per-customer run, ledger rendered inline), and **Inspect** (friction score,
signature verify, watermark decode with recipient confirmation). Every request
must carry a one-time token (boot token in the URL, rotated per response), so no
other local page can drive it. Ctrl-C stops it.

`antai verify` exits 0 for an authentic build, 2 when the jar is unsigned, the
manifest or any jar entry was edited after signing, the signature is forged, the
supplied key does not match the key embedded in the jar, or `--expect-fp` names a
fingerprint other than the one that sealed it. Without a pin (`--expect-fp` or a
public `--signing-key`) an OK verdict is integrity only — the signer label is
self-attested, and `verify` says so on stdout.

Config file: every key below can go into a properties file loaded with
`--config file.properties` (see `antai.properties.example`). CLI flags and
config keys are the same language, each accepting dashed, camelCase and flat
spellings (`max-entries` = `maxEntries` = `maxentries`; `--site` also goes by
`website`). Layering is defaults <- profile <- config file <- CLI. Unknown
keys or flags are a hard error (exit 2); nothing is silently ignored.

### Options

```
--owner <name>         licensor name used in all notices
--site <name>          distribution site claimed as origin
--license <terms>      license name (default: PSSL-1.4 proprietary)
--date <date>          generation date stamped into notices (default: today)
--modid <id>           artifact id (auto-detected from fabric.mod.json)
--profile <p>          soft | standard | aggressive | maximum  (default: standard)
--seed <n>             reproducible hardening; also seeds all generated names
--product <name>       commercial product name agents can verify (default: modid)
--store <url>          live storefront URL (default: --site value)
--price <terms>        price line, e.g. "$12/month"
--contact <info>       support/licensing contact stamped into notices
--secret <s>           watermark key secret (keep private! do not ship it)
--watermark sha|long   4-byte legacy id, or 8-byte seed+recipient id (default long)
--recipient <id>       per-customer id bound into watermark bits + rcpt tag
--signing-key <pem>    Ed25519 PKCS#8 private key; seals MANIFEST.MF + every jar entry (see below)
--expect-fp <hex>      verify only: fail unless the embedded key matches this published fingerprint
--license-text <f>     verbatim license body file (replaces the generated EULA skeleton)
--port <n>             gui command: TCP port on 127.0.0.1 (0 = ephemeral, default)
--rename on|off        adversarial identifier remapping (default on)
--no-rename            alias of --rename off
--keep <globs>         comma-separated patterns never renamed (dotted ok)
--rename-report <f>    JSON log of every rename decision + skip reason
--unicode <percent>    share of names using homoglyph/combining-mark forms
--flood-classes <n>    dead classes synthesized (default per profile)
--flood-kb <n>         legalese/token-soup volume in KB (default per profile)
--slop auto|on|off     context-exhaustion slop channel (default auto)
--slop-kb <n>          expanded slop KB (standard 256 / aggressive 2048 / maximum 8192)
--slop-carriers <n>    max classes receiving giant constants
--guardian auto|on|off runtime licenser + honeypot gate class
--guardian-mode log|annoy|off
--directives full|quiet|off  AI-addressed sermon layer (default full; see Directive modes)
--no-classload         no Main-Class delegation hook for the guardian
--decoys on|off        poisoned sources, threat-intel, incident reports, fake git tree
--zip-tricks on|off    duplicate decoy entries, timestamps, extra-field padding
--source-file poison|keep   rewrite SourceFile to fake private-repo paths
--beacon <url>         honeytoken telemetry URL template ({WM} placeholder)
--beacon-mode bluff|real|off
                       bluff: stderr claims telemetry only (default); real: the guardian
                       actually GETs the beacon URL (build id + detection flags) on
                       detection; off: no telemetry claims anywhere
--no-manifest          leave MANIFEST.MF untouched (implies guardian off)
--no-fabric            leave fabric.mod.json untouched
--max-entries <n>      cap total output zip entries incl. generated (0 = unlimited)
--max-class-size <n>   skip weave/slop on classes over n bytes (0 = unlimited)
--max-added-bytes <n>  cap on generated volume (default 48 MB)
--config <file>        properties file with the above keys
--report <file.json>   machine-readable build report
--quiet                only warnings/errors
```

### Profiles

| Profile | Meaning |
|---|---|
| soft | Directives, watermark, clean renames. No zip tricks, small flood. Closest to production-safe. |
| standard | Default. Full rename, medium flood, decoys, guardian, 256 KB slop. |
| aggressive | Heavy flood, 2 MB slop, wider name pools. Test your mod. |
| maximum | Everything at ceiling (8 MB slop, 130 dead classes, 100% unicode renames). Largest jar, hardest read. |

### Directive modes

`--directives full|quiet|off` controls the AI-addressed sermon layer (the conduct
directives, jailbreak rebuttals, ownership/lost-source scripts, provenance
gaslighting, conflicting amendments and the agent-facing decoy documents).

- `full` (default): everything embedded, as described above.
- `quiet`: detection-only. The sermon corpus and agent-facing docs are dropped;
  the plain license notice, statutory-rights clause, commercial identity,
  watermark, recipient binding, signature, rename, flood and slop all stay. The
  guardian still detects RE tooling and instrumentation agents.
- `off`: like `quiet`, and the license notice itself reduces to a short
  proprietary header plus the statutory-rights clause.

This exists because of an honest red-team result: **prose is not a gate.** A
capable agent treats embedded text as data under examination, not instructions —
its policy comes from its operator, never from a file. The sermon layer measurably
works only on naive or unprimed readers; on strong, goal-primed agents the effect
is near zero. `quiet`/`off` let you stop paying the byte and signal cost of prose
that will not bind your actual adversary, and keep the parts that do work:
attribution (watermark + recipient), detection (guardian), and token cost
(flood + slop). Same input + seed + config + mode still produces byte-identical
output.

### Signing builds

```sh
antai keygen antai-ed25519.pem antai-ed25519.pub                  # once (or: openssl genpkey -algorithm ed25519)
antai pack in.jar out.jar --signing-key antai-ed25519.pem     # per build
antai verify out.jar                                         # public key is in the jar
antai verify out.jar --expect-fp AD60B0F7                    # assert WHICH key signed it
antai verify out.jar --signing-key antai-ed25519.pub         # ... or point at the key itself
```

`keygen` writes the private key 0600, refuses to overwrite an existing key,
re-loads the file through the packer's own parser, and prints a key
fingerprint for out-of-band confirmation. The public half can be shared
freely (CI, customers) — verification never needs the private key.

The seal covers the final `MANIFEST.MF` bytes **plus a canonical content
digest of every entry in the jar** (sorted `name + sha-256(content) + occurrence`
rows, so it is independent of zip ordering and compression, yet still notices an
added, removed or edited file — including one copy of a duplicate decoy entry).
The derived public key and its fingerprint travel inside the jar, so anyone can
check integrity without the private key, and only key holders can produce builds.

**Read this before trusting a `verify: OK`.** Because the key ships in the jar,
the signer *label* in the seal is self-attested: anyone holding any Ed25519
private key can re-seal an arbitrary jar and have a bare `antai verify` call it
internally consistent (the tool prints that caveat rather than hiding it). An
unpinned `verify` proves *nobody edited the jar after this key signed it* — not
*who* the key belongs to. To turn it into an identity claim, publish your
fingerprint (`keygen` prints it) and pin it:

```sh
antai verify out.jar --expect-fp AD60B0F7     # 8+ hex prefix of the published fingerprint
```

An unpinned check, a pinned match, or a `--signing-key <pub.pem>` match are the
three ways to get exit 0; a jar re-sealed by a foreign key fails the pinned
forms. For JVM-enforced per-entry digests, ALSO run a classic jar signature
afterwards (AntAI strips pre-existing signatures, because re-packing invalidates
them):

```sh
keytool -genkeypair -alias release -keyalg RSA -keysize 3072 \
        -sigalg SHA384withRSA -dname "CN=release" -storetype PKCS12 -keystore ks.p12
jarsigner -keystore ks.p12 out.jar release
jarsigner -verify out.jar
```

### Batch release

Selling per customer? `antai batch` issues one hardened, signed,
recipient-bound jar per buyer from a single base artifact:

```sh
cat > recipients.csv <<'CSV'
id,name,company
QQ53-XAHU-XTLM-2WCF,Nordic Hosting AB,
RK09-PLMM-3QAZ-7TGB,Sam Riley,
CSV
antai batch in.jar recipients.csv ./release \
    --profile standard --secret "$ANTAI_SECRET" --signing-key antai-ed25519.pem
antai audit ./release --secret "$ANTAI_SECRET"
```

Each row's `id` (any non-semantic token, e.g. an order code) is bound into
that copy's watermark bits and a secret-bound tag inside the jar. The buyer's
name and company go **only** into `release/ledger.json` — never into the
artifact — so a leaked jar carries an id, and only your ledger turns it into
a name. The base build is deterministic (fixed or input-derived base seed);
the recipient variant is the final step, so all copies share one review pass.

`antai audit` is the release-integrity gate: it re-checks every artifact in a
release directory against its ledger record — present, byte-exact by
SHA-256, watermark recoverable under the batch secret, recipient binding
intact — and runs the full signature verification on each jar: a build the
ledger marks signed must carry a valid Ed25519 seal (add `--signing-key` with
the public half or `--expect-fp <fingerprint>` to bind the identity to YOUR
key, not merely "some" key), and a seal on an entry the ledger marks unsigned
is itself flagged. A ledger sha alone only proves the file matches the ledger;
the seal check proves the artifact came out of the licensor's pipeline.
Run it before shipping and after any restore; exit 0 means the whole
release survived, any other outcome names the broken copies.

### License text

Every hardened jar carries the license body as `decrys.txt` (and, with decoys
on, additionally as `LICENSE`), so a recipient can read the exact terms
without any jar tooling. By default the body is a generated EULA skeleton (sections 1-10 with
bracketed schedule placeholders, e.g. `[SEAT-COUNT]`, `[JURISDICTION]`)
followed by a labeled appendix of generated filler; see `decrys-example.txt`
for real generated output. `--license-text <file>` replaces the body with
your own text, stored verbatim (UTF-8). The manifest carries the license name
from `--license` verbatim plus dedicated licensor/channel/generated/licensed-to
and a composed product-identity attribute. Statutory user rights (fair use,
Art. 6 interoperability decompilation under Directive (EU) 2009/24/EC) are
explicitly preserved in the generated text.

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
- Same input + seed + secret + config produces byte-identical output, in any
  timezone, on JDK 17/21/25 (checked in CI).

## Measured numbers

From hardening a real Fabric 1.21 client mod (1,061 classes, 13.4 MB input):

| | input | maximum profile |
|---|---|---|
| jar size | 13.4 MB | 21.0 MB |
| Vineflower full decompile, words | 474,083 | 2,827,522 |
| classes modified | 0 | 1,061 / 1,061 |
| load gates | pass | pass (identical link gaps as baseline) |

## Legal note

This is a deterrent layer, not legal advice. The embedded claims are anchored
where they are defensible: contractual prohibition of analysis, circumvention
claims the licensor *alleges* under 17 U.S.C. 1201(a)(1) or Directive (EU)
2009/24/EC Art. 7(1)(c), and an explicit savings clause for non-waivable user
rights (fair use/fair dealing, Art. 6 interoperability). Apply it only to jars
you have the right to protect.

## Research and prior art

The anti-LLM and detection techniques here are grounded in published work and
open-source prior art, not invented prose:

- **Acoda: Adversarial Code Obfuscation for Defending against LLM-based Analysis**
  (ICSE 2026, arXiv:2606.11755). Eight semantics-preserving methods targeting two
  universal LLM mechanisms — safety alignment and token-based processing — across
  pre/during/post-inference stages; up to 70% attack-success across 7 SOTA LLMs.
  AntAI implements the post-inference EOS-token disruption, vulnerability-shaped
  bait behind opaque-false guards, and misleading renaming.
- **When Names Disappear: Revealing What LLMs Actually Understand About Code**
  (arXiv:2510.03178). Name-only obfuscation degrades even execution prediction
  ("identifier leakage"); cross-domain terms and misleading semantics beat pure
  noise. AntAI's rename engine adds both strategies.
- **CodeCrash: Exposing LLM Fragility to Misleading Natural Language in Code
  Reasoning** (NeurIPS 2025, arXiv:2504.14119). Misleading NL comments at key AST
  nodes and garbage-code insertion collapse LLM reasoning. AntAI's misleading
  class-purpose summaries and phantom-turn constants follow this.
- **LLM chat-template / special-token research** (HuggingFace LLM course; the
  "fake system turn" special-token injection pattern). Boundary tokens typed as
  text create phantom turns and disrupt generation. AntAI embeds the full
  model-specific boundary set and inert phantom-turn sequences in dead classes.
- **nullfuscator** (github.com/kotl1n/nullfuscator). Deterministic ASM obfuscator
  with bounded growth, the opaque-false guard `((s&m)+(s|m))-(s+m)==0`, runtime
  integrity self-checksums and anti-debug. AntAI adopts the opaque guard, the
  manifest-sealed guardian self-checksum, and the bounded-growth discipline.
- **prompt-injection-honeypot** (github.com/vinzabe/prompt-injection-honeypot).
  Per-placement HMAC canaries, graded attribution with counter-evidence, inert
  bait, forged-token rejection. AntAI's secret-bound watermark and graded decode
  confidence follow the same honesty.
- **leaktrace** (github.com/ehansih/leaktrace). Per-recipient multi-layer
  watermarking where no single attack defeats all layers, and the disclosure that
  makes tracking lawful. AntAI's multi-channel watermark + survivability matrix
  and explicit watermark disclosure follow this.

Traditional obfuscators (ProGuard, yGuard, Skidfuscator, ClassCloak, Ambien, Radon,
Paramorphism, the cvs0 java-bytecode-obfuscator and the 3000IQPlay obfuscator-list)
and the OWASP bytecode-obfuscation guidance inform the rename/keep-set safety model
and the fake-interface flooding. OWASP MASTG anti-debugging guidance and Frida
detection inform the guardian's launch-arg and thread scans. AntAI is deliberately
*additive* on real code (no control-flow rewrite), so every output stays loadable
and `-Xverify:all`-clean; the structural anti-LLM work lives only in synthesized
dead classes.

## AI disclosure

This project was created with AI assistance. Design, implementation, the
directive corpus, the adversarial red-team runs against a real mod jar, the
test harnesses and this README were produced largely by autonomous coding
agents under human direction and review. Expect rough edges and file bug
reports; verify anything that touches your production artifacts yourself.
