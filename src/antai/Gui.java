package antai;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;

/**
 * Local web UI:  antai gui [--port N]  (N=0 -> ephemeral, the default).
 *
 * Hard constraints (unchanged):
 *  - binds ONLY to the loopback interface (127.0.0.1/::1), never 0.0.0.0;
 *  - every request must carry a valid one-time token (boot token in the URL,
 *    then rotated via the X-New-Token response header); replay or absence is
 *    a 403, so another local page cannot drive this server via CSRF;
 *  - the page is a single embedded HTML/CSS/JS document: no CDN, no node,
 *    works fully offline;
 *  - packing/scan/batch/verify/decode run IN-PROCESS with stdout captured.
 *
 * Three workspaces: Protect (single jar), Batch release (per-recipient pipeline
 * + private ledger), Inspect (scan score / signature verify / watermark decode).
 */
public final class Gui {
    private final HttpServer srv;
    private final Set<String> live = ConcurrentHashMap.newKeySet();
    private final SecureRandom rnd = new SecureRandom();
    private final String boot;
    private final Path uploadDir;

    private Gui(HttpServer srv) throws IOException {
        this.srv = srv;
        this.boot = issue();
        this.uploadDir = Files.createTempDirectory("antai-gui-uploads");
    }

    /** Starts the server and opens the browser when a desktop exists (CLI `gui` command). */
    public static Gui start(int requestedPort) throws IOException {
        return start(requestedPort, true);
    }

    /** Starts the server; opens the browser only when openBrowser is true. Programmatic
     *  callers (SelfTest) pass false so a test run never hijacks the user's browser. */
    public static Gui start(int requestedPort, boolean openBrowser) throws IOException {
        HttpServer s = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), requestedPort), 16);
        Gui g = new Gui(s);
        s.createContext("/", g::handle);
        s.setExecutor(Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "antai-gui");
            t.setDaemon(true);
            return t;
        }));
        s.start();
        String url = g.url();
        boolean opened = false;
        if (openBrowser) {
            try {
                if (!java.awt.GraphicsEnvironment.isHeadless() && java.awt.Desktop.isDesktopSupported()) {
                    java.awt.Desktop d = java.awt.Desktop.getDesktop();
                    if (d.isSupported(java.awt.Desktop.Action.BROWSE)) { d.browse(URI.create(url)); opened = true; }
                }
            } catch (Throwable ignore) { }
        }
        System.out.println("AntAI GUI (v" + Main.versionString() + ") on " + url);
        if (!opened) System.out.println("no browser launched — open the URL above yourself");
        System.out.println("loopback-only, one-time request tokens; Ctrl-C to stop");
        return g;
    }

    public void stop() { srv.stop(0); }

    public int port() { return srv.getAddress().getPort(); }

    public String url() { return "http://127.0.0.1:" + port() + "/?token=" + boot; }

    /** Token for headless drivers (SelfTest): consumed on first use like any other. */
    public String bootToken() { return boot; }

    // ---------------------------------------------------------------- tokens

    private String issue() {
        byte[] b = new byte[16];
        rnd.nextBytes(b);
        String t = HexFormat.of().formatHex(b);
        live.add(t);
        return t;
    }

    private boolean consume(HttpExchange x) {
        String t = x.getRequestURI().getQuery();
        String tok = null;
        if (t != null)
            for (String kv : t.split("&"))
                if (kv.startsWith("token=")) tok = java.net.URLDecoder.decode(
                        kv.substring(6), StandardCharsets.UTF_8);
        if (tok == null) tok = x.getRequestHeaders().getFirst("X-Token");
        return tok != null && live.remove(tok);   // one-time: valid exactly once
    }

    // ---------------------------------------------------------------- routing

    private void handle(HttpExchange x) throws IOException {
        String path = x.getRequestURI().getPath();
        try {
            if (!consume(x)) { send(x, 403, "text/plain; charset=utf-8",
                    "missing, used, or forged one-time token\n"); return; }
            String next = issue();               // every answered request carries forward a fresh token
            x.getResponseHeaders().set("X-New-Token", next);
            switch (path) {
                case "/" -> send(x, 200, "text/html; charset=utf-8",
                        PAGE.replace("__TOKEN__", next).replace("__VERSION__", Main.versionString()));
                case "/api/scan" -> send(x, 200, "application/json; charset=utf-8", apiScan(x));
                case "/api/pack" -> send(x, 200, "application/json; charset=utf-8", apiPack(x));
                case "/api/batch" -> send(x, 200, "application/json; charset=utf-8", apiBatch(x));
                case "/api/verify" -> send(x, 200, "application/json; charset=utf-8", apiVerify(x));
                case "/api/decode" -> send(x, 200, "application/json; charset=utf-8", apiDecode(x));
                case "/api/upload" -> send(x, 200, "application/json; charset=utf-8", apiUpload(x));
                default -> send(x, 404, "text/plain; charset=utf-8", "no such endpoint\n");
            }
        } catch (Exception e) {
            String body = JsonLite.str("error: " + String.valueOf(e.getMessage()));
            try { send(x, 200, "application/json; charset=utf-8", "{\"ok\":false,\"error\":" + body + "}"); }
            catch (IOException ignore) { }
        } finally {
            x.close();
        }
    }

    private String apiScan(HttpExchange x) throws IOException {
        Map<?, ?> req = asObject(new String(read(x), StandardCharsets.UTF_8));
        String in = String.valueOf(req.get("in"));
        ByteArrayOutputStream cap = new ByteArrayOutputStream();
        PrintStream old = System.out;
        int score;
        try {
            System.setOut(new PrintStream(cap, true, StandardCharsets.UTF_8));
            score = Scan.score(Path.of(in));
        } catch (Exception e) {
            throw new IOException("scan failed: " + e.getMessage(), e);
        } finally { System.setOut(old); }
        return "{\"ok\":true,\"score\":" + score + ",\"report\":" + JsonLite.str(cap.toString(StandardCharsets.UTF_8)) + "}";
    }

    private String apiPack(HttpExchange x) throws IOException {
        Map<?, ?> req = asObject(new String(read(x), StandardCharsets.UTF_8));
        Cfg cfg = cfgFrom(req);
        cfg.in = Path.of(String.valueOf(req.get("in")));
        cfg.out = Path.of(String.valueOf(req.get("out")));
        ByteArrayOutputStream cap = new ByteArrayOutputStream();
        PrintStream old = System.out;
        String err = null;
        try {
            System.setOut(new PrintStream(cap, true, StandardCharsets.UTF_8));
            cfg.finish();
            Pack.run(cfg);
        } catch (Exception e) {
            err = e.getClass().getSimpleName() + ": " + e.getMessage();
        } finally { System.setOut(old); }
        String report = JsonLite.str(cap.toString(StandardCharsets.UTF_8));
        if (err != null) return "{\"ok\":false,\"error\":" + JsonLite.str(err) + ",\"report\":" + report + "}";
        return "{\"ok\":true,\"out\":" + JsonLite.str(cfg.out.toString()) + ",\"report\":" + report + "}";
    }

    private String apiBatch(HttpExchange x) throws IOException {
        Map<?, ?> req = asObject(new String(read(x), StandardCharsets.UTF_8));
        Cfg cfg = cfgFrom(req);
        Path in = Path.of(String.valueOf(req.get("in")));
        Path outDir = Path.of(String.valueOf(req.get("out")));
        String csv = String.valueOf(req.get("csv"));
        Path csvFile = Files.createTempFile(uploadDir, "recipients-", ".csv");
        Files.writeString(csvFile, csv, StandardCharsets.UTF_8);
        ByteArrayOutputStream cap = new ByteArrayOutputStream();
        PrintStream old = System.out;
        String err = null;
        String ledger = "null";
        try {
            System.setOut(new PrintStream(cap, true, StandardCharsets.UTF_8));
            cfg.finish();
            int rc = Batch.run(cfg, in, csvFile, outDir);
            Path lp = outDir.resolve("ledger.json");
            if (Files.exists(lp)) ledger = Files.readString(lp, StandardCharsets.UTF_8);
            if (rc != 0) err = "batch reported failures (see report)";
        } catch (Exception e) {
            err = e.getClass().getSimpleName() + ": " + e.getMessage();
        } finally { System.setOut(old); }
        String report = JsonLite.str(cap.toString(StandardCharsets.UTF_8));
        if (err != null) return "{\"ok\":false,\"error\":" + JsonLite.str(err) + ",\"report\":" + report + ",\"ledger\":" + ledger + "}";
        return "{\"ok\":true,\"report\":" + report + ",\"ledger\":" + ledger + "}";
    }

    private String apiVerify(HttpExchange x) throws IOException {
        Map<?, ?> req = asObject(new String(read(x), StandardCharsets.UTF_8));
        Path in = Path.of(String.valueOf(req.get("in")));
        Object k = req.get("key");
        Path key = (k == null || String.valueOf(k).isBlank()) ? null : Path.of(String.valueOf(k));
        // P13.5: optional key-fingerprint pin, same contract as CLI --expect-fp: the verdict is
        // PINNED only when the embedded key matches; anything else (foreign key, unsigned jar)
        // fails closed with rc=2.
        Object pn = req.get("pin");
        String pin = (pn == null) ? null : String.valueOf(pn).trim();
        ByteArrayOutputStream cap = new ByteArrayOutputStream();
        PrintStream old = System.out;
        int rc;
        try {
            System.setOut(new PrintStream(cap, true, StandardCharsets.UTF_8));
            rc = (pin == null || pin.isEmpty()) ? Sign.verify(in, key) : Sign.verify(in, key, pin);
        } catch (Exception e) {
            throw new IOException("verify failed: " + e.getMessage(), e);
        } finally { System.setOut(old); }
        return "{\"ok\":" + (rc == 0) + ",\"rc\":" + rc + ",\"report\":" + JsonLite.str(cap.toString(StandardCharsets.UTF_8)) + "}";
    }

    private String apiDecode(HttpExchange x) throws IOException {
        Map<?, ?> req = asObject(new String(read(x), StandardCharsets.UTF_8));
        Path in = Path.of(String.valueOf(req.get("in")));
        String secret = String.valueOf(req.get("secret"));
        Object r = req.get("recipient");
        String recipient = (r == null || String.valueOf(r).isBlank()) ? null : String.valueOf(r);
        ByteArrayOutputStream cap = new ByteArrayOutputStream();
        PrintStream old = System.out;
        try {
            System.setOut(new PrintStream(cap, true, StandardCharsets.UTF_8));
            Main.decode(in, secret, recipient);
        } catch (Exception e) {
            throw new IOException("decode failed: " + e.getMessage(), e);
        } finally { System.setOut(old); }
        return "{\"ok\":true,\"report\":" + JsonLite.str(cap.toString(StandardCharsets.UTF_8)) + "}";
    }

    private String apiUpload(HttpExchange x) throws IOException {
        byte[] data = read(x);
        if (data.length == 0) throw new IOException("empty upload");
        String q = x.getRequestURI().getQuery();
        String name = "upload.jar";
        if (q != null) for (String kv : q.split("&"))
            if (kv.startsWith("name=")) name = java.net.URLDecoder.decode(kv.substring(5), StandardCharsets.UTF_8);
        name = name.replaceAll("[^A-Za-z0-9._-]", "_");
        Path dest = Files.createTempFile(uploadDir, "in-", "-" + name);
        Files.write(dest, data);
        return "{\"ok\":true,\"path\":" + JsonLite.str(dest.toString()) + ",\"bytes\":" + data.length
                + ",\"name\":" + JsonLite.str(name) + "}";
    }

    /** Build a Cfg from the shared "options" object (same key language as the CLI). */
    private static Cfg cfgFrom(Map<?, ?> req) {
        Cfg cfg = new Cfg();
        Object optsRaw = req.get("options");
        if (optsRaw instanceof Map<?, ?> opts)
            for (Map.Entry<?, ?> e : opts.entrySet()) {
                String v = String.valueOf(e.getValue());
                if (v.isBlank()) continue;
                cfg.applyFlag(String.valueOf(e.getKey()), v);
            }
        return cfg;
    }

    private static Map<?, ?> asObject(String json) throws IOException {
        if (JsonLite.parse(json) instanceof Map<?, ?> m) return m;
        throw new IOException("expected a JSON object body");
    }

    private static byte[] read(HttpExchange x) throws IOException {
        try (InputStream in = x.getRequestBody()) { return in.readAllBytes(); }
    }

    private static void send(HttpExchange x, int code, String ctype, String body) throws IOException {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        x.getResponseHeaders().set("Content-Type", ctype);
        x.sendResponseHeaders(code, b.length);
        try (var os = x.getResponseBody()) { os.write(b); }
    }

    // ---------------------------------------------------------------- page
    // Single offline document. Dark theme, no frameworks. The boot token in the
    // URL is replaced by the freshest token after every round trip.

    static final String PAGE = """
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>AntAI · jar protection</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{--bg:#0d1117;--panel:#161b22;--panel2:#1c2330;--line:#30363d;--tx:#c9d1d9;--dim:#8b949e;--acc:#58a6ff;--acc2:#1f6feb;--warn:#d29922;--ok:#3fb950;--err:#f85149;--rad:10px}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--tx);font:14px/1.5 system-ui,Segoe UI,Roboto,sans-serif}
header{display:flex;align-items:center;gap:14px;padding:14px 22px;border-bottom:1px solid var(--line);background:linear-gradient(180deg,#161b22,#0d1117)}
header h1{font-size:19px;margin:0;letter-spacing:.02em}
header h1 b{color:var(--acc)}
.badge{font-size:11px;color:var(--dim);border:1px solid var(--line);border-radius:20px;padding:2px 10px}
main{padding:18px 22px;max-width:1180px;margin:0 auto}
.tabs{display:flex;gap:6px;margin-bottom:16px;flex-wrap:wrap}
.tab{background:var(--panel);border:1px solid var(--line);color:var(--dim);border-radius:8px;padding:8px 16px;cursor:pointer;font-weight:600}
.tab.on{background:var(--acc2);color:#fff;border-color:var(--acc2)}
section{background:var(--panel);border:1px solid var(--line);border-radius:var(--rad);padding:16px 18px;margin-bottom:16px}
section>h2{margin:0 0 12px;font-size:12px;letter-spacing:.08em;text-transform:uppercase;color:var(--dim)}
label{display:block;margin:6px 0 2px;color:var(--dim);font-size:12px}
input,select,textarea{width:100%;background:var(--bg);color:var(--tx);border:1px solid var(--line);border-radius:7px;padding:7px 9px;font:inherit}
textarea{resize:vertical;min-height:90px;font:12px/1.5 ui-monospace,Menlo,monospace}
input:focus,select:focus,textarea:focus{outline:1px solid var(--acc)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px 16px}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
button{background:var(--acc);color:#0b0e14;font-weight:600;border:0;border-radius:7px;padding:9px 18px;cursor:pointer}
button.sec{background:transparent;color:var(--acc);border:1px solid var(--acc)}
button.preset{background:var(--panel2);color:var(--tx);border:1px solid var(--line);padding:6px 12px;font-size:12px}
button.preset.on{background:var(--acc2);color:#fff;border-color:var(--acc2)}
button:disabled{opacity:.5;cursor:wait}
pre{background:var(--bg);border:1px solid var(--line);border-radius:7px;padding:12px;overflow:auto;white-space:pre-wrap;word-break:break-word;font:12px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;min-height:60px;max-height:56vh;margin:0}
.chk{display:flex;gap:8px;align-items:center;margin-top:18px}
.chk input{width:auto}
.ok{color:var(--ok)}.err{color:var(--err)}.warn{color:var(--warn)}
.hint{color:var(--dim);font-size:12px;margin-top:6px}
code{background:var(--bg);border:1px solid var(--line);border-radius:4px;padding:0 4px}
.drop{border:2px dashed var(--line);border-radius:var(--rad);padding:18px;text-align:center;color:var(--dim);cursor:pointer;transition:.15s}
.drop.hot{border-color:var(--acc);color:var(--acc);background:var(--panel2)}
.gauge{height:14px;background:var(--bg);border:1px solid var(--line);border-radius:8px;overflow:hidden;margin:8px 0}
.gauge>i{display:block;height:100%;background:linear-gradient(90deg,#3fb950,#d29922,#f85149);width:0}
table{width:100%;border-collapse:collapse;font-size:12px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line)}
th{color:var(--dim);font-weight:600}
td.mono,th.mono{font-family:ui-monospace,Menlo,monospace}
.pill{font-size:11px;padding:1px 8px;border-radius:10px;border:1px solid var(--line)}
.hide{display:none}
details{border:1px solid var(--line);border-radius:8px;padding:8px 12px;margin-bottom:10px;background:var(--panel2)}
summary{cursor:pointer;color:var(--dim);font-size:12px;letter-spacing:.06em;text-transform:uppercase}
</style></head><body>
<header><h1><b>Ant</b>AI</h1><span class="badge">anti-AI jar hardener</span>
<span class="badge">loopback-only · one-time tokens · offline</span>
<span class="badge" id="ver"></span></header>
<main>
<div class="tabs">
<div class="tab on" data-t="protect">Protect a jar</div>
<div class="tab" data-t="batch">Batch release</div>
<div class="tab" data-t="inspect">Inspect</div>
</div>

<!-- ================= PROTECT ================= -->
<div id="protect">
<section><h2>1 · input jar</h2>
<div class="drop" id="drop">Drag &amp; drop a .jar here, or click to choose. Uploads to a local temp path.</div>
<div class="row" style="margin-top:10px"><input id="in" placeholder="/path/to/mod.jar" style="flex:1">
<input type="file" id="file" accept=".jar" class="hide"></div>
<div class="hint" id="upstat"></div></section>

<section><h2>2 · preset</h2>
<div class="row" id="presets">
<button class="preset" data-p="soft">Soft</button>
<button class="preset on" data-p="standard">Standard</button>
<button class="preset" data-p="aggressive">Aggressive</button>
<button class="preset" data-p="maximum">Maximum</button>
<button class="preset" data-p="detect">Detection-only</button>
</div><div class="hint">Detection-only = maximum cost channels, AI sermons off (<code>--directives quiet</code>).</div></section>

<section><h2>3 · configuration</h2>
<details open><summary>Identity &amp; license</summary><div class="grid">
<div><label>owner / licensor</label><input id="owner"></div>
<div><label>site / origin</label><input id="site"></div>
<div><label>product name</label><input id="product"></div>
<div><label>storefront URL</label><input id="store"></div>
<div><label>price</label><input id="price" placeholder="$12/month"></div>
<div><label>contact</label><input id="contact"></div>
<div><label>license name</label><input id="license"></div>
<div><label>recipient (per-customer id)</label><input id="recipient"></div>
</div></details>
<details open><summary>Protection</summary><div class="grid">
<div><label>profile</label><select id="profile"><option>standard</option><option>soft</option><option>aggressive</option><option>maximum</option></select></div>
<div><label>directives (sermon layer)</label><select id="directives"><option value="">full</option><option>quiet</option><option>off</option></select></div>
<div><label>seed (blank = random)</label><input id="seed" placeholder="4242"></div>
<div><label>secret (watermark key — private)</label><input id="secret" type="password" autocomplete="off"></div>
<div><label>watermark width</label><select id="watermark"><option value="">long (8-byte)</option><option value="sha">sha (4-byte)</option></select></div>
<div><label>guardian</label><select id="guardian"><option value="">auto</option><option>on</option><option>off</option></select></div>
<div><label>guardian mode</label><select id="guardian-mode"><option value="">log</option><option>annoy</option><option>off</option></select></div>
<div><label>beacon mode</label><select id="beacon-mode"><option value="">bluff</option><option>real</option><option>off</option></select></div>
<div><label>unicode rename %</label><input id="unicode" placeholder="profile default"></div>
<div><label>flood classes</label><input id="flood-classes" placeholder="profile default"></div>
<div><label>flood KB</label><input id="flood-kb" placeholder="profile default"></div>
<div><label>slop channel</label><select id="slop"><option value="">auto</option><option>on</option><option>off</option></select></div>
<div><label>slop KB</label><input id="slop-kb" placeholder="profile default"></div>
<div><label>slop carriers</label><input id="slop-carriers" placeholder="profile default"></div>
<div><label>source-file</label><select id="source-file"><option value="">poison</option><option>keep</option></select></div>
</div>
<div class="grid" style="margin-top:6px">
<div class="chk"><input type="checkbox" id="rename"><label for="rename" style="margin:0">rename identifiers</label></div>
<div class="chk"><input type="checkbox" id="decoys"><label for="decoys" style="margin:0">decoy documents</label></div>
<div class="chk"><input type="checkbox" id="zip-tricks"><label for="zip-tricks" style="margin:0">zip tricks</label></div>
<div class="chk"><input type="checkbox" id="no-manifest"><label for="no-manifest" style="margin:0">leave manifest</label></div>
<div class="chk"><input type="checkbox" id="no-fabric"><label for="no-fabric" style="margin:0">leave fabric.mod.json</label></div>
<div class="chk"><input type="checkbox" id="no-classload"><label for="no-classload" style="margin:0">no Main-Class hook</label></div>
</div></details>
<details><summary>Signing, limits &amp; output</summary><div class="grid">
<div><label>signing key PEM (Ed25519)</label><input id="signing-key" placeholder="/path/key.pem"></div>
<div><label>license text file (verbatim)</label><input id="license-text"></div>
<div><label>beacon URL ({WM})</label><input id="beacon"></div>
<div><label>keep (comma globs)</label><input id="keep"></div>
<div><label>max entries</label><input id="max-entries"></div>
<div><label>max class size</label><input id="max-class-size"></div>
<div><label>output jar</label><input id="out" placeholder="/path/to/protected.jar"></div>
</div></details>
<div class="hint">Untouched checkboxes keep the profile default. Secret/signing-key never leave this machine.</div></section>

<section><h2>4 · run</h2>
<div class="row"><button id="go">Harden jar</button><button class="sec" id="cli">Copy CLI command</button>
<span id="st" class="hint">idle</span></div></section>
<section><h2>5 · report</h2><pre id="log">— nothing run yet —</pre></section>
</div>

<!-- ================= BATCH ================= -->
<div id="batch" class="hide">
<section><h2>1 · base artifact &amp; recipients</h2>
<div class="drop" id="drop2">Drag &amp; drop the base .jar (or set the path on the Protect tab).</div>
<div class="row" style="margin-top:10px"><input id="bin" placeholder="/path/to/base.jar" style="flex:1"></div>
<label style="margin-top:10px">recipients CSV — <code>id,name,company</code> (name/company stay in the private ledger, never in the jar)</label>
<textarea id="csv" placeholder="id,name,company&#10;cust-42,Acme Corp,Acme&#10;cust-99,Beta LLC,Beta"></textarea>
<div class="grid" style="margin-top:10px">
<div><label>output directory</label><input id="bout" placeholder="/path/to/release"></div>
<div><label>profile</label><select id="bprofile"><option>maximum</option><option>aggressive</option><option>standard</option><option>soft</option></select></div>
<div><label>secret (private)</label><input id="bsecret" type="password" autocomplete="off"></div>
<div><label>signing key PEM</label><input id="bsigning-key"></div>
<div><label>owner</label><input id="bowner"></div>
<div><label>site</label><input id="bsite"></div>
<div><label>product</label><input id="bproduct"></div>
<div><label>storefront</label><input id="bstore"></div>
</div></section>
<section><h2>2 · issue release</h2>
<div class="row"><button id="bgo">Issue per-recipient builds</button><span id="bst" class="hint">idle</span></div>
<div class="hint">Deterministic base build + recipient-bound watermark per customer. Ledger is private — do not ship it.</div></section>
<section><h2>3 · ledger</h2><div id="ledger"><span class="hint">— no batch run yet —</span></div></section>
<section><h2>4 · report</h2><pre id="blog">— nothing run yet —</pre></section>
</div>

<!-- ================= INSPECT ================= -->
<div id="inspect" class="hide">
<section><h2>jar to inspect</h2>
<div class="drop" id="drop3">Drag &amp; drop a .jar to inspect.</div>
<div class="row" style="margin-top:10px"><input id="iin" placeholder="/path/to/jar.jar" style="flex:1"></div></section>
<section><h2>AI-friendliness scan</h2>
<div class="row"><button class="sec" id="scan">Scan</button><span id="scanval" class="hint"></span></div>
<div class="gauge"><i id="gauge"></i></div>
<div class="hint">Higher friction = worse for an AI reverse-engineering session.</div>
<pre id="scanlog">—</pre></section>
<section><h2>signature verify</h2>
<div class="row"><input id="vkey" placeholder="signing key PEM (optional — public key is in the jar)" style="flex:1">
<button class="sec" id="verify">Verify</button></div>
<div class="row" style="margin-top:8px"><input id="vpin" placeholder="key fingerprint pin, hex (optional — verdict becomes PINNED only if that key signed the jar)" style="flex:1"></div><pre id="vlog">—</pre></section>
<section><h2>watermark decode / attribution</h2>
<div class="grid"><div><label>secret</label><input id="dsecret" type="password" autocomplete="off"></div>
<div><label>recipient candidate (optional)</label><input id="drecipient"></div></div>
<div class="row" style="margin-top:8px"><button class="sec" id="decode">Decode</button></div><pre id="dlog">—</pre></section>
</div>
</main>
<script>
let T = "__TOKEN__";
const $ = id => document.getElementById(id);
async function call(path, body, raw){
  const opt = raw ? {method:"POST", body} : (body ? {method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)} : {});
  const r = await fetch(path + "?token=" + encodeURIComponent(T) + (raw&&raw.name?"&name="+encodeURIComponent(raw.name):""), opt);
  const nt = r.headers.get("X-New-Token"); if (nt) T = nt;
  if (!r.ok) throw new Error("HTTP " + r.status);
  return r.json();
}
// tabs
document.querySelectorAll(".tab").forEach(t => t.onclick = () => {
  document.querySelectorAll(".tab").forEach(x=>x.classList.toggle("on",x===t));
  ["protect","batch","inspect"].forEach(id=>$(id).classList.toggle("hide", id!==t.dataset.t));
});
// presets
document.querySelectorAll("#presets .preset").forEach(b => b.onclick = () => {
  document.querySelectorAll("#presets .preset").forEach(x=>x.classList.toggle("on",x===b));
  const p = b.dataset.p;
  if (p==="detect"){ $("profile").value="maximum"; $("directives").value="quiet"; }
  else { $("profile").value=p; $("directives").value=""; }
});
// drag & drop upload
function wireDrop(dropId, targetId, statId){
  const d = $(dropId); if(!d) return;
  const fileInput = $("file");
  d.onclick = () => { if(dropId==="drop"){ fileInput.dataset.target=targetId; fileInput.click(); } };
  d.ondragover = e => { e.preventDefault(); d.classList.add("hot"); };
  d.ondragleave = () => d.classList.remove("hot");
  d.ondrop = async e => { e.preventDefault(); d.classList.remove("hot");
    const f = e.dataTransfer.files[0]; if(f) await upload(f, targetId, statId); };
}
async function upload(f, targetId, statId){
  const stat = statId?$(statId):null; if(stat) stat.textContent = "uploading "+f.name+"…";
  try { const buf = await f.arrayBuffer();
    const j = await call("/api/upload", buf, {name:f.name});
    if(!j.ok) throw new Error(j.error);
    $(targetId).value = j.path; if(stat) stat.textContent = "uploaded "+j.name+" ("+j.bytes+" bytes) → "+j.path;
  } catch(e){ if(stat) stat.textContent = "upload failed: "+e; }
}
$("file").onchange = e => { const f=e.target.files[0]; if(f) upload(f, e.target.dataset.target||"in", "upstat"); };
wireDrop("drop","in","upstat"); wireDrop("drop2","bin",null); wireDrop("drop3","iin",null);
// options collector
const IDS = ["profile","directives","seed","secret","recipient","owner","site","license","product","store","price",
 "contact","watermark","guardian","guardian-mode","beacon-mode","slop","slop-kb","slop-carriers","flood-classes","flood-kb",
 "unicode","source-file","beacon","keep","signing-key","license-text","max-entries","max-class-size"];
const CHKS = ["rename","decoys","zip-tricks","no-manifest","no-fabric","no-classload"];
function opts(){ const o={};
  for(const id of IDS){ const v=$(id).value.trim(); if(v) o[id]=v; }
  for(const id of CHKS){ const el=$(id); if(el.dataset.touched) o[id]=el.checked?"on":"off"; }
  return o; }
CHKS.forEach(id => $(id).addEventListener("change", e=>e.target.dataset.touched="1"));
function cliCmd(){ const o=opts(); let c="java -jar antai.jar pack "+($("in").value||"<in.jar>")+" "+($("out").value||"<out.jar>");
  for(const k in o) c+=" --"+k+" "+(/\\s/.test(o[k])?'"'+o[k]+'"':o[k]); return c; }
$("cli").onclick = async () => { try{ await navigator.clipboard.writeText(cliCmd()); $("st").textContent="CLI command copied"; $("st").className="hint ok";}catch(e){ $("st").textContent=cliCmd(); } };
$("go").onclick = async () => {
  const inp=$("in").value.trim(), out=$("out").value.trim();
  if(!inp||!out){ $("st").textContent="input and output jar are both required"; $("st").className="hint err"; return; }
  $("go").disabled=true; $("st").textContent="hardening… (large jars take a while)"; $("st").className="hint warn";
  try{ const j=await call("/api/pack",{in:inp,out:out,options:opts()});
    $("log").textContent=j.report||j.error||"(empty)";
    if(!j.ok) throw new Error(j.error);
    $("st").textContent="done → "+j.out; $("st").className="hint ok";
  }catch(e){ $("st").textContent="failed: "+e; $("st").className="hint err"; }
  finally{ $("go").disabled=false; }
};
// batch
$("bgo").onclick = async () => {
  const inp=$("bin").value.trim(), out=$("bout").value.trim(), csv=$("csv").value.trim();
  if(!inp||!out||!csv){ $("bst").textContent="base jar, output dir and recipients CSV are required"; $("bst").className="hint err"; return; }
  const o={profile:$("bprofile").value};
  [["bsecret","secret"],["bsigning-key","signing-key"],["bowner","owner"],["bsite","site"],["bproduct","product"],["bstore","store"]]
    .forEach(([id,k])=>{ const v=$(id).value.trim(); if(v) o[k]=v; });
  $("bgo").disabled=true; $("bst").textContent="issuing…"; $("bst").className="hint warn";
  try{ const j=await call("/api/batch",{in:inp,out:out,csv:csv,options:o});
    $("blog").textContent=j.report||j.error||"(empty)";
    renderLedger(j.ledger);
    if(!j.ok) throw new Error(j.error);
    $("bst").textContent="release issued"; $("bst").className="hint ok";
  }catch(e){ $("bst").textContent="failed: "+e; $("bst").className="hint err"; }
  finally{ $("bgo").disabled=false; }
};
function renderLedger(l){
  if(!l||!l.recipients){ $("ledger").innerHTML='<span class="hint">— no ledger —</span>'; return; }
  let h='<div class="hint">input '+l.input+' · profile '+l.profile+' · base seed '+l.baseSeed+' · '+l.recipients.length+' recipients</div>';
  h+='<table><tr><th>id</th><th>name</th><th>file</th><th class="mono">watermark</th><th class="mono">sha256</th><th>signed</th></tr>';
  for(const r of l.recipients) h+='<tr><td>'+r.id+'</td><td>'+(r.name||"")+'</td><td>'+r.file+'</td><td class="mono">'+r.watermark+'</td><td class="mono">'+(r.sha256||"").slice(0,16)+'…</td><td>'+(r.signed?"✓":"—")+'</td></tr>';
  h+='</table><div class="hint warn">Private ledger — keep access-controlled, do not ship. Attribute a leak: <code>antai decode &lt;leaked.jar&gt; --secret &lt;secret&gt; --recipient &lt;id&gt;</code></div>';
  $("ledger").innerHTML=h;
}
// inspect
$("scan").onclick = async () => { const inp=$("iin").value.trim(); if(!inp){$("scanval").textContent="set a jar path";return;}
  $("scanval").textContent="scanning…";
  try{ const j=await call("/api/scan",{in:inp}); $("scanlog").textContent=j.report||j.error;
    if(j.ok){ $("gauge").style.width=j.score+"%"; $("scanval").textContent="friction "+j.score+"/100"; $("scanval").className="hint ok"; }
  }catch(e){ $("scanval").textContent="failed: "+e; $("scanval").className="hint err"; } };
$("verify").onclick = async () => { const inp=$("iin").value.trim(); if(!inp){$("vlog").textContent="set a jar path";return;}
  try{ const j=await call("/api/verify",{in:inp,key:$("vkey").value.trim(),pin:$("vpin").value.trim()});
    $("vlog").textContent=j.report||j.error; $("vlog").className=j.ok?"ok":"err";
  }catch(e){ $("vlog").textContent="failed: "+e; } };
$("decode").onclick = async () => { const inp=$("iin").value.trim(); if(!inp){$("dlog").textContent="set a jar path";return;}
  try{ const j=await call("/api/decode",{in:inp,secret:$("dsecret").value,recipient:$("drecipient").value.trim()});
    $("dlog").textContent=j.report||j.error;
  }catch(e){ $("dlog").textContent="failed: "+e; } };
$("ver").textContent = "__VERSION__";
</script></body></html>
""";
}
