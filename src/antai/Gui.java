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
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;

/**
 * Local web UI:  antai gui [--port N]  (N=0 -> ephemeral, the default).
 *
 * Hard constraints:
 *  - binds ONLY to the loopback interface (127.0.0.1/::1), never 0.0.0.0;
 *  - every request must carry a valid one-time token (boot token in the URL,
 *    then rotated via the X-New-Token response header); replay or absence is
 *    a 403, so another local page cannot drive this server via CSRF;
 *  - the page is a single embedded HTML/CSS/JS document: no CDN, no node,
 *    works fully offline;
 *  - packing runs IN-PROCESS through Pack.run with stdout captured, so the
 *    full console report streams into the browser panel.
 *
 * HTTP (not HTTPS): the socket is loopback-only and the token is the CSRF/
 * origin defense; anything stronger would need a CA story this tool has no
 * reason to carry.
 */
public final class Gui {
    private final HttpServer srv;
    private final Set<String> live = ConcurrentHashMap.newKeySet();
    private final SecureRandom rnd = new SecureRandom();
    private final String boot;

    private Gui(HttpServer srv) {
        this.srv = srv;
        this.boot = issue();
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
                case "/" -> send(x, 200, "text/html; charset=utf-8", PAGE.replace("__TOKEN__", next));
                case "/api/scan" -> send(x, 200, "application/json; charset=utf-8", apiScan(x));
                case "/api/pack" -> send(x, 200, "application/json; charset=utf-8", apiPack(x));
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
        try {
            System.setOut(new PrintStream(cap, true, StandardCharsets.UTF_8));
            Scan.scan(java.nio.file.Path.of(in));
        } catch (Exception e) {
            throw new IOException("scan failed: " + e.getMessage(), e);
        } finally { System.setOut(old); }
        return "{\"ok\":true,\"report\":" + JsonLite.str(cap.toString(StandardCharsets.UTF_8)) + "}";
    }

    private String apiPack(HttpExchange x) throws IOException {
        Map<?, ?> req = asObject(new String(read(x), StandardCharsets.UTF_8));
        String in = String.valueOf(req.get("in"));
        String out = String.valueOf(req.get("out"));
        Object optsRaw = req.get("options");
        Cfg cfg = new Cfg();
        if (optsRaw instanceof Map<?, ?> opts)
            for (Map.Entry<?, ?> e : opts.entrySet()) {
                String v = String.valueOf(e.getValue());
                if (v.isBlank()) continue;
                cfg.applyFlag(String.valueOf(e.getKey()), v);
            }
        cfg.in = java.nio.file.Path.of(in);
        cfg.out = java.nio.file.Path.of(out);
        cfg.finish();
        ByteArrayOutputStream cap = new ByteArrayOutputStream();
        PrintStream old = System.out;
        String err = null;
        try {
            System.setOut(new PrintStream(cap, true, StandardCharsets.UTF_8));
            Pack.run(cfg);
        } catch (Exception e) {
            err = e.getClass().getSimpleName() + ": " + e.getMessage();
        } finally { System.setOut(old); }
        if (err != null)
            return "{\"ok\":false,\"error\":" + JsonLite.str(err)
                    + ",\"report\":" + JsonLite.str(cap.toString(StandardCharsets.UTF_8)) + "}";
        return "{\"ok\":true,\"report\":" + JsonLite.str(cap.toString(StandardCharsets.UTF_8)) + "}";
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
    // Single offline document. Dark theme, no frameworks. The boot token in
    // the URL is replaced by the freshest token after every round trip.

    static final String PAGE = """
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>AntAI</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{--bg:#0d1117;--panel:#161b22;--line:#30363d;--tx:#c9d1d9;--dim:#8b949e;--acc:#58a6ff;--warn:#d29922;--ok:#3fb950;--err:#f85149}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--tx);font:14px/1.5 system-ui,Segoe UI,Roboto,sans-serif}
header{display:flex;align-items:baseline;gap:12px;padding:14px 20px;border-bottom:1px solid var(--line)}
h1{font-size:18px;margin:0}h1 small{color:var(--dim);font-weight:400}
main{padding:18px 20px;max-width:1080px;margin:0 auto}
section{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:14px 16px;margin-bottom:16px}
section>h2{margin:0 0 10px;font-size:13px;letter-spacing:.06em;text-transform:uppercase;color:var(--dim)}
label{display:block;margin:6px 0 2px;color:var(--dim);font-size:12px}
input,select{width:100%;background:var(--bg);color:var(--tx);border:1px solid var(--line);border-radius:6px;padding:6px 8px;font:inherit}
input:focus,select:focus{outline:1px solid var(--acc)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:8px 14px}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
button{background:var(--acc);color:#0b0e14;font-weight:600;border:0;border-radius:6px;padding:8px 16px;cursor:pointer}
button.sec{background:transparent;color:var(--acc);border:1px solid var(--acc)}
button:disabled{opacity:.5;cursor:wait}
pre{background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:12px;overflow:auto;white-space:pre-wrap;word-break:break-word;font:12px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace;min-height:60px;max-height:60vh}
.chk{display:flex;gap:8px;align-items:center;margin-top:20px}
.chk input{width:auto}
.ok{color:var(--ok)}.err{color:var(--err)}.warn{color:var(--warn)}
.hint{color:var(--dim);font-size:12px;margin-top:6px}
code{background:var(--bg);border:1px solid var(--line);border-radius:4px;padding:0 4px}
</style></head><body>
<header><h1>AntAI <small id="v">anti-AI tamper hardener</small></h1>
<span class="hint">loopback-only · one-time request tokens</span></header>
<main>
<section><h2>1 · jar</h2>
<label>input jar</label><input id="in" placeholder="/path/to/mod.jar">
<div class="row" style="margin-top:8px">
<button class="sec" id="scan">Scan (AI-friendliness score)</button>
</div></section>
<section><h2>2 · config</h2>
<div class="grid">
<div><label>profile</label><select id="profile">
<option>standard</option><option>soft</option><option>aggressive</option><option>maximum</option></select></div>
<div><label>seed (blank = random)</label><input id="seed" placeholder="4242"></div>
<div><label>secret (watermark key — keep private)</label><input id="secret" type="password" autocomplete="off"></div>
<div><label>recipient (per-customer leak id)</label><input id="recipient"></div>
<div><label>owner</label><input id="owner"></div>
<div><label>site</label><input id="site"></div>
<div><label>license</label><input id="license"></div>
<div><label>product</label><input id="product"></div>
<div><label>store URL</label><input id="store"></div>
<div><label>price</label><input id="price"></div>
<div><label>contact</label><input id="contact"></div>
<div><label>watermark width</label><select id="watermark">
<option value="">long (default)</option><option value="sha">sha (legacy 4-byte)</option></select></div>
<div><label>guardian</label><select id="guardian">
<option value="">auto</option><option>on</option><option>off</option></select></div>
<div><label>flood classes</label><input id="flood-classes" placeholder="profile default"></div>
<div><label>flood KB</label><input id="flood-kb" placeholder="profile default"></div>
<div><label>slop KB</label><input id="slop-kb" placeholder="profile default"></div>
<div><label>unicode rename %</label><input id="unicode" placeholder="profile default"></div>
<div><label>keep (comma list, never renamed)</label><input id="keep"></div>
<div><label>signing key PEM (blank = unsigned)</label><input id="signing-key"></div>
<div><label>license text file (blank = generated)</label><input id="license-text"></div>
<div><label>output jar</label><input id="out" placeholder="/path/to/protected.jar"></div>
</div>
<div class="grid" style="margin-top:6px">
<div class="chk"><input type="checkbox" id="rename"><label for="rename" style="margin:0">rename identifiers</label></div>
<div class="chk"><input type="checkbox" id="decoys"><label for="decoys" style="margin:0">decoy documents</label></div>
<div class="chk"><input type="checkbox" id="zip-tricks"><label for="zip-tricks" style="margin:0">zip tricks</label></div>
<div><label>slop channel</label><select id="slop">
<option value="">auto (profile default)</option><option>on</option><option>off</option></select></div>
</div>
<div class="hint">untouched checkboxes keep the profile default (all on for standard+); tick or untick to override.</div>
</section>
<section><h2>3 · run</h2>
<div class="row"><button id="go">Harden jar</button><span id="st" class="hint">idle</span></div>
</section>
<section><h2>4 · report</h2><pre id="log">— nothing run yet —</pre></section>
</main>
<script>
let T = "__TOKEN__";
async function call(path, body){
  const r = await fetch(path + "?token=" + encodeURIComponent(T),
    body ? {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify(body)} : {});
  const nt = r.headers.get("X-New-Token"); if (nt) T = nt;
  if (!r.ok) throw new Error("HTTP " + r.status);
  return r.json();
}
function opts(){
  const o = {};
  for (const id of ["profile","seed","secret","recipient","owner","site","license","product",
      "store","price","contact","watermark","guardian","slop","flood-classes","flood-kb","slop-kb",
      "unicode","keep","signing-key","license-text"]){
    const v = document.getElementById(id).value.trim(); if (v) o[id] = v;
  }
  for (const id of ["rename","decoys","zip-tricks"])
    if (document.getElementById(id).dataset.touched)
      o[id] = document.getElementById(id).checked ? "on" : "off";
  return o;
}
for (const id of ["rename","decoys","zip-tricks"])
  document.getElementById(id).addEventListener("change", e => e.target.dataset.touched = "1");
const $ = id => document.getElementById(id);
$("scan").onclick = async () => {
  $("st").textContent = "scanning…"; $("st").className = "hint";
  try { const j = await call("/api/scan", {in: $("in").value.trim()});
    $("log").textContent = j.report || j.error || "(empty)";
    if (!j.ok) throw new Error(j.error);
    $("st").textContent = "scan done"; $("st").className = "hint ok";
  } catch(e){ $("st").textContent = "scan failed: " + e; $("st").className = "hint err"; }
};
$("go").onclick = async () => {
  const inp = $("in").value.trim(), out = $("out").value.trim();
  if (!inp || !out) { $("st").textContent = "input and output jar are both required";
                      $("st").className = "hint err"; return; }
  $("go").disabled = true; $("st").textContent = "hardening… (large jars take a while)";
  $("st").className = "hint warn";
  try { const j = await call("/api/pack", {in: inp, out: out, options: opts()});
    $("log").textContent = j.report || j.error || "(empty)";
    if (!j.ok) throw new Error(j.error);
    $("st").textContent = "done → " + out; $("st").className = "hint ok";
  } catch(e){ $("st").textContent = "failed: " + e; $("st").className = "hint err"; }
  finally { $("go").disabled = false; }
};
</script></body></html>
""";
}
