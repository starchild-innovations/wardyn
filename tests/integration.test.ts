/**
 * Integration tests for Secure-Claw.
 *
 * Covers:
 *   - auth: API token header, cookie session, CSRF, login/logout
 *   - UI gating: /ui, /chat, /canvas, /output all require auth
 *   - webhooks: Telegram secret, Discord signature, Slack signature
 *   - health: public vs authenticated payload
 *
 * Run: npx tsx tests/integration.test.ts
 *
 * Fast path: we exercise the handlers via express() in-process with
 * `http.request` against an ephemeral port — no live server state bleeds
 * across tests.
 */

import assert from "assert";
import http from "http";
import os from "os";
import path from "path";
import { mkdtempSync } from "fs";
import { createHmac, generateKeyPairSync, sign as edSign } from "crypto";

// Isolate DB state to a throwaway temp folder so `npm test` never writes to
// the production `data/secureclaw.db`. Must run before any import that opens
// the DB (e.g. dynamic import of rateLimit below).
process.env.DATA_DIR = mkdtempSync(path.join(os.tmpdir(), "wardyn-integration-"));
process.env.NODE_ENV = "test";

import { issueSessionCookie } from "../src/security/auth.js";

let passed = 0;
let failed = 0;
const failures: string[] = [];

function test(name: string, fn: () => Promise<void>) {
  return fn()
    .then(() => { passed++; console.log(`  PASS  ${name}`); })
    .catch((err: any) => { failed++; failures.push(name); console.log(`  FAIL  ${name}: ${err.stack || err.message}`); });
}

function section(name: string) { console.log(`\n--- ${name} ---`); }

interface Resp { status: number; body: any; headers: http.IncomingHttpHeaders; raw: string }

function req(port: number, method: string, pathname: string, opts: { headers?: Record<string, string>; body?: any } = {}): Promise<Resp> {
  return new Promise((resolve, reject) => {
    const data = opts.body === undefined ? undefined : (typeof opts.body === "string" ? opts.body : JSON.stringify(opts.body));
    const r = http.request({
      host: "127.0.0.1",
      port,
      method,
      path: pathname,
      headers: {
        "content-type": "application/json",
        ...(data ? { "content-length": String(Buffer.byteLength(data)) } : {}),
        ...(opts.headers || {}),
      },
    }, (res) => {
      let buf = "";
      res.on("data", c => buf += c);
      res.on("end", () => {
        let parsed: any = buf;
        try { parsed = JSON.parse(buf); } catch {}
        resolve({ status: res.statusCode || 0, body: parsed, headers: res.headers, raw: buf });
      });
    });
    r.on("error", reject);
    if (data) r.write(data);
    r.end();
  });
}

async function run() {
  process.env.NODE_ENV = "test";
  process.env.API_TOKEN = "test-token-integration-1234567890";
  process.env.COOKIE_SECRET = "cookie-secret-integration-1234567890";
  process.env.KEY_PASSPHRASE = "pass";
  process.env.PORT = "0"; // ignored — we'll start our own mini-apps

  // ─────── auth module direct tests ───────
  section("auth module");

  const { resetAuthConfig, getAuthConfig, validateApiToken, requireAuth, requireCsrf, isAuthenticated } =
    await import("../src/security/auth.js");
  resetAuthConfig();
  const cfg = getAuthConfig();
  await test("getAuthConfig reads API_TOKEN", async () => {
    assert.strictEqual(cfg.apiToken, "test-token-integration-1234567890");
  });
  await test("validateApiToken accepts correct token", async () => {
    assert.strictEqual(validateApiToken("test-token-integration-1234567890"), true);
  });
  await test("validateApiToken rejects wrong token", async () => {
    assert.strictEqual(validateApiToken("wrong"), false);
  });
  await test("validateApiToken is constant-time-safe on different lengths", async () => {
    assert.strictEqual(validateApiToken("short"), false);
  });

  // ─────── mini express app with auth middleware ───────
  section("requireAuth + requireCsrf middleware");

  const express = (await import("express")).default;
  const bodyParser = (await import("body-parser")).default;

  const mkApp = () => {
    const app = express();
    app.use(bodyParser.json({ verify: (r: any, _res, buf) => { r.rawBody = buf.toString(); } }));
    app.post("/api/auth/login", (req, res) => {
      if (!validateApiToken(req.body?.token || "")) return res.status(401).json({ ok: false });
      issueSessionCookie(res);
      res.json({ ok: true });
    });
    app.use("/api", requireCsrf);
    app.get("/api/ping", requireAuth, (_q, s) => s.json({ ok: true }));
    app.post("/api/ping", requireAuth, (_q, s) => s.json({ ok: true }));
    return app;
  };

  async function withServer<T>(app: any, fn: (port: number) => Promise<T>): Promise<T> {
    const server = http.createServer(app);
    await new Promise<void>(res => server.listen(0, "127.0.0.1", () => res()));
    const port = (server.address() as any).port;
    try { return await fn(port); }
    finally { await new Promise(res => server.close(() => res(null))); }
  }

  await withServer(mkApp(), async (port) => {
    await test("unauth GET /api/ping -> 401", async () => {
      const r = await req(port, "GET", "/api/ping");
      assert.strictEqual(r.status, 401);
    });

    await test("API token header bypasses auth", async () => {
      const r = await req(port, "GET", "/api/ping", { headers: { "x-api-token": "test-token-integration-1234567890" } });
      assert.strictEqual(r.status, 200);
    });

    await test("API token header bypasses CSRF on POST", async () => {
      const r = await req(port, "POST", "/api/ping", {
        headers: { "x-api-token": "test-token-integration-1234567890" },
        body: {},
      });
      assert.strictEqual(r.status, 200);
    });

    let sessionCookie = "";
    let csrfCookie = "";
    await test("login issues session + csrf cookies", async () => {
      const r = await req(port, "POST", "/api/auth/login", {
        body: { token: "test-token-integration-1234567890" },
      });
      assert.strictEqual(r.status, 200);
      const set = ([] as string[]).concat(r.headers["set-cookie"] as any);
      for (const c of set) {
        if (c.startsWith("wardyn_auth=")) sessionCookie = c.split(";")[0];
        if (c.startsWith("wardyn_csrf=")) csrfCookie = c.split(";")[0].split("=")[1];
      }
      assert.ok(sessionCookie, "no session cookie issued");
      assert.ok(csrfCookie, "no csrf cookie issued");
    });

    await test("login rejects wrong token", async () => {
      const r = await req(port, "POST", "/api/auth/login", { body: { token: "nope" } });
      assert.strictEqual(r.status, 401);
    });

    await test("session cookie auths GET without CSRF", async () => {
      const r = await req(port, "GET", "/api/ping", { headers: { cookie: sessionCookie } });
      assert.strictEqual(r.status, 200);
    });

    await test("session cookie POST without CSRF header -> 403", async () => {
      const r = await req(port, "POST", "/api/ping", {
        headers: { cookie: `${sessionCookie}; wardyn_csrf=${csrfCookie}` },
        body: {},
      });
      assert.strictEqual(r.status, 403);
    });

    await test("session cookie POST with matching CSRF header -> 200", async () => {
      const r = await req(port, "POST", "/api/ping", {
        headers: {
          cookie: `${sessionCookie}; wardyn_csrf=${csrfCookie}`,
          "x-csrf-token": csrfCookie,
        },
        body: {},
      });
      assert.strictEqual(r.status, 200);
    });

    await test("session cookie POST with mismatched CSRF header -> 403", async () => {
      const r = await req(port, "POST", "/api/ping", {
        headers: {
          cookie: `${sessionCookie}; wardyn_csrf=${csrfCookie}`,
          "x-csrf-token": "nope",
        },
        body: {},
      });
      assert.strictEqual(r.status, 403);
    });
  });

  // ─────── webhook verification ───────
  section("webhook verification");

  await test("Slack signature verifies matching request", async () => {
    const { verifySlackSignature } = await import("../src/channels/slack.js");
    const secret = "s3cret";
    const ts = String(Math.floor(Date.now() / 1000));
    const body = JSON.stringify({ hello: "world" });
    const base = `v0:${ts}:${body}`;
    const sig = "v0=" + createHmac("sha256", secret).update(base).digest("hex");
    assert.strictEqual(verifySlackSignature(secret, ts, body, sig), true);
    assert.strictEqual(verifySlackSignature(secret, ts, body, "v0=deadbeef"), false);
  });

  await test("Discord Ed25519 signature verifies", async () => {
    const { verifyDiscordSignature } = await import("../src/channels/discord.js");
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const rawKey = publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
    const ts = String(Math.floor(Date.now() / 1000));
    const body = JSON.stringify({ type: 1 });
    const sig = edSign(null, Buffer.from(ts + body, "utf8"), privateKey).toString("hex");
    assert.strictEqual(verifyDiscordSignature(rawKey, sig, ts, body), true);
    assert.strictEqual(verifyDiscordSignature(rawKey, "00".repeat(64), ts, body), false);
  });

  // ─────── audit sanitize recursion ───────
  section("audit sanitize recursion");

  await test("sanitizeArgs redacts nested secrets", async () => {
    const mod: any = await import("../src/security/auditLog.js");
    // The module does not export sanitizeArgs; assert via audit flow instead.
    // Instead, inspect a synthetic event that goes through logToolExec.
    // We just verify via a direct tool_exec recording with nested secret.
    mod.auditLogger.logToolExec(
      "test-tool",
      { outer: { token: "SECRET", nested: { password: "HIDE" } }, arr: [{ secret: "X" }] },
      "test", "s", 1, true
    );
    const { events } = mod.auditLogger.getRecentEvents(1, 0, "tool_exec");
    const args = events[0]?.toolArgs as any;
    assert.ok(args, "no tool_exec event found");
    assert.strictEqual(args.outer.token, "***", "outer.token should be redacted");
    assert.strictEqual(args.outer.nested.password, "***", "nested.password should be redacted");
    assert.strictEqual(args.arr[0].secret, "***", "arr[0].secret should be redacted");
  });

  // ─────── rate limiter ───────
  section("rate limiter");

  await test("SQLite rate limiter blocks beyond window", async () => {
    const { checkRateLimit } = await import("../src/security/rateLimit.js");
    const key = "rl-test-" + Date.now();
    for (let i = 0; i < 3; i++) assert.strictEqual(checkRateLimit("test", key, 60_000, 3), true);
    assert.strictEqual(checkRateLimit("test", key, 60_000, 3), false);
  });

  // ─────── WebSocket origin check (cookie sessions) ───────
  section("WebSocket origin check");

  await test("cookie WS: own origin stays open; null, file:// and other sites close 4003", async () => {
    const srv = http.createServer();
    await new Promise<void>(r => srv.listen(0, "127.0.0.1", () => r()));
    const port = (srv.address() as any).port;
    process.env.PORT = String(port); // the origin allow-list is built from PORT at import
    const { attachWebSocket } = await import("../src/channels/websocket.js");
    attachWebSocket(srv, [], () => "", process.env.API_TOKEN);
    const { WebSocket } = await import("ws");
    const exp = Date.now() + 60_000;
    const nonce = "integrationnonce";
    const sig = createHmac("sha256", process.env.COOKIE_SECRET!).update(`${exp}.${nonce}`).digest("hex");
    const cookie = `wardyn_auth=${exp}.${nonce}.${sig}`;
    const outcome = (origin: string) => new Promise<string | number>(resolve => {
      const ws = new WebSocket(`ws://127.0.0.1:${port}/ws`, { headers: { cookie }, origin });
      let done = false;
      const timer = setTimeout(() => { if (!done) { done = true; ws.close(); resolve("open"); } }, 800);
      ws.on("close", code => { if (!done) { done = true; clearTimeout(timer); resolve(code); } });
      ws.on("error", () => {});
    });
    try {
      assert.strictEqual(await outcome(`http://127.0.0.1:${port}`), "open");
      for (const o of ["null", "file://", "https://evil.example"]) {
        assert.strictEqual(await outcome(o), 4003, `origin ${o} should be refused`);
      }
    } finally {
      srv.close();
    }
  });

  // ─────── Anthropic thinking settings per model ───────
  section("Anthropic thinking settings");

  await test("current models get adaptive thinking with effort; older ones a fixed budget", async () => {
    const { thinkingFor } = await import("../src/llm/providers/anthropic.js");
    const opus47: any = thinkingFor("claude-opus-4-7", "medium");
    assert.deepStrictEqual(opus47.thinking, { type: "adaptive" });
    assert.strictEqual(opus47.output_config.effort, "medium");
    assert.strictEqual(JSON.stringify(opus47).includes("budget_tokens"), false);
    const sonnet55: any = thinkingFor("claude-sonnet-5-5", "off");
    assert.deepStrictEqual(sonnet55.thinking, { type: "adaptive" });
    assert.strictEqual(sonnet55.output_config.effort, "low");
    assert.strictEqual((thinkingFor("claude-opus-4-6", "xhigh") as any).output_config.effort, "high");
    assert.strictEqual((thinkingFor("claude-opus-5-5", "xhigh") as any).output_config.effort, "xhigh");
    assert.strictEqual((thinkingFor("claude-opus-5-5", "xhigh") as any).max_tokens, 32000);
    const opus45: any = thinkingFor("claude-opus-4-5", "medium");
    assert.deepStrictEqual(opus45.thinking, { type: "enabled", budget_tokens: 2048 });
    assert.strictEqual(opus45.max_tokens, 4096 + 2048);
    assert.strictEqual((thinkingFor("claude-haiku-4-5", "off") as any).thinking, undefined);
  });

  // ─────── sign-in page assets ───────
  section("Sign-in page assets");

  {
    const { readFileSync } = await import("fs");
    const { loginAssets, LOGIN_ASSET_PATHS } = await import("../src/security/loginAssets.js");
    const { authForBrowser } = await import("../src/security/auth.js");
    const { safeStatic } = await import("../src/security/pathGuard.js");
    const publicDir = path.join(process.cwd(), "public");

    const uiApp = express();
    uiApp.use("/ui", loginAssets(publicDir));
    uiApp.use("/ui", authForBrowser, ...safeStatic(publicDir));

    await withServer(uiApp, async (port) => {
      await test("the sign-in page's stylesheet, logo and icon load before sign-in", async () => {
        const css = await req(port, "GET", "/ui/styles.css");
        assert.strictEqual(css.status, 200);
        assert.match(String(css.headers["content-type"]), /^text\/css/);
        for (const asset of ["/ui/assets/logo-full.png", "/ui/assets/favicon.png"]) {
          const r = await req(port, "GET", asset);
          assert.strictEqual(r.status, 200, asset);
          assert.strictEqual(r.headers["content-type"], "image/png", asset);
        }
      });

      await test("everything else under /ui still needs sign-in", async () => {
        for (const gated of ["/ui/hub.html", "/ui/setup.html", "/ui/login.html", "/ui/assets/logo-icon.png",
          "/ui/assets/../hub.html", "/ui/styles.css/../hub.html", "/ui/assets/logo-full.png/..%2f..%2fhub.html", "/ui/"]) {
          const r = await req(port, "GET", gated);
          assert.strictEqual(r.status, 401, gated);
        }
        const post = await req(port, "POST", "/ui/styles.css", { body: {} });
        assert.strictEqual(post.status, 401);
      });
    });

    await test("login.html asks for no /ui file outside the pre-sign-in list", async () => {
      const html = readFileSync(path.join(publicDir, "login.html"), "utf8");
      const asked = [...html.matchAll(/(?:href|src)="\/ui(\/[^"?#]+)"/g)].map(m => m[1]);
      assert.ok(asked.length >= 3, "login.html references its stylesheet, logo and icon");
      for (const p of asked) assert.ok(LOGIN_ASSET_PATHS.includes(p), `${p} is not served before sign-in`);
    });

    await test("the stylesheet loads nothing from another site", async () => {
      const css = readFileSync(path.join(publicDir, "styles.css"), "utf8");
      assert.strictEqual(/@import|url\(\s*['"]?https?:/.test(css), false);
    });
  }

  // ─────── malformed cookies and bodies ───────
  section("malformed cookies and request bodies");
  {
    const { parseCookies } = await import("../src/security/auth.js");
    const { jsonErrorHandler } = await import("../src/security/httpErrors.js");

    await test("a cookie that is not valid percent-encoding is kept as sent, not thrown", async () => {
      const c = parseCookies("theme=100%; wardyn_auth=%; ok=a%20b");
      assert.strictEqual(c.theme, "100%");
      assert.strictEqual(c.wardyn_auth, "%");
      assert.strictEqual(c.ok, "a b");
    });

    const app = express();
    app.use(bodyParser.json({ limit: "1kb" }));
    app.post("/api/auth/login", (req, res) => res.json({ ok: true, got: req.body }));
    app.use("/api", requireCsrf);
    app.get("/api/ping", requireAuth, (_q, s) => s.json({ ok: true }));
    app.get("/boom", () => { throw new Error("secret internal detail"); });
    app.use(jsonErrorHandler);

    await withServer(app, async (port) => {
      await test("a stray % in a cookie gets a plain 401, not a 500 page", async () => {
        for (const cookie of ["wardyn_auth=%", "theme=100%"]) {
          const r = await req(port, "GET", "/api/ping", { headers: { cookie } });
          assert.strictEqual(r.status, 401, cookie);
          assert.deepStrictEqual(r.body, { ok: false, error: "unauthorized" });
        }
      });

      await test("malformed JSON gets a JSON 400, not an HTML error page", async () => {
        const r = await req(port, "POST", "/api/auth/login", { body: "{bad" });
        assert.strictEqual(r.status, 400);
        assert.match(String(r.headers["content-type"]), /^application\/json/);
        assert.strictEqual(r.body.ok, false);
        assert.strictEqual(/<html|SyntaxError|at /i.test(r.raw), false);
      });

      await test("a body over the size limit gets a JSON 413", async () => {
        const r = await req(port, "POST", "/api/auth/login", { body: { pad: "x".repeat(5000) } });
        assert.strictEqual(r.status, 413);
        assert.strictEqual(r.body.ok, false);
      });

      await test("an uncaught route error gets a JSON 500 with no internals", async () => {
        const quiet = console.error;
        console.error = () => {};
        try {
          const r = await req(port, "GET", "/boom");
          assert.strictEqual(r.status, 500);
          assert.strictEqual(r.body.ok, false);
          assert.strictEqual(/secret internal detail|at /.test(r.raw), false);
        } finally {
          console.error = quiet;
        }
      });
    });
  }

  // ─────── WebSocket: nothing a client sends may stop the server ───────
  section("WebSocket frames and cookies");
  {
    const { readFrame, attachWebSocket } = await import("../src/channels/websocket.js");
    const { WebSocket } = await import("ws");

    await test("readFrame turns any bad frame into an error, never a throw", async () => {
      for (const bad of ["null", "[]", "7", "\"hi\"", "{bad", "{}", JSON.stringify({ type: "message" }),
        JSON.stringify({ type: "message", text: 5 })]) {
        const r = readFrame(bad);
        assert.ok(r.error && !r.frame, bad);
      }
      assert.match(readFrame(JSON.stringify({ type: "message", text: "hi", attachmentIds: "abc" })).error!, /attachmentIds/);
      assert.match(readFrame(JSON.stringify({ type: "message", text: "hi", attachmentIds: [1] })).error!, /attachmentIds/);
      assert.match(readFrame(JSON.stringify({ type: "message", text: "hi", sessionId: { a: 1 } })).error!, /sessionId/);
      const good = readFrame(JSON.stringify({ type: "message", text: "hi", sessionId: "s1", attachmentIds: ["a"] }));
      assert.deepStrictEqual(good.frame, { type: "message", text: "hi", sessionId: "s1", attachmentIds: ["a"] });
      assert.deepStrictEqual(readFrame(JSON.stringify({ type: "new_session" })).frame, { type: "new_session" });
    });

    const TOKEN = "test-token-integration-1234567890";
    const server = http.createServer();
    attachWebSocket(server, [], () => "", TOKEN);
    await new Promise<void>(res => server.listen(0, "127.0.0.1", () => res()));
    const port = (server.address() as any).port;

    const connect = (headers: Record<string, string>, frames: string[]) =>
      new Promise<{ closed?: number; got: any[] }>((resolve) => {
        const got: any[] = [];
        const ws = new WebSocket(`ws://127.0.0.1:${port}/ws`, ["wardyn"], { headers });
        const finish = (closed?: number) => { try { ws.terminate(); } catch {} resolve({ closed, got }); };
        ws.on("open", () => { for (const f of frames) ws.send(f); });
        ws.on("message", (m) => {
          got.push(JSON.parse(m.toString()));
          if (got.length === 1 + frames.length) finish();
        });
        ws.on("close", (code) => finish(code));
        ws.on("error", () => finish(-1));
        setTimeout(() => finish(), 3000);
      });

    try {
      await test("a connection with a stray % cookie is refused, and the server keeps running", async () => {
        const r = await connect({ cookie: "theme=100%" }, []);
        assert.strictEqual(r.closed, 4001);
        const again = await connect({ "x-api-token": TOKEN }, []);
        assert.strictEqual(again.got[0]?.type, "connected");
      });

      await test("frames of the wrong shape get error frames back", async () => {
        const r = await connect({ "x-api-token": TOKEN }, [
          "null",
          JSON.stringify({ type: "message", text: "hi", attachmentIds: "abc" }),
        ]);
        assert.deepStrictEqual(r.got.map(g => g.type), ["connected", "error", "error"]);
        assert.match(r.got[2].error, /attachmentIds/);
        const again = await connect({ "x-api-token": TOKEN }, []);
        assert.strictEqual(again.got[0]?.type, "connected");
      });
    } finally {
      await new Promise(res => server.close(() => res(null)));
    }
  }

  // ─────── hub imports go through the approval queue by a plain name only ───────
  section("hub import names");
  {
    const fsMod = await import("fs");
    const { paths } = await import("../src/paths.js");
    const { queueImportForApproval } = await import("../src/hub/hubManager.js");
    const { rejectSkill, approveSkill, getApproval } = await import("../src/security/approvalQueue.js");
    const { getDb } = await import("../src/db.js");
    const pendingRoot = paths.skillsPending();
    const pkg = (name: unknown) => ({
      formatVersion: 1, name, language: "typescript", description: "t",
      code: "export async function execute() { return 'x'; }", parameters: {},
    });

    await test("a package name with a path in it is refused and nothing is written", async () => {
      const outside = path.join(pendingRoot, "..", "r67_outside");
      for (const name of ["../r67_outside", "..", ".", "a/b", "a\\b", "C:\\x", "Has-Caps", "", null, 42,
        "x".repeat(51)]) {
        const r = await queueImportForApproval(pkg(name));
        assert.strictEqual(r.status, 400, String(name));
        assert.strictEqual(r.body.ok, false, String(name));
      }
      assert.strictEqual(fsMod.existsSync(outside), false);
      assert.strictEqual(fsMod.existsSync(pendingRoot) ? fsMod.readdirSync(pendingRoot).length : 0, 0);
    });

    await test("a package named after a protected built-in skill is refused", async () => {
      const r = await queueImportForApproval(pkg("exec_skill"));
      assert.strictEqual(r.status, 400);
      assert.match(String(r.body.error), /protected/);
    });

    await test("a plain name is queued under skills_pending and can be rejected", async () => {
      const r = await queueImportForApproval(pkg("r67_plain_skill"));
      assert.strictEqual(r.status, 200);
      assert.strictEqual(r.body.requiresApproval, true);
      const dir = path.join(pendingRoot, "r67_plain_skill");
      assert.ok(fsMod.existsSync(path.join(dir, "index.ts")));
      assert.strictEqual(rejectSkill(String(r.body.approvalId)).ok, true);
      assert.strictEqual(fsMod.existsSync(dir), false);
    });

    await test("rejecting or approving an old request with a path in its name touches no folder", async () => {
      const victim = path.join(pendingRoot, "..", "r67_victim");
      fsMod.mkdirSync(victim, { recursive: true });
      fsMod.writeFileSync(path.join(victim, "keep.txt"), "keep");
      const insert = (id: string) => getDb().prepare(
        `INSERT INTO approvals (id, type, skill_name, language, description, code, skill_md, parameters, requested_at, status)
         VALUES (?, 'import', '../r67_victim', 'typescript', 'd', 'c', 'm', '{}', ?, 'pending')`
      ).run(id, Date.now());
      insert("r67-legacy-1");
      insert("r67-legacy-2");
      assert.strictEqual(approveSkill("r67-legacy-1").ok, false);
      assert.strictEqual(rejectSkill("r67-legacy-2").ok, true);
      assert.strictEqual(getApproval("r67-legacy-2")!.status, "rejected");
      assert.ok(fsMod.existsSync(path.join(victim, "keep.txt")), "the folder outside skills_pending is still there");
      rejectSkill("r67-legacy-1");
    });
  }

  // ─────── reminders and cron jobs set in chat ───────
  section("reminders and cron jobs");
  {
    const fsMod = await import("fs");
    const { getDb } = await import("../src/db.js");
    const { runScheduledChecks, startHeartbeat } = await import("../src/orchestrator/heartbeat.js");
    const hl = await import("../skills/hyperliquid_skill/index.js");
    // Both skills keep their file under the folder they are started from.
    const home = process.cwd();
    const tmp = mkdtempSync(path.join(os.tmpdir(), "wardyn-sched-"));
    process.chdir(tmp);
    const cron = await import("../skills/cron_skill/index.js");
    const reminder = await import("../skills/reminder_skill/index.js");
    process.chdir(home);
    const cronFile = path.join(tmp, "config", "cron_jobs.json");
    const MIN = 60_000;
    const runs = () => (getDb().prepare("SELECT * FROM heartbeat_triage ORDER BY id").all() as any[]);
    const clear = () => getDb().prepare("DELETE FROM heartbeat_triage").run();

    await test("a due reminder is recorded once, and the reply says where it appears", async () => {
      const set = JSON.parse(await reminder.execute({ action: "set", message: "tea", dueIn: "1m" }));
      assert.match(set.whereItAppears, /Recent Runs/);
      assert.match(set.whereItAppears, /not sent to this chat/);
      const check = (at: number) => runScheduledChecks([], () => "", { takeDueReminders: () => reminder.takeDueReminders(at) });
      await check(Date.now());
      assert.strictEqual(runs().length, 0);
      await check(Date.now() + 2 * MIN);
      await check(Date.now() + 3 * MIN);
      assert.deepStrictEqual(runs().map(r => [r.job, r.reason]), [["reminder", "tea"]]);
      assert.strictEqual(JSON.parse(await reminder.execute({ action: "list" })).count, 0);
    });

    await test("a reminder is set for the time that was asked, or not at all", async () => {
      const DAY = 24 * 60 * MIN;
      for (const [text, ms] of [
        ["30m", 30 * MIN], ["2h", 120 * MIN], ["1d", DAY], ["3h30m", 210 * MIN], ["90s", 1.5 * MIN], ["10", 10 * MIN],
        ["1 week", 7 * DAY], ["2 weeks", 14 * DAY], ["2w", 14 * DAY], ["1.5h", 90 * MIN], ["0.5 hours", 30 * MIN],
        ["an hour", 60 * MIN], ["in 5 minutes", 5 * MIN], ["5 minutes from now", 5 * MIN],
        ["1 hour and 30 minutes", 90 * MIN], ["1 day, 2 hours", DAY + 120 * MIN], ["a week and a day", 8 * DAY],
      ] as const) assert.strictEqual(reminder.parseDuration(text), ms, text);
      const count = async () => JSON.parse(await reminder.execute({ action: "list" })).count;
      const before = await count();
      for (const text of ["1 month", "1h30", "-5m", "tomorrow", "1 week and", "2 fortnights", "5ms", "1,5h", "0m", "99999999999d", "half an hour"]) {
        const r = JSON.parse(await reminder.execute({ action: "set", message: "x", dueIn: text }));
        assert.strictEqual(r.status, "error", text);
        assert.match(r.error, /no reminder was set/);
      }
      assert.strictEqual(await count(), before);
    });

    await test("a cron job with a day of the month and a weekday runs on either; weekday 7 is Sunday", async () => {
      const next = async (schedule: string) => {
        const r = JSON.parse(await cron.execute({ action: "create", name: "days", schedule, timezone: "UTC", message: "x" }));
        if (r.status !== "ok") return r.error;
        await cron.execute({ action: "delete", id: r.job.id });
        return new Date(r.job.nextRun);
      };
      const soon = 7 * 24 * 60 * MIN + MIN;
      // Every weekday is one of these two, so the date the test runs on does not matter.
      for (const [schedule, dow] of [["0 9 1 * 1", 1], ["0 9 1 * 7", 0], ["0 9 1 * 0", 0]] as const) {
        const d = await next(schedule) as Date;
        assert.ok(d.getUTCDay() === dow || d.getUTCDate() === 1, `${schedule}: ${d}`);
        assert.ok(d.getTime() - Date.now() <= soon, `${schedule} waits for a day that is both: ${d.toISOString()}`);
      }
      assert.strictEqual((await next("0 9 * * 7") as Date).getUTCDay(), 0);
      assert.strictEqual((await next("0 9 * * 1") as Date).getUTCDay(), 1, "a weekday alone is still only that weekday");
      assert.strictEqual((await next("0 9 1 * *") as Date).getUTCDate(), 1, "a date alone is still only that date");
      assert.strictEqual((await next("0 9 1 * */1") as Date).getUTCDate(), 1, "a starred weekday does not count as given");
      assert.ok([5, 6, 0].includes((await next("0 9 * * 5-7") as Date).getUTCDay()));
      assert.match(String(await next("0 9 * * 8")), /out of bounds/);
    });

    await test("when the clocks go back, a job for a fixed hour runs once and an hourly job keeps its pace", async () => {
      const at = async (schedule: string, timezone: string, nextRun: string, times: string[]) => {
        fsMod.mkdirSync(path.dirname(cronFile), { recursive: true });
        fsMod.writeFileSync(cronFile, JSON.stringify({ jobs: [{ id: "a", name: "dst", schedule, timezone, taskType: "message", message: "x", active: true, createdAt: nextRun, lastRun: null, nextRun, runCount: 0 }] }));
        const ran: string[] = [];
        for (const t of times) if ((await cron.checkDueJobs(Date.parse(t))).length) ran.push(t);
        return { ran, next: JSON.parse(fsMod.readFileSync(cronFile, "utf8")).jobs[0].nextRun };
      };
      // New York, 7 November 2027: 1:00 to 2:00 happens twice, from 05:00 and from 06:00 UTC.
      const ny = "America/New_York";
      const night = ["2027-11-07T05:00:10Z", "2027-11-07T05:30:10Z", "2027-11-07T06:00:10Z", "2027-11-07T06:30:10Z", "2027-11-07T07:00:10Z"];
      const once = await at("30 1 * * *", ny, "2027-11-07T05:30:00.000Z", night);
      assert.deepStrictEqual(once, { ran: [night[1]], next: "2027-11-08T06:30:00.000Z" });
      const twoMinutes = await at("0,30 1 * * *", ny, "2027-11-07T05:00:00.000Z", night);
      assert.deepStrictEqual(twoMinutes, { ran: night.slice(0, 2), next: "2027-11-08T06:00:00.000Z" });
      assert.strictEqual((await at("30 * * * *", ny, "2027-11-07T05:30:00.000Z", night)).ran.length, 2, "every hour stays every hour");
      // A half-hour change (Lord Howe Island, 4 April 2027: 1:30 to 2:00 happens twice).
      const howe = await at("45 1 * * *", "Australia/Lord_Howe", "2027-04-03T14:45:00.000Z", ["2027-04-03T14:45:10Z", "2027-04-03T15:15:10Z"]);
      assert.deepStrictEqual(howe, { ran: ["2027-04-03T14:45:10Z"], next: "2027-04-04T15:15:00.000Z" });
      // An ordinary night, and the night the clocks go forward.
      assert.strictEqual((await at("30 1 * * *", ny, "2027-06-01T05:30:00.000Z", ["2027-06-01T05:30:10Z"])).next, "2027-06-02T05:30:00.000Z");
      assert.strictEqual((await at("30 1 * * *", ny, "2027-03-13T06:30:00.000Z", ["2027-03-13T06:30:10Z"])).next, "2027-03-14T06:30:00.000Z");
      fsMod.rmSync(cronFile);
    });

    await test("the risk calculator reads long, short, buy and sell in any letter case, or refuses", async () => {
      const risk = await import("../skills/risk_calculator_skill/index.js");
      const calc = async (args: any) => JSON.parse(await risk.execute({ entryPrice: 100, ...args }));
      const liq = async (side: unknown) => calc({ action: "liquidation", leverage: 10, side });
      const long = (await liq("long")).liquidationPrice, short = (await liq("short")).liquidationPrice;
      assert.ok(long < 100 && short > 100);
      for (const side of ["LONG", "Long", "buy", "BUY", undefined, ""]) assert.strictEqual((await liq(side)).liquidationPrice, long, String(side));
      for (const side of ["SHORT", "sell", " Sell "]) assert.strictEqual((await liq(side)).liquidationPrice, short, side);
      for (const side of ["up", 1, true]) assert.match((await liq(side)).error, /side must be/, String(side));
      // A stop above the entry of a long is refused however the side is written.
      for (const side of ["LONG", "buy"]) {
        assert.match((await calc({ action: "risk_reward", side, stopLoss: 110, takeProfit: 90 })).error, /For long: stopLoss must be below/, side);
      }
    });

    await test("a cron job for a skill that is not installed is refused; a new skill is known at once", async () => {
      const dir = path.join(tmp, "dist", "skills");
      fsMod.mkdirSync(path.join(dir, "real_skill"), { recursive: true });
      process.chdir(tmp);
      try {
        const make = async (skillName: string) => JSON.parse(await cron.execute({
          action: "create", name: skillName, schedule: "@daily", taskType: "skill_call", skillName }));
        assert.match((await make("no_such_skill")).error, /Unknown skill: "no_such_skill"/);
        const made = await make("real_skill");
        assert.strictEqual(made.status, "ok");
        assert.strictEqual((await make("later_skill")).status, "error");
        fsMod.mkdirSync(path.join(dir, "later_skill"));
        const later = await make("later_skill");
        assert.strictEqual(later.status, "ok");
        for (const m of [made, later]) await cron.execute({ action: "delete", id: m.job.id });
      } finally { process.chdir(home); }
      // A job saved earlier, whose skill is gone: the run says so and asks no model.
      clear();
      await runScheduledChecks([], () => { throw new Error("the model was asked"); }, {
        checkDueJobs: async () => [{ id: "t", name: "old", taskType: "skill_call", skillName: "no_such_skill" }] as any,
      });
      assert.match(runs()[0].error, /"no_such_skill" is not installed/);
      clear();
    });

    await test("a pile of old reminders makes one entry that lists them all", async () => {
      clear();
      for (let i = 0; i < 30; i++) await reminder.execute({ action: "set", message: `old ${i}`, dueIn: "1m" });
      await runScheduledChecks([], () => "", { takeDueReminders: () => reminder.takeDueReminders(Date.now() + 30 * 24 * 60 * MIN) });
      assert.strictEqual(runs().length, 1);
      assert.match(runs()[0].result, /old 0 [\s\S]*old 29 /);
    });

    await test("reminders set at the same moment as a check are all kept", async () => {
      await Promise.all([1, 2, 3, 4, 5].flatMap(i => [
        reminder.execute({ action: "set", message: `m${i}`, dueIn: "1h" }), reminder.takeDueReminders(),
      ]));
      assert.strictEqual(JSON.parse(await reminder.execute({ action: "list" })).count, 5);
    });

    await test("a cron message runs when due; a run missed by hours is skipped, not caught up", async () => {
      clear();
      const made = JSON.parse(await cron.execute({ action: "create", name: "ping", schedule: "0 * * * *", message: "hi" }));
      assert.match(made.whereItAppears, /not sent to this chat/);
      const due = new Date(made.job.nextRun).getTime();
      const check = (at: number) => runScheduledChecks([], () => "", { checkDueJobs: () => cron.checkDueJobs(at) });
      await check(due + MIN);
      assert.deepStrictEqual(runs().map(r => [r.job, r.result]), [["cron: ping", "hi"]]);
      await check(due + 9 * 60 * MIN);
      assert.strictEqual(runs().length, 1, "the missed run did not happen");
      const job = JSON.parse(fsMod.readFileSync(cronFile, "utf8")).jobs[0];
      assert.strictEqual(job.runCount, 1);
      assert.ok(job.lastMissed);
      assert.ok(new Date(job.nextRun).getTime() > due + 9 * 60 * MIN, "and the next run is in the future");
    });

    await test("a scheduled job cannot trade unless it is allowed to, and its failure does not stop the next job", async () => {
      clear();
      const { stubExchange } = await import("./hyperliquidStub.js");
      const exchange = stubExchange();
      exchange.reply = { status: "ok", response: { type: "order", data: { statuses: [{ filled: { oid: 1, totalSz: "1.0", avgPx: "100000.0" } }] } } };
      const { sent } = exchange;
      hl.__setSdkForTests(exchange.sdk, "0xstub");
      // A stand-in model that runs exactly the tool call it is asked for.
      const llm = http.createServer((q, r) => {
        let b = ""; q.on("data", d => b += d); q.on("end", () => {
          const last = JSON.parse(b).messages.at(-1);
          const ask = String(last.content).match(/^Run the (\S+) skill with these arguments: (.*)$/);
          const message = last.role === "user" && ask
            ? { role: "assistant", content: null, tool_calls: [{ id: "c1", type: "function", function: { name: ask[1], arguments: ask[2] } }] }
            : { role: "assistant", content: `tool said: ${last.content}` };
          r.setHeader("content-type", "application/json"); r.end(JSON.stringify({ choices: [{ message }] }));
        });
      });
      await new Promise<void>(ok => llm.listen(0, "127.0.0.1", () => ok()));
      const saved = { ...process.env };
      Object.assign(process.env, { LLM_PROVIDER: "ollama", LLM_FALLBACK_ORDER: "ollama", OLLAMA_URL: `http://127.0.0.1:${(llm.address() as any).port}` });
      delete process.env.HYPERLIQUID_ALLOW_AUTONOMOUS; delete process.env.HYPERLIQUID_CONFIRM_TRADES;
      const skills: any[] = [{ name: "hyperliquid_skill", description: "trade", path: "", execute: hl.execute }];
      const order = { action: "place_order", symbol: "BTC", side: "buy", size: 1, order_type: "market" };
      const jobs = async () => [
        { id: "t1", name: "trade", taskType: "skill_call", skillName: "hyperliquid_skill", skillArgs: order },
        { id: "t2", name: "after", taskType: "message", message: "still here" },
      ];
      const quiet = console.error;
      try {
        await runScheduledChecks(skills, () => "ollama-local", { checkDueJobs: jobs });
        assert.strictEqual(sent.length, 0, "nothing was sent to the exchange");
        assert.match(runs()[0].result, /autonomous trading is disabled/);

        process.env.HYPERLIQUID_ALLOW_AUTONOMOUS = "true";
        await runScheduledChecks(skills, () => "ollama-local", { checkDueJobs: jobs });
        assert.strictEqual(sent.length, 1, "the setting lets it trade");

        clear();
        console.error = () => {};
        await runScheduledChecks(skills, () => { throw new Error("no key"); }, { checkDueJobs: jobs });
        assert.deepStrictEqual(runs().map(r => [r.job, r.error, r.result]), [["cron: trade", "no key", null], ["cron: after", null, "still here"]]);
      } finally {
        console.error = quiet;
        for (const k of Object.keys(process.env)) if (!(k in saved)) delete process.env[k];
        Object.assign(process.env, saved);
        await new Promise(ok => llm.close(() => ok(null)));
      }
    });

    await test("the server starts the minute check with no heartbeat job enabled", async () => {
      const gateway = fsMod.readFileSync(path.join(home, "src", "Gateway.ts"), "utf8");
      assert.match(gateway, /^const heartbeatCtrl: HeartbeatController = startHeartbeat\(/m);
      const real = globalThis.setInterval;
      const periods: unknown[] = [];
      (globalThis as any).setInterval = (_fn: unknown, ms: unknown) => { periods.push(ms); return { unref() {} }; };
      try { startHeartbeat([], [], () => "").shutdown(); } finally { globalThis.setInterval = real; }
      assert.deepStrictEqual(periods, [60_000]);
    });

    await test("a heartbeat job set to run after more than 24.8 days waits that long", async () => {
      const { repeatEvery } = await import("../src/orchestrator/heartbeat.js");
      const HOUR = 60 * MIN;
      const real = { setTimeout: globalThis.setTimeout, setInterval: globalThis.setInterval, clearTimeout: globalThis.clearTimeout };
      // A clock that jumps from timer to timer.
      let now = 0;
      let waiting: { at: number; fn: () => void } | null = null;
      const g = globalThis as any;
      g.setTimeout = (fn: () => void, ms: number) => { assert.ok(ms <= 2 ** 31 - 1, `timer of ${ms} ms`); waiting = { at: now + ms, fn }; return { unref() {} }; };
      g.setInterval = () => { throw new Error("an interval cannot be this long"); };
      g.clearTimeout = () => { waiting = null; };
      const tick = () => { const t = waiting!; waiting = null; now = t.at; t.fn(); };
      const ran: number[] = [];
      try {
        const stop = repeatEvery(720 * HOUR, () => ran.push(now / HOUR));
        while (now < 2160 * HOUR) tick();
        assert.deepStrictEqual(ran, [720, 1440, 2160]);
        stop();
        assert.strictEqual(waiting, null, "nothing is left waiting once it is stopped");
      } finally { Object.assign(g, real); }
      // And with real timers, a job saved by an earlier version does not run at once.
      let asked = 0;
      const saved = { name: "monthly", cron: "every 720h", prompt: "x", mode: "smart" as const };
      const ctrl = startHeartbeat([saved], [], () => { asked++; throw new Error("asked"); });
      try { await new Promise(ok => setTimeout(ok, 100)); } finally { ctrl.shutdown(); }
      assert.strictEqual(asked, 0);
    });

    await test("Trigger Now returns the reply or the reason, and the check counts towards the hourly limit", async () => {
      const store = await import("../src/orchestrator/heartbeatStore.js");
      const { createSession, saveSession } = await import("../src/orchestrator/sessionStore.js");
      const calls: any[] = [];
      let triage: any = { act: false, reason: "all quiet", prompt: null };
      const llm = http.createServer((q, r) => {
        let b = ""; q.on("data", d => b += d); q.on("end", () => {
          const body = JSON.parse(b); calls.push(body);
          const content = /heartbeat triage system/.test(body.messages[0].content) ? JSON.stringify(triage) : "the report";
          r.setHeader("content-type", "application/json"); r.end(JSON.stringify({ choices: [{ message: { role: "assistant", content } }] }));
        });
      });
      await new Promise<void>(ok => llm.listen(0, "127.0.0.1", () => ok()));
      const saved = { ...process.env };
      Object.assign(process.env, { LLM_PROVIDER: "ollama", LLM_FALLBACK_ORDER: "ollama", OLLAMA_URL: `http://127.0.0.1:${(llm.address() as any).port}` });
      const ctrl = startHeartbeat([], [], () => "ollama-local");
      const used = () => (getDb().prepare("SELECT COUNT(*) n FROM quota_events WHERE user_id = 'system' AND kind = 'llm'").get() as any).n;
      try {
        store.createJob({ name: "r86-fixed", cron: "every 24h", prompt: "report", enabled: false });
        store.createJob({ name: "r86-smart", cron: "every 24h", prompt: "watch", mode: "smart", enabled: false });
        assert.strictEqual((await ctrl.triggerJob("r86-fixed")).final, "the report");

        // The look before deciding sees the chats, which are kept in the database.
        const chat = createSession("r86-chat", "me");
        chat.messages.push({ role: "user", content: "where is my r86 invoice?", ts: Date.now() });
        saveSession(chat);
        let before = used(); calls.length = 0;
        const quiet = await ctrl.triggerJob("r86-smart");
        assert.deepStrictEqual([quiet.skipped, quiet.reason], [true, "all quiet"]);
        assert.match(calls[0].messages[1].content, /r86-chat[\s\S]*where is my r86 invoice\?/);
        // Not the runs of scheduled jobs, such as the one just above: a job must not set itself off.
        assert.doesNotMatch(calls[0].messages[1].content, /heartbeat-r86-fixed/);
        assert.strictEqual(used(), before + 1);
        triage = { act: true, reason: "a question is open", prompt: "answer it" };
        before = used();
        assert.strictEqual((await ctrl.triggerJob("r86-smart")).final, "the report");
        assert.strictEqual(used(), before + 2);
        const gateway = fsMod.readFileSync(path.join(home, "src", "Gateway.ts"), "utf8");
        assert.match(gateway, /result\?\.skipped \? `Nothing was done: \$\{result\.reason\}`/);

        // The limit is used up: no model call, and Recent Runs says why.
        const fill = getDb().prepare("INSERT INTO quota_events (user_id, kind, ts) VALUES ('system', 'llm', ?)");
        for (let i = 0; i < 100; i++) fill.run(Date.now());
        calls.length = 0;
        await assert.rejects(ctrl.triggerJob("r86-smart"), /hourly limit on model calls/);
        assert.strictEqual(calls.length, 0);
        assert.match(runs().at(-1).error, /hourly limit on model calls/);
      } finally {
        ctrl.shutdown();
        getDb().prepare("DELETE FROM quota_events WHERE user_id = 'system'").run();
        getDb().prepare("DELETE FROM sessions WHERE id = 'r86-chat'").run();
        store.deleteJob("r86-fixed"); store.deleteJob("r86-smart");
        for (const k of Object.keys(process.env)) if (!(k in saved)) delete process.env[k];
        Object.assign(process.env, saved);
        await new Promise(ok => llm.close(() => ok(null)));
      }
    });

    await test("the example jobs can be scheduled, and one deleted on the page is not added again", async () => {
      const store = await import("../src/orchestrator/heartbeatStore.js");
      const { scheduleError } = await import("../src/orchestrator/heartbeat.js");
      const { paths } = await import("../src/paths.js");
      const example = fsMod.readFileSync(path.join(home, "config", "heartbeat.example.json"), "utf8");
      for (const j of JSON.parse(example)) {
        assert.strictEqual(scheduleError(j.cron), null, j.name);
        assert.strictEqual(j.enabled, false, j.name);
        // The file skill cannot open logs/, so no job may be told to read it.
        assert.doesNotMatch(j.prompt, /logs\//, j.name);
      }
      const file = paths.config("heartbeat.json");
      assert.ok(path.resolve(file).startsWith(path.resolve(process.env.DATA_DIR!)), "this test writes only in its own data folder");
      const old = fsMod.existsSync(file) ? fsMod.readFileSync(file) : null;
      const list = (jobs: unknown) => { fsMod.mkdirSync(path.dirname(file), { recursive: true }); fsMod.writeFileSync(file, JSON.stringify(jobs)); return store.seedFromJson(); };
      const job = (name: string, prompt = "p") => ({ name, cron: "every 1h", prompt, enabled: false });
      try {
        assert.strictEqual(list([job("r86-a"), job("r86-b")]), 2);
        store.updateJob("r86-a", { prompt: "mine" });
        assert.strictEqual(store.deleteJob("r86-b"), true);
        assert.strictEqual(store.deleteJob("r86-b"), false);
        assert.strictEqual(list([job("r86-a", "changed"), job("r86-b"), job("r86-c")]), 1, "only the new one");
        assert.strictEqual(store.getJob("r86-a")!.prompt, "mine");
        assert.strictEqual(store.getJob("r86-b"), null);
        // Made again on the page, it is an ordinary job.
        store.createJob(job("r86-b", "again"));
        assert.strictEqual(list([job("r86-b")]), 0);
        assert.strictEqual(store.getJob("r86-b")!.prompt, "again");
        const warn = console.warn;
        const said: string[] = [];
        console.warn = (m: string) => { said.push(m); };
        try { assert.strictEqual(list({ jobs: [] }), 0); } finally { console.warn = warn; }
        assert.match(said[0], /heartbeat\.json was not read/);
      } finally {
        for (const n of ["r86-a", "r86-b", "r86-c"]) store.deleteJob(n);
        getDb().prepare("DELETE FROM heartbeat_deleted WHERE name LIKE 'r86-%'").run();
        if (old) fsMod.writeFileSync(file, old); else fsMod.rmSync(file, { force: true });
      }
    });

    await test("a job schedule the scheduler cannot read is refused when the job is saved", async () => {
      const { scheduleError } = await import("../src/orchestrator/heartbeat.js");
      for (const ok of ["every 30m", "every 1h", "EVERY 45 s"]) assert.strictEqual(scheduleError(ok), null, ok);
      for (const bad of ["0 9 * * *", "not a cron", "every 0m", "every 5m ", "every 99999999999999999h", "", 30, null]) {
        assert.match(String(scheduleError(bad)), /cron/i, JSON.stringify(bad));
      }
      // Both the create and the edit route check it before saving.
      const gateway = fsMod.readFileSync(path.join(home, "src", "Gateway.ts"), "utf8");
      const route = (verb: string, p: string) => gateway.slice(gateway.indexOf(`app.${verb}("${p}"`)).split("\napp.")[0];
      assert.match(route("post", "/api/heartbeat/jobs"), /scheduleError\(cron\)[\s\S]*createJob\(/);
      assert.match(route("put", "/api/heartbeat/jobs/:name"), /scheduleError\(cron\)[\s\S]*updateJob\(/);
    });
    fsMod.rmSync(tmp, { recursive: true, force: true });
  }

  // ─────── sign-in page: where it goes afterwards ───────
  section("sign-in redirect target");
  {
    const fsMod = await import("fs");
    const html = fsMod.readFileSync(path.join(process.cwd(), "public", "login.html"), "utf8");
    const m = html.match(/function safeNext\(raw, origin\) \{[\s\S]*?\n    \}\r?\n/);

    await test("after sign-in the page only goes to a path on the same site", async () => {
      assert.ok(m, "login.html defines safeNext");
      const safeNext = new Function(`${m![0]}; return safeNext;`)() as (raw: unknown, origin: string) => string;
      const origin = "http://127.0.0.1:3000";
      assert.strictEqual(safeNext("/ui/setup.html?x=1#y", origin), "/ui/setup.html?x=1#y");
      assert.strictEqual(safeNext("/chat", origin), "/chat");
      for (const bad of [null, "", "javascript:alert(1)", "http://evil.example/", "//evil.example/", "/\\evil.example/",
        "/\t/evil.example/", "\\\\evil.example", "ui/hub.html", "data:text/html,x"]) {
        assert.strictEqual(safeNext(bad, origin), "/ui/hub.html", String(bad));
      }
      assert.ok(/location\.href = next;/.test(html) && /const next = params\.has\("next"\) \? safeNext\(.*\) : "\/";/.test(html), "the page uses safeNext for its redirect");
    });
  }

  // ─────── summary ───────
  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) {
    console.log("FAILURES:\n" + failures.map(f => "  - " + f).join("\n"));
    process.exit(1);
  }
  process.exit(0);
}

run().catch(err => { console.error(err); process.exit(1); });
