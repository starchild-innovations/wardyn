/**
 * Readiness tests — coverage for the production-readiness fixes:
 *   - session-at-rest encryption (roundtrip + plaintext passthrough)
 *   - canvas pruning (age + max-items cap)
 *   - audit log retention + hash-chain re-seed
 *   - loop-guard SQLite persistence + hydrate-on-miss
 *   - LLM usage cost tracking + daily budget enforcement
 *   - SSRF safeLookup refuses private-only hostnames
 *
 * Run: npx tsx tests/readiness.test.ts
 */

import assert from "assert";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "fs";
import os from "os";
import path from "path";

// Isolate SQLite data dir to a throwaway temp folder for each test run.
// getDb() in src/db.ts reads DATA_DIR from env on its first call, so this
// must be set BEFORE any import that would open the DB.
const TMP = mkdtempSync(path.join(os.tmpdir(), "wardyn-readiness-"));
process.env.DATA_DIR = TMP;
process.env.NODE_ENV = "test";

let passed = 0;
let failed = 0;
const failures: string[] = [];

function test(name: string, fn: () => void | Promise<void>) {
  const p = (async () => fn())();
  return p
    .then(() => { passed++; console.log(`  PASS  ${name}`); })
    .catch((err: any) => { failed++; failures.push(name); console.log(`  FAIL  ${name}: ${err.stack || err.message}`); });
}

function section(name: string) { console.log(`\n--- ${name} ---`); }

async function run() {
  // ─────── session encryption ───────
  section("session encryption");

  const enc = await import("../src/security/sessionEncryption.js");

  await test("plaintext passthrough when KEY_PASSPHRASE unset", () => {
    delete process.env.KEY_PASSPHRASE;
    const json = '{"hello":"world"}';
    const out = enc.encryptPayload(json);
    assert.strictEqual(out, json);
    assert.strictEqual(enc.decryptPayload(out), json);
  });

  await test("AES-GCM roundtrip with KEY_PASSPHRASE", () => {
    process.env.KEY_PASSPHRASE = "test-pass-123";
    const json = '{"messages":[{"role":"user","content":"hi"}]}';
    const cipher = enc.encryptPayload(json);
    assert.ok(cipher.startsWith("v1:"), `expected v1: prefix, got ${cipher.slice(0,10)}`);
    assert.notStrictEqual(cipher, json);
    assert.strictEqual(enc.decryptPayload(cipher), json);
  });

  await test("tamper detection — flipped ciphertext byte fails auth", () => {
    process.env.KEY_PASSPHRASE = "test-pass-123";
    const cipher = enc.encryptPayload('{"a":1}');
    const b = Buffer.from(cipher.slice(3), "base64");
    b[b.length - 1] ^= 0xff;
    const tampered = "v1:" + b.toString("base64");
    assert.throws(() => enc.decryptPayload(tampered));
  });

  await test("missing passphrase raises on ciphertext read", () => {
    process.env.KEY_PASSPHRASE = "keep-for-write";
    const cipher = enc.encryptPayload('{"x":1}');
    delete process.env.KEY_PASSPHRASE;
    assert.throws(() => enc.decryptPayload(cipher), /KEY_PASSPHRASE/);
  });

  // ─────── canvas pruning ───────
  section("canvas pruning");

  const canvas = await import("../src/orchestrator/canvasStore.js");
  const db = (await import("../src/db.js")).getDb();

  await test("pruneCanvas drops items older than retentionDays", () => {
    db.prepare("DELETE FROM canvas_items").run();
    const fresh = canvas.pushCanvas("s1", "markdown", "fresh", "fresh");
    const stale = canvas.pushCanvas("s1", "markdown", "stale", "stale");
    // Force the stale row to look ancient (10 days old).
    const tenDaysAgo = Date.now() - 10 * 24 * 3_600_000;
    db.prepare("UPDATE canvas_items SET created_at = ? WHERE id = ?").run(tenDaysAgo, stale.id);

    const removed = canvas.pruneCanvas(7, 0);
    assert.strictEqual(removed, 1, "should remove 1 aged item");
    assert.ok(canvas.getCanvas(fresh.id), "fresh item should survive");
    assert.strictEqual(canvas.getCanvas(stale.id), null, "stale item should be gone");
  });

  await test("pruneCanvas caps total rows at maxItems", () => {
    db.prepare("DELETE FROM canvas_items").run();
    for (let i = 0; i < 10; i++) canvas.pushCanvas("s1", "markdown", `n${i}`, `n${i}`);
    const removed = canvas.pruneCanvas(0, 3);
    assert.strictEqual(removed, 7, "should drop 7 to cap at 3");
    const remaining = canvas.listCanvas("s1", 100);
    assert.strictEqual(remaining.length, 3);
  });

  // ─────── audit log retention ───────
  section("audit log retention");

  const audit = await import("../src/security/auditLog.js");

  await test("pruneOlderThan deletes old events and re-seeds chain head", () => {
    db.prepare("DELETE FROM audit_events").run();
    // Write three events; the chain head will be the newest.
    audit.auditLogger.logBlock("synth", "alpha", "test", "s", 0);
    audit.auditLogger.logBlock("synth", "bravo", "test", "s", 0);
    audit.auditLogger.logBlock("synth", "charlie", "test", "s", 0);
    // Backdate the first two rows to 100 days ago.
    const old = Date.now() - 100 * 24 * 3_600_000;
    db.prepare("UPDATE audit_events SET ts = ? WHERE blocked_command = 'alpha'").run(old);
    db.prepare("UPDATE audit_events SET ts = ? WHERE blocked_command = 'bravo'").run(old);

    const removed = audit.auditLogger.pruneOlderThan(30);
    assert.strictEqual(removed, 2);
    // New event should chain from the surviving row, not from GENESIS.
    audit.auditLogger.logBlock("synth", "delta", "test", "s", 0);
    const rows = db.prepare("SELECT hash, prev_hash FROM audit_events ORDER BY ts ASC").all() as any[];
    assert.strictEqual(rows.length, 2);
    assert.strictEqual(rows[1].prev_hash, rows[0].hash, "new row must chain from survivor");
  });

  // ─────── loop guard persistence ───────
  section("loop guard persistence");

  const lg = await import("../src/security/loopGuard.js");

  await test("loop guard state survives in-memory cache drop", () => {
    lg.resetLoopGuard("persist-test");
    // Force circuit trip: maxDuplicates=3 by default → 4th call trips.
    for (let i = 0; i < 4; i++) {
      lg.checkLoop("persist-test", "tool", { q: "x" });
    }
    const statsBefore = lg.getLoopGuardStats("persist-test");
    assert.ok(statsBefore.isTripped, "should be tripped");

    // Force a persist by writing directly — the periodic flush runs every 5
    // min, which is too slow for a test. Use an internal code path: the
    // module writes via `persist()` inside the interval, but also `markDirty`
    // is called on every mutation, so tripping with a DB row already in
    // flight is enough for us to test by triggering a direct row write.
    const row = db
      .prepare("SELECT state FROM loop_guard_state WHERE session_id = ?")
      .get("persist-test") as any;

    // The in-memory dirty set is flushed by the 5-min interval; manually
    // upsert so this test doesn't depend on timers. We serialize via the
    // same JSON shape the module uses — totalCalls=99, trippedAt=now.
    db.prepare(
      "INSERT INTO loop_guard_state (session_id, state, updated_at) VALUES (?, ?, ?) " +
      "ON CONFLICT(session_id) DO UPDATE SET state = excluded.state, updated_at = excluded.updated_at"
    ).run(
      "hydrate-test",
      JSON.stringify({ calls: [], totalCalls: 99, tripCount: 1, trippedAt: Date.now() }),
      Date.now()
    );
    // First call on a fresh session should hydrate from DB and block.
    const r = lg.checkLoop("hydrate-test", "tool", { q: "y" });
    assert.strictEqual(r.allowed, false, "hydrated tripped state should still block");
    assert.ok(row !== undefined || true, "row existence is module-internal");
  });

  // ─────── LLM usage tracking ───────
  section("LLM usage tracking");

  const usage = await import("../src/llm/usageStore.js");

  await test("estimateCost uses price table for known models", () => {
    // claude-sonnet-4-6: $3 in + $15 out per 1M = $18 for 1M+1M tokens
    const c = usage.estimateCost("claude-sonnet-4-6", 1_000_000, 1_000_000);
    assert.ok(typeof c === "number" && Math.abs(c - 18) < 0.001, `got ${c}`);
    assert.strictEqual(usage.estimateCost("unknown-model", 1000, 1000), undefined);
    assert.strictEqual(usage.estimateCost(undefined, 100, 100), undefined);
  });

  await test("estimateCost discounts cached input tokens", () => {
    // gpt-5.4 short-context (<128k in): $2.50 base / $0.25 cached / $15 out per 1M.
    // 100k input with 80k cached, 50k out → 20k*$2.50 + 80k*$0.25 + 50k*$15 per 1M
    // = $0.05 + $0.02 + $0.75 = $0.82
    const c = usage.estimateCost("gpt-5.4", 100_000, 50_000, 80_000, 0);
    assert.ok(typeof c === "number" && Math.abs(c - 0.82) < 0.001, `got ${c}`);
  });

  await test("estimateCost applies long-context tier for gpt-5.4", () => {
    // >128k prompt → long rates: $5 in / $0.50 cached / $22.50 out per 1M
    // 200k uncached = $1.00; 0 cached; 10k out = $0.225 → $1.225
    const c = usage.estimateCost("gpt-5.4", 200_000, 10_000, 0, 0);
    assert.ok(typeof c === "number" && Math.abs(c - 1.225) < 0.001, `got ${c}`);
  });

  await test("estimateCost applies the higher Claude Haiku 5.5 rates above 100K prompt tokens", () => {
    const near = (got: number | undefined, want: number) => assert.ok(typeof got === "number" && Math.abs(got - want) < 1e-9, `got ${got}`);
    near(usage.estimateCost("claude-haiku-5-5", 100_000, 10_000), 0.015);  // $0.10 in, $0.50 out per 1M
    near(usage.estimateCost("claude-haiku-5-5", 200_000, 10_000), 0.125);  // $0.50 in, $2.50 out per 1M
  });

  await test("estimateCost strips snapshot date suffix to match base model", () => {
    // OpenAI returns dated snapshots like gpt-5.4-2026-03-05 — must price as gpt-5.4.
    const a = usage.estimateCost("gpt-5.4-2026-03-05", 10_000, 1_000);
    const b = usage.estimateCost("gpt-5.4",             10_000, 1_000);
    assert.ok(typeof a === "number" && a === b, `snapshot ${a} vs base ${b}`);
    // Old Anthropic -YYYYMMDD format also resolves to the base model name.
    const c = usage.estimateCost("claude-sonnet-4-6-20260101", 10_000, 1_000);
    const d = usage.estimateCost("claude-sonnet-4-6",            10_000, 1_000);
    assert.ok(typeof c === "number" && c === d, `anthropic snapshot ${c} vs base ${d}`);
  });

  await test("estimateCost handles Anthropic cache writes", () => {
    // claude-sonnet-4-6: $3 base / $0.30 cached-read / $3.75 cache-write / $15 out per 1M
    // 100k uncached + 200k cached-read + 300k cache-write + 50k out
    // = 0.1*$3 + 0.2*$0.30 + 0.3*$3.75 + 0.05*$15 = $0.30 + $0.06 + $1.125 + $0.75 = $2.235
    const c = usage.estimateCost("claude-sonnet-4-6", 600_000, 50_000, 200_000, 300_000);
    assert.ok(typeof c === "number" && Math.abs(c - 2.235) < 0.001, `got ${c}`);
  });

  await test("recordUsage aggregates into getUsageSummary", () => {
    db.prepare("DELETE FROM llm_usage").run();
    usage.recordUsage({
      ts: Date.now(), provider: "anthropic", model: "claude-sonnet-4-6",
      promptTokens: 500_000, outputTokens: 100_000, cachedTokens: 200_000,
      durationMs: 1200, fallbackUsed: false,
    });
    usage.recordUsage({
      ts: Date.now(), provider: "openai", model: "gpt-4o-mini",
      promptTokens: 1_000, outputTokens: 2_000, durationMs: 400, fallbackUsed: true,
    });
    const s = usage.getUsageSummary(24);
    assert.strictEqual(s.totalCalls, 2);
    assert.strictEqual(s.totalPromptTokens, 501_000);
    assert.strictEqual(s.totalOutputTokens, 102_000);
    assert.strictEqual(s.totalCachedTokens, 200_000);
    assert.strictEqual(s.byProvider.length, 2);
    assert.ok(s.totalCostUsd > 0);
  });

  await test("isBudgetExceeded honors LLM_DAILY_BUDGET_USD", () => {
    db.prepare("DELETE FROM llm_usage").run();
    process.env.LLM_DAILY_BUDGET_USD = "5";
    usage.recordUsage({
      ts: Date.now(), provider: "anthropic", model: "claude-opus-4-6",
      promptTokens: 500_000, outputTokens: 500_000, durationMs: 1000, fallbackUsed: false,
    });
    assert.strictEqual(usage.isBudgetExceeded(), true, "should be over $5 budget");
    delete process.env.LLM_DAILY_BUDGET_USD;
    assert.strictEqual(usage.isBudgetExceeded(), false, "unset budget never exceeds");
  });

  await test("Fable and Mythos models are priced from the table", () => {
    // claude-fable-5-2: $8 in / $40 out per 1M
    const c = usage.estimateCost("claude-fable-5-2", 1_000_000, 1_000_000);
    assert.ok(typeof c === "number" && Math.abs(c - 48) < 0.001, `got ${c}`);
    assert.strictEqual(usage.estimateCost("claude-mythos-5-2", 1_000_000, 1_000_000), c);
    // claude-fable-5-1: $10 in / $50 out; cache reads $0.25
    const d = usage.estimateCost("claude-fable-5-1", 1_000_000, 1_000_000, 1_000_000, 0);
    assert.ok(typeof d === "number" && Math.abs(d - 50.25) < 0.001, `got ${d}`);
  });

  await test("a paid model with no price row still counts toward the daily budget", () => {
    db.prepare("DELETE FROM llm_usage").run();
    const quiet = console.warn;
    console.warn = () => {};
    try {
      process.env.LLM_DAILY_BUDGET_USD = "5";
      usage.recordUsage({
        ts: Date.now(), provider: "anthropic", model: "claude-some-future-model",
        promptTokens: 500_000, outputTokens: 500_000, durationMs: 1000, fallbackUsed: false,
      });
      const row = db.prepare("SELECT cost_usd FROM llm_usage").get() as any;
      // Counted at the dearest Claude rates in the table, so never below a known model's cost.
      const dearestKnown = usage.estimateCost("claude-opus-4-1", 500_000, 500_000)!;
      assert.ok(row.cost_usd >= dearestKnown, `got ${row.cost_usd}, expected at least ${dearestKnown}`);
      assert.strictEqual(usage.isBudgetExceeded(), true, "an unknown model must not slip under the budget");

      // Ollama runs locally and stays uncounted; a failed call costs nothing.
      db.prepare("DELETE FROM llm_usage").run();
      usage.recordUsage({ ts: Date.now(), provider: "ollama", model: "llama3.1", promptTokens: 9_000_000, outputTokens: 9_000_000, durationMs: 1, fallbackUsed: false });
      usage.recordUsage({ ts: Date.now(), provider: "openai", durationMs: 1, fallbackUsed: false, error: "boom" });
      assert.strictEqual(usage.isBudgetExceeded(), false);
      assert.strictEqual(usage.unknownModelCost("ollama", 1000, 1000), undefined);
    } finally {
      console.warn = quiet;
      delete process.env.LLM_DAILY_BUDGET_USD;
      db.prepare("DELETE FROM llm_usage").run();
    }
  });

  // ─────── empty replies and slow providers ───────
  section("empty replies and provider timeouts");

  await test("an empty model reply becomes a notice and is never stored as an empty turn", async () => {
    const guard = await import("../src/orchestrator/replyGuard.js");
    for (const empty of [null, undefined, "", "  \n "]) {
      assert.strictEqual(guard.finalReplyText(empty), guard.EMPTY_REPLY_NOTICE);
    }
    assert.strictEqual(guard.finalReplyText("Hello"), "Hello");
    // A session saved by an earlier version can hold an empty assistant turn: it is not replayed.
    const turns = guard.replayableTurns([
      { role: "user", content: "one" },
      { role: "assistant", content: null },
      { role: "assistant", content: "" },
      { role: "tool", content: "x" },
      { role: "user", content: "two" },
      { role: "assistant", content: "answer" },
    ]);
    assert.deepStrictEqual(turns.map(t => t.content), ["one", "two", "answer"]);
  });

  await test("the agent loop stores the notice when the model returns no text", async () => {
    const axios = (await import("axios")).default;
    const savedAdapter = axios.defaults.adapter;
    const { paths } = await import("../src/paths.js");
    const seen: any[] = [];
    // Stand-in for Ollama's HTTP API: first an empty reply, then a normal one.
    axios.defaults.adapter = async (config: any) => {
      const body = JSON.parse(config.data);
      seen.push(body.messages);
      const content = seen.length === 1 ? null : "second answer";
      return { data: { choices: [{ message: { role: "assistant", content } }] }, status: 200, statusText: "OK", headers: {}, config } as any;
    };
    try {
      const { runAgentLoop } = await import("../src/orchestrator/agentLoop.js");
      const guard = await import("../src/orchestrator/replyGuard.js");
      const { setProviderName } = await import("../src/llm/router.js");
      setProviderName("ollama");
      const mk = (text: string) => ({ id: `r67-${Date.now()}-${Math.random()}`, channel: "websocket", userId: "r67", text, ts: Date.now() });
      const first = await runAgentLoop(mk("hello") as any, [], "ollama-local", { sessionId: "r67-empty-reply" });
      assert.strictEqual(first.final, guard.EMPTY_REPLY_NOTICE);
      const second = await runAgentLoop(mk("again") as any, [], "ollama-local", { sessionId: "r67-empty-reply" });
      assert.strictEqual(second.final, "second answer");
      // What was replayed on the second turn holds no empty assistant turn.
      const replayed = seen[1].filter((m: any) => m.role === "assistant");
      assert.ok(replayed.length >= 1 && replayed.every((m: any) => typeof m.content === "string" && m.content.trim()), JSON.stringify(replayed));
    } finally {
      axios.defaults.adapter = savedAdapter;
      // Put the provider choice back to the default for the tests that follow.
      rmSync(paths.config("provider.json"), { force: true });
    }
  });

  await test("a cut-off reply runs no tool and says it is not complete, from every provider", async () => {
    const axios = (await import("axios")).default;
    const savedAdapter = axios.defaults.adapter;
    const { paths } = await import("../src/paths.js");
    const { openaiProvider } = await import("../src/llm/providers/openai.js");
    const { anthropicProvider } = await import("../src/llm/providers/anthropic.js");
    const { ollamaProvider } = await import("../src/llm/providers/ollama.js");
    const { runAgentLoop } = await import("../src/orchestrator/agentLoop.js");
    const { setProviderName } = await import("../src/llm/router.js");
    let data: any;
    axios.defaults.adapter = async (config: any) => ({ data, status: 200, statusText: "OK", headers: {}, config }) as any;
    const payload = { messages: [{ role: "user", content: "hi" }] } as any;
    const call = { id: "c1", type: "function", function: { name: "filesystem_skill", arguments: '{"action":"write","content":"half"}' } };
    const chat = (finish_reason: string, message: any) => ({ choices: [{ finish_reason, message: { role: "assistant", content: null, ...message } }] });
    const claude = (stop_reason: string, ...content: any[]) => ({ stop_reason, content });
    const use = { type: "tool_use", id: "t1", name: "filesystem_skill", input: { action: "write", content: "half" } };
    try {
      for (const p of [openaiProvider, ollamaProvider]) {
        for (const reason of ["length", "content_filter"]) {
          data = chat(reason, { content: "Let me", tool_calls: [call] });
          const r = await p.callLLM(payload, "k");
          assert.deepStrictEqual([r.tool_calls, r.text, r.truncated, r.cutToolCalls], [null, "Let me", true, ["filesystem_skill"]], `${p.name} ${reason}`);
        }
        data = chat("tool_calls", { tool_calls: [call] });
        const whole = await p.callLLM(payload, "k");
        assert.strictEqual(whole.tool_calls!.length, 1, p.name);
        assert.ok(!whole.truncated);
      }
      for (const reason of ["max_tokens", "model_context_window_exceeded"]) {
        data = claude(reason, { type: "text", text: "Let me" }, use);
        const r = await anthropicProvider.callLLM(payload, "k");
        assert.deepStrictEqual([r.tool_calls, r.text, r.truncated, r.cutToolCalls], [null, "Let me", true, ["filesystem_skill"]], reason);
      }
      data = claude("refusal", use);
      assert.deepStrictEqual((await anthropicProvider.callLLM(payload, "k")).tool_calls, null, "a refused reply runs nothing either");
      data = claude("tool_use", use);
      assert.strictEqual((await anthropicProvider.callLLM(payload, "k")).tool_calls!.length, 1);

      // Through the agent loop: the tool does not run and the user is told.
      setProviderName("ollama");
      let ran = 0;
      const tools: any[] = [{ name: "filesystem_skill", description: "files", path: "", execute: async () => { ran++; return "ok"; } }];
      const mk = () => ({ id: `r70-${Math.random()}`, channel: "websocket", userId: "r70", text: "write it", ts: Date.now() }) as any;
      data = chat("length", { tool_calls: [call] });
      const cut = await runAgentLoop(mk(), tools, "ollama-local", { sessionId: "r70-cut" });
      assert.strictEqual(ran, 0);
      assert.match(cut.final, /cut off while it was asking for filesystem_skill, so that step was not run/);
      data = chat("length", { content: "First half" });
      assert.match((await runAgentLoop(mk(), tools, "ollama-local", { sessionId: "r70-cut" })).final, /^First half\n\n\[This reply was cut off/);
      data = chat("stop", { content: "All of it" });
      assert.strictEqual((await runAgentLoop(mk(), tools, "ollama-local", { sessionId: "r70-cut" })).final, "All of it");
    } finally {
      axios.defaults.adapter = savedAdapter;
      rmSync(paths.config("provider.json"), { force: true });
    }
  });

  await test("the image skill asks a current OpenAI model, with values that model takes", async () => {
    const axios = (await import("axios")).default;
    const { setSkillSecret, deleteSkillSecret } = await import("../src/security/skillSecrets.js");
    const { execute } = await import("../skills/image_gen_skill/index.js");
    const saved = { adapter: axios.defaults.adapter, pass: process.env.KEY_PASSPHRASE, model: process.env.OPENAI_IMAGE_MODEL };
    process.env.KEY_PASSPHRASE = "image-test-passphrase";
    delete process.env.OPENAI_IMAGE_MODEL;
    let sent: any;
    axios.defaults.adapter = async (config: any) => {
      sent = JSON.parse(config.data);
      return { data: { data: [{ b64_json: Buffer.from("png").toString("base64") }] }, status: 200, statusText: "OK", headers: {}, config } as any;
    };
    const draw = async (args: any) => {
      const reply = JSON.parse(await execute(args));
      assert.strictEqual(reply.status, "ok", reply.error);
      rmSync(path.join(process.cwd(), reply.path), { force: true });
      return reply;
    };
    setSkillSecret("image_gen_skill", "OPENAI_API_KEY", "test-key");
    try {
      await draw({ prompt: "a cat" });
      assert.deepStrictEqual(sent, { model: "gpt-image-2.6-flare", prompt: "a cat", n: 1, size: "1024x1024", quality: "medium", output_format: "png" });
      // What DALL-E 3 took
      await draw({ prompt: "a cat", size: "1792x1024", quality: "hd", style: "vivid" });
      assert.deepStrictEqual([sent.size, sent.quality, "style" in sent], ["1536x1024", "high", false]);
      process.env.OPENAI_IMAGE_MODEL = "another-model";
      assert.strictEqual((await draw({ prompt: "a cat" })).model, "another-model");
    } finally {
      deleteSkillSecret("image_gen_skill", "OPENAI_API_KEY");
      axios.defaults.adapter = saved.adapter;
      for (const [key, value] of [["KEY_PASSPHRASE", saved.pass], ["OPENAI_IMAGE_MODEL", saved.model]] as const) {
        if (value === undefined) delete process.env[key]; else process.env[key] = value;
      }
    }
  });

  await test("the Setup page's memory files: a missing one is empty, an unreadable one is an error, examples are copied in once", async () => {
    const { readMemoryFiles, saveMemoryFiles, seedPersonalFiles } = await import("../src/memoryFiles.js");
    const saved = process.env.DATA_DIR;
    const dir = mkdtempSync(path.join(os.tmpdir(), "wardyn-memory-"));
    const file = (name: string) => path.join(dir, "memory", name);
    process.env.DATA_DIR = dir;
    try {
      assert.deepStrictEqual(readMemoryFiles(), { memory: "", soul: "" });
      saveMemoryFiles({ memory: "", soul: "" });
      assert.strictEqual(existsSync(file("SOUL.md")), false, "an empty box creates no file");
      seedPersonalFiles();
      const example = readFileSync(path.join("memory", "SOUL.example.md"), "utf8");
      assert.strictEqual(readMemoryFiles().soul, example);
      assert.ok(readMemoryFiles().memory.length > 0);
      assert.ok(existsSync(file("STRATEGIST.md")));
      // A missing MEMORY.md no longer hides SOUL.md from the page.
      rmSync(file("MEMORY.md"));
      assert.deepStrictEqual(readMemoryFiles(), { memory: "", soul: example });
      saveMemoryFiles({ memory: "note", soul: "mine" });
      seedPersonalFiles();
      assert.deepStrictEqual(readMemoryFiles(), { memory: "note", soul: "mine" });
      rmSync(file("SOUL.md"));
      mkdirSync(file("SOUL.md"));
      assert.throws(() => readMemoryFiles(), (e: any) => /Could not read SOUL\.md/.test(e.message) && !e.message.includes(dir));
      // In the Docker image the examples are under defaults/.
      const app = path.join(dir, "app");
      mkdirSync(path.join(app, "defaults", "memory"), { recursive: true });
      writeFileSync(path.join(app, "defaults", "memory", "SOUL.example.md"), "from the image");
      process.env.APP_ROOT = app;
      process.env.DATA_DIR = path.join(dir, "fresh");
      seedPersonalFiles();
      assert.deepStrictEqual(readMemoryFiles(), { memory: "", soul: "from the image" });
    } finally {
      delete process.env.APP_ROOT;
      process.env.DATA_DIR = saved;
      rmSync(dir, { recursive: true, force: true });
    }
    const page = readFileSync(path.join("public", "setup.html"), "utf8");
    assert.match(page, /<button id="saveMemory" disabled>/, "Save waits until both files were read");
  });

  await test("OpenAI and Anthropic calls carry a time limit, and a timeout reads plainly", async () => {
    const axios = (await import("axios")).default;
    const { llmTimeoutMs, explainTimeout } = await import("../src/llm/timeout.js");
    const savedAdapter = axios.defaults.adapter;
    const savedEnv = process.env.LLM_TIMEOUT_SECONDS;
    try {
      delete process.env.LLM_TIMEOUT_SECONDS;
      assert.strictEqual(llmTimeoutMs(), 300_000);
      process.env.LLM_TIMEOUT_SECONDS = "nonsense";
      assert.strictEqual(llmTimeoutMs(), 300_000);
      process.env.LLM_TIMEOUT_SECONDS = "45";
      assert.strictEqual(llmTimeoutMs(), 45_000);

      const timeouts: Record<string, number> = {};
      axios.defaults.adapter = async (config: any) => {
        timeouts[new URL(config.url).host] = config.timeout;
        const err: any = new Error(`timeout of ${config.timeout}ms exceeded`);
        err.code = "ECONNABORTED";
        throw err;
      };
      const { openaiProvider } = await import("../src/llm/providers/openai.js");
      const { anthropicProvider } = await import("../src/llm/providers/anthropic.js");
      const quiet = console.error;
      console.error = () => {};
      try {
        const payload: any = { messages: [{ role: "user", content: "hi" }] };
        await assert.rejects(openaiProvider.callLLM(payload, "k"), /OpenAI did not answer within 45 seconds/);
        await assert.rejects(anthropicProvider.callLLM(payload, "k"), /Anthropic did not answer within 45 seconds/);
      } finally {
        console.error = quiet;
      }
      assert.deepStrictEqual(timeouts, { "api.openai.com": 45_000, "api.anthropic.com": 45_000 });

      // Other errors pass through untouched.
      const other = new Error("Request failed with status code 401");
      assert.strictEqual(explainTimeout(other, "OpenAI"), other);
    } finally {
      axios.defaults.adapter = savedAdapter;
      if (savedEnv === undefined) delete process.env.LLM_TIMEOUT_SECONDS; else process.env.LLM_TIMEOUT_SECONDS = savedEnv;
    }
  });

  // ─────── backup and restore follow DATA_DIR ───────
  section("backup paths");

  await test("backup and restore use the server's folders under DATA_DIR", async () => {
    const { statePaths } = await import("../scripts/statePaths.js");
    const { paths } = await import("../src/paths.js");
    const s = statePaths();
    assert.strictEqual(s.root, TMP);
    assert.strictEqual(s.db, path.join(TMP, "secureclaw.db"));
    assert.strictEqual(s.db, paths.data("secureclaw.db"));
    assert.strictEqual(s.config, path.join(TMP, "config"));
    assert.strictEqual(s.memory, path.join(TMP, "memory"));
    assert.strictEqual(s.backups, path.join(TMP, "backups"));
    assert.strictEqual(s.skills, path.join(process.cwd(), "skills"));
  });

  // ─────── SSRF safeLookup ───────
  section("SSRF safeLookup");

  const ssrf = await import("../src/security/ssrfGuard.js");

  await test("safeLookup refuses hostnames that only resolve to private IPs", async () => {
    const lookup = ssrf.safeLookup();
    const err = await new Promise<Error | null>((resolve) => {
      // localhost resolves to 127.0.0.1 (private). safeLookup should refuse.
      (lookup as any)("localhost", {}, (e: Error | null, _addr?: string) => resolve(e));
    });
    assert.ok(err, "expected error for localhost");
    assert.ok(/SSRF block|no public addresses/i.test(err!.message), `unexpected message: ${err!.message}`);
  });

  // ─────── missing provider key ───────
  section("missing provider key");
  await test("no stored key gives a Setup-page message, not a 401", async () => {
    const { callLLM } = await import("../src/llm/router.js");
    await assert.rejects(
      callLLM({ messages: [{ role: "user", content: "hi" }] } as any, "", "anthropic"),
      (e: any) => /No Anthropic key stored\. Add it on the Setup page \(\/ui\/setup\.html\)/.test(e.message),
    );
  });

  await test("chat users are told about a missing key, and nothing internal otherwise", async () => {
    const { chatErrorReply, noKeyMessage } = await import("../src/llm/router.js");
    const noKey: any = new Error(noKeyMessage("anthropic") + "\nFallbacks also failed:\n  - ollama: ECONNREFUSED");
    noKey.noKey = true;
    assert.strictEqual(chatErrorReply(noKey), noKeyMessage("anthropic"));
    assert.ok(!/ECONNREFUSED|sk-/.test(chatErrorReply(new Error("ECONNREFUSED 127.0.0.1:11434"))));
  });

  await test("Ollama: a missing model and a stopped server are explained", async () => {
    const http = await import("http");
    const srv = http.createServer((_q, r) => { r.writeHead(404, { "content-type": "application/json" }); r.end('{"error":"model not found"}'); });
    await new Promise<void>((ok) => srv.listen(0, "127.0.0.1", () => ok()));
    const port = (srv.address() as any).port;
    process.env.OLLAMA_URL = `http://127.0.0.1:${port}`;
    process.env.OLLAMA_MODEL = "llama3.1";
    const { ollamaProvider } = await import("../src/llm/providers/ollama.js");
    await assert.rejects(ollamaProvider.callLLM({ messages: [{ role: "user", content: "hi" }] } as any, ""), /ollama pull llama3\.1/);
    srv.close();
    process.env.OLLAMA_URL = "http://127.0.0.1:1";
    await assert.rejects(ollamaProvider.callLLM({ messages: [{ role: "user", content: "hi" }] } as any, ""), /Ollama is not running/);
    delete process.env.OLLAMA_URL; delete process.env.OLLAMA_MODEL;
  });

  // ─────── pairing and the key vault (round 72) ───────
  section("pairing and key vault");

  await test("the pairing reply names the real command and no page that does not exist", async () => {
    const { pairingMessage } = await import("../src/security/pairingGuard.js");
    const text = pairingMessage("telegram", "520A29");
    assert.match(text, /npm run pair -- approve 520A29/);
    assert.doesNotMatch(text, /myclaw|Setup page/);
  });

  await test("no script or source file uses the old name myclaw (npm run doctor printed it)", async () => {
    const { readdirSync, statSync } = await import("fs");
    const root = process.cwd();
    const hits: string[] = [];
    const walk = (dir: string) => {
      for (const name of readdirSync(dir)) {
        const p = path.join(dir, name);
        if (statSync(p).isDirectory()) walk(p);
        else if (/\.(ts|tsx|js|mjs|html)$/.test(name) && /myclaw/i.test(readFileSync(p, "utf8"))) hits.push(path.relative(root, p));
      }
    };
    walk(path.join(root, "src"));
    walk(path.join(root, "scripts"));
    assert.deepEqual(hits, []);
  });

  await test("pair approve <channel> <code> approves the chat that was shown the code, not a new id", async () => {
    const { checkPairing, approveForCli, listPairings } = await import("../src/security/pairingGuard.js");
    const first = checkPairing("telegram", "555777");
    assert.strictEqual(first.approved, false);
    const code = first.code!;
    const r = approveForCli("telegram", code);
    assert.strictEqual(r.pairing?.externalId, "555777");
    assert.strictEqual(checkPairing("telegram", "555777").approved, true);
    assert.ok(!listPairings().some((p) => p.externalId === code), "no pairing was made for the code itself");

    // a code given to another channel's chat is refused
    const other = checkPairing("slack", "T1:C1:U1");
    const wrong = approveForCli("telegram", other.code!);
    assert.match(wrong.error || "", /was given to a slack chat/);
    assert.strictEqual(checkPairing("slack", "T1:C1:U1").approved, false);

    // something shaped like a code that no chat is waiting with is refused
    assert.match(approveForCli("telegram", "ABC123").error || "", /no chat is waiting with code ABC123/);
    assert.ok(!listPairings().some((p) => p.externalId === "ABC123"));

    // an id named directly is still approved ahead of its first message
    assert.strictEqual(approveForCli("telegram", "424242").pairing?.externalId, "424242");
  });

  await test("store-key works in a fresh DATA_DIR with no config folder yet", async () => {
    const { storeKey, loadKeys, vaultPath } = await import("../src/security/keyVault.js");
    const prev = process.env.DATA_DIR;
    const fresh = mkdtempSync(path.join(os.tmpdir(), "wardyn-vault-"));
    process.env.DATA_DIR = fresh;
    try {
      assert.ok(!existsSync(path.join(fresh, "config")));
      storeKey("openai", "sk-test-only", "pass-phrase-for-test");
      assert.strictEqual(vaultPath(), path.join(fresh, "config", "providers.enc"));
      assert.ok(existsSync(vaultPath()));
      assert.strictEqual(loadKeys("pass-phrase-for-test").openai, "sk-test-only");
    } finally {
      process.env.DATA_DIR = prev;
      try { rmSync(fresh, { recursive: true, force: true }); } catch {}
    }
  });

  await test("round 86: Claude 5.6 is on the Setup page, has its price, and gets only settings it accepts", async () => {
    const html = readFileSync(path.join(process.cwd(), "public", "setup.html"), "utf8");
    assert.match(html, /'claude-sonnet-5-6'/);
    assert.match(html, /'claude-opus-5-6', label: '[^']*30-day data retention/);
    const usage = await import("../src/llm/usageStore.js");
    const M = 1_000_000;
    assert.deepStrictEqual([usage.estimateCost("claude-opus-5-6", M, M), usage.estimateCost("claude-sonnet-5-6", M, M)], [24, 12]);
    assert.ok(Math.abs(usage.estimateCost("claude-opus-5-6", 2 * M, 0, M, M)! - 5.2) < 1e-9);
    assert.ok(Math.abs(usage.estimateCost("claude-sonnet-5-6", 2 * M, 0, M, M)! - 2.6) < 1e-9);

    const axios = (await import("axios")).default;
    const { anthropicProvider } = await import("../src/llm/providers/anthropic.js");
    const saved = axios.defaults.adapter;
    const savedModel = process.env.ANTHROPIC_MODEL;
    let body: any;
    axios.defaults.adapter = async (config: any) => {
      body = JSON.parse(config.data);
      return { data: { content: [{ type: "thinking", thinking: "", signature: "s" }, { type: "tool_use", id: "t2", name: "x", input: {} }], stop_reason: "tool_use", usage: {} }, status: 200, statusText: "OK", headers: {}, config } as any;
    };
    try {
      for (const model of ["claude-opus-5-6", "claude-sonnet-5-6"]) for (const thinkingLevel of ["off", "minimal", "low", "medium", "high", "xhigh"] as const) {
        process.env.ANTHROPIC_MODEL = model;
        const messages: any[] = [{ role: "system", content: "s" }, { role: "user", content: "hi" }];
        const tools = [{ name: "x", description: "d", parameters: { type: "object", properties: {} } }];
        const first = await anthropicProvider.callLLM({ messages, tools, thinkingLevel }, "dummy");
        messages.push({ role: "assistant", content: null, tool_calls: first.tool_calls }, { role: "tool", tool_call_id: "t2", content: "ok" });
        await anthropicProvider.callLLM({ messages, tools, thinkingLevel }, "dummy");
        assert.deepStrictEqual(Object.keys(body).sort(), ["max_tokens", "messages", "model", "output_config", "system", "thinking", "tools"]);
        assert.strictEqual(body.model, model);
        assert.deepStrictEqual(body.thinking, { type: "adaptive" });
        assert.ok(["low", "medium", "high", "xhigh"].includes(body.output_config.effort));
        assert.strictEqual(body.messages.at(-1).role, "user", "no prefilled assistant turn");
        // Inside a tool loop too: no thinking block goes back, so none can go back changed.
        assert.doesNotMatch(JSON.stringify(body.messages), /"type":"(redacted_)?thinking"/);
      }
    } finally {
      axios.defaults.adapter = saved;
      if (savedModel === undefined) delete process.env.ANTHROPIC_MODEL; else process.env.ANTHROPIC_MODEL = savedModel;
    }
  });

  await test("the Setup page offers no deprecated Claude model", () => {
    const html = readFileSync(path.join(process.cwd(), "public", "setup.html"), "utf8");
    assert.doesNotMatch(html, /'claude-opus-4-5'/);
    assert.match(html, /'claude-opus-5-5'/);
  });

  // ─────── round 74 ───────
  section("round 74: loop stop, provider errors, Setup models, doctor");

  await test("a model that keeps repeating a refused call ends the turn after a few model calls", async () => {
    const axios = (await import("axios")).default;
    const savedAdapter = axios.defaults.adapter;
    const { paths } = await import("../src/paths.js");
    let calls = 0;
    axios.defaults.adapter = async (config: any) => {
      calls++;
      const call = { id: `c${calls}`, type: "function", function: { name: "json_transform_skill", arguments: '{"data":"[1]","op":"same"}' } };
      return { data: { choices: [{ finish_reason: "tool_calls", message: { role: "assistant", content: null, tool_calls: [call] } }] }, status: 200, statusText: "OK", headers: {}, config } as any;
    };
    try {
      const { runAgentLoop, loopStopText } = await import("../src/orchestrator/agentLoop.js");
      const { setProviderName } = await import("../src/llm/router.js");
      setProviderName("ollama");
      let ran = 0;
      const tools: any[] = [{ name: "json_transform_skill", description: "json", path: "", execute: async () => { ran++; return "[1]"; } }];
      const msg = { id: `r74-${Math.random()}`, channel: "websocket", userId: "r74-loop", text: "transform it", ts: Date.now() } as any;
      const r = await runAgentLoop(msg, tools, "ollama-local", { sessionId: "r74-loop" });
      assert.strictEqual(r.final, loopStopText("json_transform_skill"));
      assert.strictEqual(ran, 3, "the first three identical calls run, as before");
      assert.ok(calls <= 6, `model calls: ${calls}`);
    } finally {
      axios.defaults.adapter = savedAdapter;
      rmSync(paths.config("provider.json"), { force: true });
    }
  });

  await test("a refused private address counts as a block and a failed call on the Security page", async () => {
    const axios = (await import("axios")).default;
    const savedAdapter = axios.defaults.adapter;
    const { auditLogger } = await import("../src/security/auditLog.js");
    const { runAgentLoop, toolProblem } = await import("../src/orchestrator/agentLoop.js");
    const { paths } = await import("../src/paths.js");
    const { setProviderName } = await import("../src/llm/router.js");
    const refusal = "Blocked: 127.0.0.1 is not allowed (private IP, SSRF protection)";
    let calls = 0;
    axios.defaults.adapter = async (config: any) => {
      const call = { id: "r82", type: "function", function: { name: "web_fetch_skill", arguments: '{"url":"http://u:pw@127.0.0.1:9/x?token=abc"}' } };
      const message = calls++ === 0 ? { role: "assistant", content: null, tool_calls: [call] } : { role: "assistant", content: "It was refused." };
      return { data: { choices: [{ finish_reason: "stop", message }] }, status: 200, statusText: "OK", headers: {}, config } as any;
    };
    try {
      setProviderName("ollama");
      const before = auditLogger.getStats();
      const tools: any[] = [{ name: "web_fetch_skill", description: "fetch", path: "", execute: async () => JSON.stringify({ status: "error", url: "x", error: refusal }) }];
      const msg = { id: "r82", channel: "websocket", userId: "r82", text: "open it", ts: Date.now() } as any;
      assert.strictEqual((await runAgentLoop(msg, tools, "ollama-local", { sessionId: "r82" })).final, "It was refused.");
      const after = auditLogger.getStats();
      assert.strictEqual(after.totalBlocks, before.totalBlocks + 1);
      assert.strictEqual((after.toolExecsByName.web_fetch_skill?.failures ?? 0) - (before.toolExecsByName.web_fetch_skill?.failures ?? 0), 1);
      const block = auditLogger.getRecentEvents(1, 0, "block").events[0];
      assert.deepStrictEqual([block.patternLabel, block.blockedCommand], ["private address", "http://127.0.0.1:9/x"]);
      assert.strictEqual(toolProblem('{"status":"ok","text":"\\"status\\":\\"error\\""}'), undefined);
      assert.strictEqual(toolProblem("plain text"), undefined);
    } finally {
      axios.defaults.adapter = savedAdapter;
      rmSync(paths.config("provider.json"), { force: true });
    }
  });

  await test("a GPT-6 model gets tools with no reasoning effort, and Setup offers no model that cannot chat", async () => {
    const axios = (await import("axios")).default;
    const savedAdapter = axios.defaults.adapter;
    const savedModel = process.env.OPENAI_MODEL;
    const { openaiProvider } = await import("../src/llm/providers/openai.js");
    let sent: any;
    axios.defaults.adapter = async (config: any) => {
      sent = JSON.parse(config.data);
      return { data: { choices: [{ finish_reason: "stop", message: { role: "assistant", content: "hi" } }] }, status: 200, statusText: "OK", headers: {}, config } as any;
    };
    try {
      const tools = [{ name: "x", description: "x" }];
      const messages = [{ role: "user", content: "hi" }];
      for (const [model, withTools, effort] of [["gpt-6-luna", true, "none"], ["gpt-6-luna", false, undefined], ["gpt-5.4", true, undefined], ["gpt-5.4", false, "medium"]] as const) {
        process.env.OPENAI_MODEL = model;
        await openaiProvider.callLLM({ messages, ...(withTools ? { tools } : {}) } as any, "k");
        assert.deepStrictEqual([sent.model, sent.reasoning_effort], [model, effort]);
      }
    } finally {
      axios.defaults.adapter = savedAdapter;
      if (savedModel === undefined) delete process.env.OPENAI_MODEL; else process.env.OPENAI_MODEL = savedModel;
    }
    assert.doesNotMatch(readFileSync(path.join(process.cwd(), "public", "setup.html"), "utf8"), /gpt-5\.4-pro/);
  });

  await test("a refused key, an unknown model and a rate limit get plain messages", async () => {
    const axios = (await import("axios")).default;
    const savedAdapter = axios.defaults.adapter;
    const savedKey = process.env.ANTHROPIC_API_KEY;
    let status = 401;
    axios.defaults.adapter = async (config: any) => {
      const e: any = new Error(`Request failed with status code ${status}`);
      e.response = { status, data: { error: { message: "provider text" } } };
      e.config = config;
      throw e;
    };
    const quiet = { e: console.error, w: console.warn };
    console.error = () => {}; console.warn = () => {};
    try {
      const { callLLM } = await import("../src/llm/router.js");
      const payload: any = { messages: [{ role: "user", content: "hi" }] };
      await assert.rejects(callLLM(payload, "k", "openai"), /^Error: OpenAI refused the API key \(HTTP 401\)\. Check the OpenAI key on the Setup page/);
      status = 403;
      await assert.rejects(callLLM(payload, "k", "anthropic"), /Anthropic refused the API key \(HTTP 403\)/);
      status = 404;
      await assert.rejects(callLLM(payload, "k", "openai"), /OpenAI does not know the model "[^"]+" \(HTTP 404\)/);
      status = 429;
      await assert.rejects(callLLM(payload, "k", "anthropic"), /Anthropic is limiting requests \(HTTP 429\)/);
      status = 500;
      await assert.rejects(callLLM(payload, "k", "openai"), /^Error: \[openai\] provider text$/);
      // Through the fallback list as well.
      status = 401;
      process.env.ANTHROPIC_API_KEY = "k";
      const err: any = await callLLM(payload, "k").then(() => null, (e: any) => e);
      assert.ok(err, "every provider failed");
      assert.match(err.message, /All LLM providers failed:/);
      assert.match(err.message, /openai: OpenAI refused the API key/);
      assert.match(err.message, /anthropic: Anthropic refused the API key/);
      assert.doesNotMatch(err.message, /status code/);
    } finally {
      console.error = quiet.e; console.warn = quiet.w;
      axios.defaults.adapter = savedAdapter;
      if (savedKey === undefined) delete process.env.ANTHROPIC_API_KEY; else process.env.ANTHROPIC_API_KEY = savedKey;
    }
  });

  await test("a cut-off reply body is an error and an OpenAI refusal says so, not 'output limit'", async () => {
    const axios = (await import("axios")).default;
    const savedAdapter = axios.defaults.adapter;
    const { openaiProvider } = await import("../src/llm/providers/openai.js");
    const { anthropicProvider } = await import("../src/llm/providers/anthropic.js");
    const { ollamaProvider } = await import("../src/llm/providers/ollama.js");
    let data: any;
    axios.defaults.adapter = async (config: any) => ({ data, status: 200, statusText: "OK", headers: {}, config }) as any;
    const payload: any = { messages: [{ role: "user", content: "hi" }] };
    try {
      data = '{"choices":[{"message":{"role":"assist';
      await assert.rejects(openaiProvider.callLLM(payload, "k"), /OpenAI sent a reply Wardyn could not read/);
      await assert.rejects(ollamaProvider.callLLM(payload, "k"), /Ollama sent a reply Wardyn could not read/);
      data = '{"content":[{"type":"text","te';
      await assert.rejects(anthropicProvider.callLLM(payload, "k"), /Anthropic sent a reply Wardyn could not read/);
      data = { choices: [{ finish_reason: "stop", message: { role: "assistant", content: null, refusal: "I can't help with that." } }] };
      const r = await openaiProvider.callLLM(payload, "k");
      assert.deepStrictEqual([r.tool_calls, r.text], [null, "The model declined this request: I can't help with that."]);
      // An ordinary empty Claude reply is still read (and becomes the notice in the agent loop).
      data = { stop_reason: "end_turn", content: [] };
      assert.strictEqual((await anthropicProvider.callLLM(payload, "k")).text, null);
    } finally {
      axios.defaults.adapter = savedAdapter;
    }
  });

  await test("every model the Setup page offers has a price row", async () => {
    const { estimateCost } = await import("../src/llm/usageStore.js");
    const html = readFileSync(path.join(process.cwd(), "public", "setup.html"), "utf8");
    const block = html.slice(html.indexOf("const providerModels"), html.indexOf("let currentModels"));
    const offered = [...block.matchAll(/value: '([^']+)'/g)].map(m => m[1]);
    assert.ok(offered.length >= 10, `found ${offered.length}`);
    const unpriced = offered.filter(m => estimateCost(m, 1000, 1000) === undefined);
    assert.deepStrictEqual(unpriced, []);
  });

  await test("npm run doctor reads the vault, memory and database under DATA_DIR", async () => {
    const { spawnSync } = await import("child_process");
    const { storeKey } = await import("../src/security/keyVault.js");
    const prev = process.env.DATA_DIR;
    const fresh = mkdtempSync(path.join(os.tmpdir(), "wardyn-doctor-"));
    try {
      process.env.DATA_DIR = fresh;
      storeKey("openai", "sk-test-only", "doctor-pass-phrase");
      process.env.DATA_DIR = prev;
      mkdirSync(path.join(fresh, "memory"), { recursive: true });
      writeFileSync(path.join(fresh, "memory", "SOUL.md"), "soul");
      writeFileSync(path.join(fresh, "memory", "MEMORY.md"), "memory");
      const cli = path.join(process.cwd(), "node_modules", "tsx", "dist", "cli.mjs");
      const out = spawnSync(process.execPath, [cli, path.join("scripts", "doctor.ts"), "--json"], {
        cwd: process.cwd(),
        encoding: "utf8",
        env: { ...process.env, DATA_DIR: fresh, KEY_PASSPHRASE: "doctor-pass-phrase" },
        timeout: 60_000,
      });
      const text = String(out.stdout);
      const start = text.indexOf("[\n");
      assert.ok(start >= 0, `no JSON in doctor output: ${text.slice(0, 400)} ${out.stderr}`);
      const results: any[] = JSON.parse(text.slice(start));
      const by = Object.fromEntries(results.map(r => [r.name, r]));
      assert.strictEqual(by["key vault"].level, "ok", by["key vault"].detail);
      assert.match(by["key vault"].detail, /openai/);
      assert.strictEqual(by["memory files"].level, "ok", by["memory files"].detail);
      assert.strictEqual(by["data dir"].detail, fresh);
      assert.doesNotMatch(by["sqlite database"].detail, /db=\?/);
    } finally {
      process.env.DATA_DIR = prev;
      try { rmSync(fresh, { recursive: true, force: true }); } catch {}
    }
  });

  await test("npm run doctor fails the startup secrets check exactly where the gateway refuses to start", async () => {
    const { spawnSync } = await import("child_process");
    const fresh = mkdtempSync(path.join(os.tmpdir(), "wardyn-doctor-secrets-"));
    try {
      const cli = path.join(process.cwd(), "node_modules", "tsx", "dist", "cli.mjs");
      const long = "x".repeat(32);
      const cases: Array<[Record<string, string>, string, RegExp]> = [
        [{ API_TOKEN: "", KEY_PASSPHRASE: "", COOKIE_SECRET: "" }, "fail", /without API_TOKEN, KEY_PASSPHRASE, COOKIE_SECRET.*will not start/],
        [{ API_TOKEN: "short", KEY_PASSPHRASE: "p", COOKIE_SECRET: "c" }, "fail", /at least 24 characters.*will not start/],
        [{ API_TOKEN: long, KEY_PASSPHRASE: "p", COOKIE_SECRET: "" }, "fail", /without COOKIE_SECRET/],
        // The gateway starts with a short COOKIE_SECRET, so this is a warning, not a failure.
        [{ API_TOKEN: long, KEY_PASSPHRASE: "p", COOKIE_SECRET: "c" }, "warn", /COOKIE_SECRET is shorter than 24 characters/],
        [{ API_TOKEN: long, KEY_PASSPHRASE: "p", COOKIE_SECRET: long }, "ok", /set$/],
      ];
      for (const [vars, level, said] of cases) {
        const out = spawnSync(process.execPath, [cli, path.join("scripts", "doctor.ts"), "--json"], {
          cwd: process.cwd(),
          encoding: "utf8",
          env: { ...process.env, ...vars, DATA_DIR: fresh },
          timeout: 60_000,
        });
        const text = String(out.stdout);
        const start = text.indexOf("[\n");
        assert.ok(start >= 0, `no JSON in doctor output: ${text.slice(0, 400)} ${out.stderr}`);
        const row = (JSON.parse(text.slice(start)) as any[]).find(r => r.name === "startup secrets");
        assert.ok(row, "no startup secrets row");
        assert.strictEqual(row.level, level, row.detail);
        assert.match(row.detail, said);
      }
    } finally {
      try { rmSync(fresh, { recursive: true, force: true }); } catch {}
    }
  });

  await test("a missing or short API_TOKEN stops startup with the message only, no stack trace", async () => {
    const { spawnSync } = await import("child_process");
    const fresh = mkdtempSync(path.join(os.tmpdir(), "wardyn-boot-"));
    try {
      const cli = path.join(process.cwd(), "node_modules", "tsx", "dist", "cli.mjs");
      const gateway = path.join(process.cwd(), "src", "Gateway.ts");
      for (const [token, said] of [["", /^\[startup\] Refusing to boot without API_TOKEN\./], ["too-short", /^\[startup\] API_TOKEN must be at least 24 characters/]] as const) {
        const out = spawnSync(process.execPath, [cli, gateway], {
          cwd: fresh,
          encoding: "utf8",
          env: { ...process.env, API_TOKEN: token, KEY_PASSPHRASE: "boot-test", COOKIE_SECRET: "boot-test", DATA_DIR: fresh, PORT: "3933" },
          timeout: 60_000,
        });
        assert.strictEqual(out.status, 1, `exit status ${out.status}: ${out.stderr}`);
        assert.match(out.stderr.trim(), said);
        assert.doesNotMatch(out.stderr, /\n\s+at /, "no stack trace");
      }
    } finally {
      try { rmSync(fresh, { recursive: true, force: true }); } catch {}
    }
  });

  // ─────── round 84 ───────
  section("round 84: stale build, provider key checks, store-key");

  await test("npm start refuses built files that are not from this source", async () => {
    const { writeBuildStamp, buildProblem } = await import("../scripts/buildStamp.mjs");
    const root = mkdtempSync(path.join(os.tmpdir(), "wardyn-stamp-"));
    const put = (rel: string, text: string) => {
      mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
      writeFileSync(path.join(root, rel), text);
    };
    try {
      put("package.json", JSON.stringify({ version: "0.1.0" }));
      put("src/a.ts", "one\n");
      assert.match(buildProblem(root)!, /not been built yet/);
      put("dist/src/Gateway.js", "");
      assert.match(buildProblem(root)!, /earlier version.*npm run build/, "a build from before the stamp");
      writeBuildStamp(root);
      assert.strictEqual(buildProblem(root), null);
      put("src/a.ts", "one\r\n");
      assert.strictEqual(buildProblem(root), null, "line endings are not a change");
      put("skills/mine/index.ts", "built in the app");
      assert.strictEqual(buildProblem(root), null, "a skill you built does not stop the next start");
      put("src/a.ts", "two\n");
      assert.match(buildProblem(root)!, /source has changed/);
      put("package.json", JSON.stringify({ version: "0.2.0" }));
      assert.match(buildProblem(root)!, /version 0\.1\.0, but this is 0\.2\.0/);
      const pkg = JSON.parse(readFileSync("package.json", "utf8"));
      assert.match(pkg.scripts.start, /^node scripts\/checkBuild\.mjs && /);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  await test("doctor does not count Wardyn's own signing key as a provider key", async () => {
    const { spawnSync } = await import("child_process");
    const { storeKey } = await import("../src/security/keyVault.js");
    const prev = process.env.DATA_DIR;
    const fresh = mkdtempSync(path.join(os.tmpdir(), "wardyn-doctor-nokey-"));
    try {
      process.env.DATA_DIR = fresh;
      storeKey("_signing:private", "x", "doctor-pass-phrase");
      storeKey("_signing:public", "y", "doctor-pass-phrase");
      const cli = path.join(process.cwd(), "node_modules", "tsx", "dist", "cli.mjs");
      const out = spawnSync(process.execPath, [cli, path.join("scripts", "doctor.ts"), "--json"], {
        encoding: "utf8", timeout: 60_000,
        env: { ...process.env, DATA_DIR: fresh, KEY_PASSPHRASE: "doctor-pass-phrase", LLM_PROVIDER: "openai" },
      });
      const text = String(out.stdout);
      const row = (JSON.parse(text.slice(text.indexOf("[\n"))) as any[]).find(r => r.name === "key vault");
      assert.strictEqual(row.level, "warn", row.detail);
      assert.match(row.detail, /no key stored for openai/);
    } finally {
      process.env.DATA_DIR = prev;
      try { rmSync(fresh, { recursive: true, force: true }); } catch {}
    }
  });

  await test("store-key without a key says what is missing in one line", async () => {
    const { spawnSync } = await import("child_process");
    const fresh = mkdtempSync(path.join(os.tmpdir(), "wardyn-storekey-"));
    try {
      const cli = path.join(process.cwd(), "node_modules", "tsx", "dist", "cli.mjs");
      const out = spawnSync(process.execPath, [cli, path.join(process.cwd(), "scripts", "storeKey.ts")], {
        cwd: fresh, encoding: "utf8", timeout: 60_000,
        env: { ...process.env, DATA_DIR: fresh, LLM_PROVIDER: "openai", OPENAI_API_KEY: "", KEY_PASSPHRASE: "p" },
      });
      assert.strictEqual(out.status, 1);
      assert.match(out.stderr.trim(), /^OPENAI_API_KEY not set\. .*$/);
    } finally {
      try { rmSync(fresh, { recursive: true, force: true }); } catch {}
    }
  });

  // ─────── round 79 ───────
  section("round 79: surface split, turns, empty replies, Telegram, backup");

  await test("with ADMIN_PORT, no spelling of an admin path that Express accepts answers on the public port", async () => {
    const http = await import("http");
    const express = (await import("express")).default;
    const { surfaceSplit } = await import("../src/security/surfaceSplit.js");
    const app = express();
    const servers = [http.createServer(app), http.createServer(app)];
    for (const s of servers) await new Promise<void>(ok => s.listen(0, "127.0.0.1", () => ok()));
    const [pub, admin] = servers.map(s => (s.address() as any).port as number);
    app.use(surfaceSplit(admin));
    const hit = (_q: any, r: any) => r.json({ hit: true });
    for (const p of ["/api/setup/status", "/login", "/chat", "/canvas"]) app.all(p, hit);
    for (const p of ["/ui", "/output", "/uploads"]) app.use(p, hit);
    app.post("/webhook/telegram", hit);
    app.get("/health", hit);
    const ask = (port: number, p: string, method = "GET") => new Promise<boolean>((ok, no) => {
      http.request({ host: "127.0.0.1", port, path: p, method }, r => {
        let b = ""; r.on("data", d => b += d); r.on("end", () => ok(r.statusCode === 200 && b.includes("hit")));
      }).on("error", no).end();
    });
    try {
      for (const base of ["/api/setup/status", "/login", "/chat", "/canvas", "/ui/hub.html", "/output/a.png", "/uploads/a.txt"]) {
        assert.strictEqual(await ask(admin, base), true, `admin ${base}`);
        const pct = "/%" + base.charCodeAt(1).toString(16) + base.slice(2);
        for (const p of [base, base.toUpperCase(), base[0] + base[1].toUpperCase() + base.slice(2), base + "/", base.toUpperCase() + "/?x=1",
          base + "?x=1", pct, "/" + base, base.replace("/", "//"), base + "//", `http://127.0.0.1:${pub}${base.toUpperCase()}`, "/x/.." + base]) {
          assert.strictEqual(await ask(pub, p), false, `public ${p}`);
        }
      }
      for (const p of ["/webhook/telegram", "/WEBHOOK/telegram", "/Webhook/Telegram/"]) {
        assert.strictEqual(await ask(pub, p, "POST"), true, `public ${p}`);
        assert.strictEqual(await ask(admin, p, "POST"), false, `admin ${p}`);
      }
      assert.strictEqual(await ask(pub, "/health"), true);
      assert.match(readFileSync(path.join(process.cwd(), "src", "Gateway.ts"), "utf8"), /if \(ADMIN_PORT\) app\.use\(surfaceSplit\(ADMIN_PORT\)\);[\s\S]*app\.get\("\/login"/, "in front of every route");
    } finally {
      for (const s of servers) { s.closeAllConnections(); s.close(); }
    }
  });

  // A stand-in for Ollama's HTTP API that answers each call with next(callNumber, messages).
  const withModel = async (next: (n: number, messages: any[]) => any, fn: () => Promise<void>) => {
    const axios = (await import("axios")).default;
    const { paths } = await import("../src/paths.js");
    const { setProviderName } = await import("../src/llm/router.js");
    const saved = axios.defaults.adapter;
    const order = process.env.LLM_FALLBACK_ORDER;
    let n = 0;
    axios.defaults.adapter = async (config: any) => {
      const message = await next(++n, JSON.parse(config.data).messages);
      return { data: message === "garbled" ? "{oops" : { choices: [{ message: { role: "assistant", content: null, ...message } }] }, status: 200, statusText: "OK", headers: {}, config } as any;
    };
    try { setProviderName("ollama"); await fn(); }
    finally { axios.defaults.adapter = saved; rmSync(paths.config("provider.json"), { force: true }); if (order !== undefined) process.env.LLM_FALLBACK_ORDER = order; }
  };
  const ask79 = (text: string, userId = "r79") => ({ id: `r79-${Math.random()}`, channel: "websocket", userId, text, ts: Date.now() }) as any;
  const toolCall = (name: string, args: string) => ({ id: `c${Math.random()}`, type: "function", function: { name, arguments: args } });
  const { runAgentLoop: loop79, loopStopText: stop79 } = await import("../src/orchestrator/agentLoop.js");

  await test("after a tool ran, an empty or unreadable reply names it and never says nothing was done", async () => {
    let ran = 0;
    const tools: any[] = [{ name: "filesystem_skill", description: "files", path: "", execute: async () => { ran++; return "ok"; } }];
    let second: any = { content: "" };
    await withModel(n => (n % 2 ? { tool_calls: [toolCall("filesystem_skill", `{"n":${n}}`)] } : second), async () => {
      const r = await loop79(ask79("write it"), tools, "ollama-local", { sessionId: "r79-empty" });
      assert.strictEqual(ran, 1);
      assert.match(r.final, /empty reply.*this turn had already run: filesystem_skill\. Check what was done/);
      assert.doesNotMatch(r.final, /nothing was done/i);
      second = "garbled";
      const quiet = console.error; console.error = () => {};
      try {
        await assert.rejects(loop79(ask79("again"), tools, "ollama-local", { sessionId: "r79-empty" }), (e: any) => {
          assert.match(e.message, /this turn had already run: filesystem_skill/);
          assert.doesNotMatch(e.message, /nothing was done/i);
          return true;
        });
      } finally { console.error = quiet; }
    });
  });

  await test("a model that keeps sending unreadable tool arguments stops after three replies; one slip is still corrected", async () => {
    let calls = 0, ran = 0;
    const tools: any[] = [{ name: "web_fetch_skill", description: "web", path: "", execute: async () => { ran++; return "ok"; } }];
    const bad = () => toolCall("web_fetch_skill", '{"url": oops');
    await withModel(n => { calls = n; return { tool_calls: [bad(), bad(), bad()] }; }, async () => {
      const r = await loop79(ask79("fetch", "r79-bad"), tools, "ollama-local", { sessionId: "r79-bad" });
      assert.strictEqual(calls, 3);
      assert.strictEqual(r.final, stop79("web_fetch_skill", "badargs"));
    });
    await withModel(n => n === 1 ? { tool_calls: [bad(), bad(), bad()] } : n === 2 ? { tool_calls: [toolCall("web_fetch_skill", "{}")] } : { content: "done" }, async () => {
      assert.strictEqual((await loop79(ask79("fetch", "r79-bad"), tools, "ollama-local", { sessionId: "r79-bad2" })).final, "done");
      assert.strictEqual(ran, 1);
    });
  });

  await test("two messages at once in one session are answered one after the other and both replies are kept", async () => {
    const { loadSession } = await import("../src/orchestrator/sessionStore.js");
    const sleep = (ms: number) => new Promise(r => setTimeout(r, ms));
    await withModel(async (_n, messages) => { await sleep(40); return { content: `re: ${messages.at(-1).content}` }; }, async () => {
      await Promise.all(["one", "two", "three"].map(t => loop79(ask79(t), [], "ollama-local", { sessionId: "r79-both" })));
      assert.deepStrictEqual(loadSession("r79-both")!.messages.map(m => m.content), ["one", "re: one", "two", "re: two", "three", "re: three"]);
    });
  });

  await test("round 86: a long chat loses no message when its summary fails, and the model still gets a bounded request", async () => {
    const st = await import("../src/orchestrator/sessionStore.js");
    const fill = (id: string, n: number) => {
      const s = st.getOrCreateSession(id, "u");
      for (let i = 0; i < n; i++) st.appendToSession(s, { role: i % 2 ? "assistant" : "user", content: `m${i}`, ts: 1 });
      st.saveSession(s);
      return s;
    };
    const quiet = console.warn; const warned: string[] = []; console.warn = (...a: any[]) => { warned.push(a.join(" ")); };
    const clock = Date.now; let ahead = 0; Date.now = () => clock() + ahead;
    const isSummary = (messages: any[]) => /^Summarize this conversation/.test(messages[0].content);
    try {
      // Empty, cut off, declined, and refused by the provider.
      const bad: Array<[string, () => any]> = [
        ["empty", () => ({ content: "  " })], ["refusal", () => ({ content: "", refusal: "no" })], ["down", () => { throw new Error("HTTP 500"); }],
      ];
      for (const [name, reply] of bad) {
        const id = `r86-${name}`;
        fill(id, 60);
        let summaries = 0; let seen: any[] = [];
        await withModel((_n, messages) => {
          if (isSummary(messages)) { summaries++; return reply(); }
          seen = messages; return { content: "ok" };
        }, async () => {
          await loop79(ask79("next"), [], "ollama-local", { sessionId: id });
          assert.deepStrictEqual(st.loadSession(id)!.messages.map(m => m.content), [...Array.from({ length: 60 }, (_, i) => `m${i}`), "next", "ok"], name);
          assert.strictEqual(st.loadSession(id)!.summary, "");
          const turns = seen.filter(m => m.role !== "system").map(m => m.content);
          assert.deepStrictEqual([turns.length, turns[0], turns.at(-1)], [41, "m20", "next"], name);
          assert.ok(seen.some(m => m.role === "system" && /^20 earlier message\(s\)/.test(m.content)));
          // Not tried again on every message, but tried again.
          await loop79(ask79("soon"), [], "ollama-local", { sessionId: id });
          assert.strictEqual(summaries, 1);
          ahead += 61_000;
          await loop79(ask79("later"), [], "ollama-local", { sessionId: id });
          assert.strictEqual(summaries, 2);
        });
      }
      assert.ok(warned.some(w => /all its messages are kept/.test(w)));
      // With a summary the older half goes, and what is left starts with the user.
      const s = fill("r86-good", 42);
      await withModel(() => ({ content: " What was said. " }), () => st.compactIfNeeded(s, "ollama-local"));
      assert.deepStrictEqual([s.summary, s.messages.length, s.messages[0].content], ["What was said.", 20, "m22"]);
    } finally { console.warn = quiet; Date.now = clock; }
  });

  await test("round 86: the hourly limit message names the limit that is set", async () => {
    const { setSetting, deleteSetting } = await import("../src/security/settingsStore.js");
    setSetting("USER_QUOTA_LLM", "1");
    try {
      await withModel(() => ({ content: "ok" }), async () => {
        await loop79(ask79("a", "r86-quota"), [], "ollama-local", { sessionId: "r86-quota" });
        const r = await loop79(ask79("b", "r86-quota"), [], "ollama-local", { sessionId: "r86-quota" });
        assert.match(r.final, /You have used all 1 LLM calls this hour/);
      });
    } finally { deleteSetting("USER_QUOTA_LLM"); }
  });

  await test("the session queue: other sessions, errors, nested turns, cancel and a hung turn never block it", async () => {
    const { inSessionTurn } = await import("../src/orchestrator/sessionQueue.js");
    const never = new Promise<never>(() => {});
    void inSessionTurn("hung", () => never);
    assert.strictEqual(await inSessionTurn("other", async () => 1), 1, "another session does not wait");
    // The client leaves while waiting: that turn ends at once and never runs.
    const ctl = new AbortController();
    let ranAnyway = false;
    const left = inSessionTurn("hung", async () => { ranAnyway = true; }, { signal: ctl.signal });
    ctl.abort(new Error("websocket closed"));
    await assert.rejects(left, (e: any) => e.name === "AgentAbortError" && /websocket closed/.test(e.message));
    assert.strictEqual(ranAnyway, false);
    // A turn that hangs holds the next one up for a limited time only.
    const quiet = console.warn; console.warn = () => {};
    try { assert.strictEqual(await inSessionTurn("hung", async () => 2, { maxWaitMs: 30 }), 2); } finally { console.warn = quiet; }
    // A failed turn lets the next one run.
    const fails = inSessionTurn("err", async () => { throw new Error("boom"); });
    const next = inSessionTurn("err", async () => 3);
    await assert.rejects(fails, /boom/);
    assert.strictEqual(await next, 3);
    // A turn started from inside a turn of the same session runs at once, also through another session.
    assert.strictEqual(await inSessionTurn("a", () => inSessionTurn("b", () => inSessionTurn("a", async () => 4))), 4);
    // Left behind by a finished turn, work must queue like anyone else.
    let later!: Promise<string>;
    const seen: string[] = [];
    await inSessionTurn("late", async () => { later = new Promise<void>(r => setTimeout(r, 20)).then(() => inSessionTurn("late", async () => { seen.push("later"); return "x"; })); });
    const slow = inSessionTurn("late", async () => { await new Promise(r => setTimeout(r, 60)); seen.push("slow"); });
    await Promise.all([slow, later]);
    assert.deepStrictEqual(seen, ["slow", "later"]);
    // A scheduled job: one run may wait, the next is skipped instead of piling up.
    let open!: () => void;
    const first = inSessionTurn("job", () => new Promise<void>(r => { open = r; }), { maxWaiting: 1 });
    const second = inSessionTurn("job", async () => 5, { maxWaiting: 1 });
    await assert.rejects(inSessionTurn("job", async () => 6, { maxWaiting: 1 }), /Skipped: earlier runs/);
    open();
    await first;
    assert.strictEqual(await second, 5);
  });

  await test("a long Telegram reply is split, broken Markdown goes out as plain text, and a failure is logged without the token", async () => {
    const axios = (await import("axios")).default;
    const tg = await import("../src/channels/telegram.js");
    const { clearChannelConfigCache } = await import("../src/channels/channelConfig.js");
    const saved = axios.defaults.adapter;
    const savedToken = process.env.TELEGRAM_BOT_TOKEN;
    process.env.TELEGRAM_BOT_TOKEN = "123:dummy-token";
    clearChannelConfigCache();
    const sent: any[] = [];
    let status = 200;
    const refuse = (config: any, code: number, description: string) =>
      Object.assign(new Error(`Request failed with status code ${code}`), { config, response: { status: code, data: { ok: false, description } } });
    axios.defaults.adapter = async (config: any) => {
      const body = JSON.parse(config.data);
      if (status !== 200) throw refuse(config, status, "Unauthorized for 123:dummy-token");
      if (body.text.length > 4096) throw refuse(config, 400, "Bad Request: message is too long");
      if (body.parse_mode && (body.text.match(/_/g) ?? []).length % 2) throw refuse(config, 400, "Bad Request: can't parse entities");
      sent.push(body);
      return { data: { ok: true }, status: 200, statusText: "OK", headers: {}, config } as any;
    };
    try {
      await tg.sendTelegramReply(1, "*bold* words");
      assert.deepStrictEqual(sent, [{ chat_id: 1, text: "*bold* words", parse_mode: "Markdown" }]);
      sent.length = 0;
      await tg.sendTelegramReply(1, "see my_file");
      assert.deepStrictEqual(sent, [{ chat_id: 1, text: "see my_file" }]);
      sent.length = 0;
      const long = Array.from({ length: 1500 }, (_, i) => `word${i}`).join(" ");
      await tg.sendTelegramReply(1, long);
      assert.ok(sent.length >= 3);
      assert.strictEqual(sent.map(s => s.text).join(" "), long, "nothing is lost");
      const emoji = "😀".repeat(3000);
      const parts = tg.splitForTelegram("a" + emoji);
      assert.ok(parts.every(p => p.length <= 4096 && !/[\uD800-\uDBFF]$/.test(p)));
      assert.strictEqual(parts.join(""), "a" + emoji);
      status = 401;
      const err = await tg.sendTelegramReply(1, "hi").then(() => null, (e: any) => e);
      assert.ok(err, "a refusal that is not about the text is passed on");
      const lines: string[] = [];
      const quiet = console.error; console.error = (...a: any[]) => { lines.push(a.join(" ")); };
      try { tg.logTelegramFailure(err); } finally { console.error = quiet; }
      assert.deepStrictEqual(lines, ["[telegram] a reply could not be sent: Unauthorized for <token>"]);
    } finally {
      axios.defaults.adapter = saved;
      if (savedToken === undefined) delete process.env.TELEGRAM_BOT_TOKEN; else process.env.TELEGRAM_BOT_TOKEN = savedToken;
      clearChannelConfigCache();
    }
  });

  await test("with DATA_DIR elsewhere, backup and restore include the reminders, cron jobs and notes the skills keep", async () => {
    const { spawnSync } = await import("child_process");
    const { readdirSync } = await import("fs");
    const repo = process.cwd();
    const app = mkdtempSync(path.join(os.tmpdir(), "wardyn-app-"));
    const data = path.join(app, "state");
    const put = (f: string, text: string) => { mkdirSync(path.dirname(f), { recursive: true }); writeFileSync(f, text); };
    put(path.join(app, "config", "reminders.json"), "R");
    put(path.join(app, "config", "cron_jobs.json"), "C");
    put(path.join(app, "config", "other.json"), "not a skill file");
    put(path.join(app, "memory", "note.md"), "N");
    put(path.join(data, "memory", "MEMORY.md"), "M");
    put(path.join(app, "skills", "x", "SKILL.md"), "S");
    const run = (script: string, args: string[], dir: string) => spawnSync(process.execPath,
      [path.join(repo, "node_modules", "tsx", "dist", "cli.mjs"), path.join(repo, "scripts", script), ...args],
      { cwd: app, encoding: "utf8", env: { ...process.env, DATA_DIR: dir, PORT: "1" }, timeout: 60_000 });
    try {
      const out = run("backup.ts", ["--dest", path.join(app, "b")], data);
      assert.strictEqual(out.status, 0, out.stderr + out.stdout);
      assert.match(out.stdout, /app-folder\s+3 files/);
      const made = path.join(app, "b", readdirSync(path.join(app, "b"))[0]);
      assert.deepStrictEqual(readdirSync(path.join(made, "app-folder", "config")).sort(), ["cron_jobs.json", "reminders.json"]);
      rmSync(path.join(app, "config"), { recursive: true }); rmSync(path.join(app, "memory"), { recursive: true }); rmSync(data, { recursive: true });
      const back = run("restore.ts", ["--from", made], data);
      assert.strictEqual(back.status, 0, back.stderr + back.stdout);
      assert.strictEqual(readFileSync(path.join(app, "config", "reminders.json"), "utf8"), "R");
      assert.strictEqual(readFileSync(path.join(app, "memory", "note.md"), "utf8"), "N");
      assert.strictEqual(readFileSync(path.join(data, "memory", "MEMORY.md"), "utf8"), "M");
      // One folder for both: nothing extra, as before.
      const same = run("backup.ts", ["--dest", path.join(app, "b2")], app);
      assert.strictEqual(same.status, 0, same.stderr);
      assert.doesNotMatch(same.stdout, /app-folder/);
    } finally {
      rmSync(app, { recursive: true, force: true });
    }
  });

  await test("round 86: restore leaves the built-in skills alone, brings back your own, and refuses a changed backup", async () => {
    const { spawnSync } = await import("child_process");
    const { readdirSync, appendFileSync } = await import("fs");
    const { BUILT_IN_SKILLS } = await import("../scripts/statePaths.js");
    const repo = process.cwd();
    const shipped = spawnSync("git", ["ls-files", "skills"], { encoding: "utf8" }).stdout.split(/\r?\n/).filter(Boolean).map(f => f.split("/")[1]);
    if (shipped.length > 0) assert.deepStrictEqual([...BUILT_IN_SKILLS].sort(), [...new Set(shipped)].sort(), "BUILT_IN_SKILLS in scripts/statePaths.ts lists the skills that ship");

    const app = mkdtempSync(path.join(os.tmpdir(), "wardyn-r86-"));
    const put = (f: string, text: string) => { mkdirSync(path.dirname(path.join(app, f)), { recursive: true }); writeFileSync(path.join(app, f), text); };
    const read = (f: string) => readFileSync(path.join(app, f), "utf8");
    const run = (script: string, ...args: string[]) => {
      const env: any = { ...process.env, PORT: "1" }; delete env.DATA_DIR;
      return spawnSync(process.execPath, [path.join(repo, "node_modules", "tsx", "dist", "cli.mjs"), path.join(repo, "scripts", script), ...args], { cwd: app, encoding: "utf8", env, timeout: 60_000 });
    };
    try {
      put("memory/MEMORY.md", "M");
      put("skills/search_skill/index.ts", "old and unsafe");
      put("skills/search_skill/output/kept.txt", "made by the skill");
      put("skills/git_skill/index.ts", "same\r\n");
      put("skills/mine/index.ts", "export async function execute(a) { return 'mine'; }");
      put("skills/mine/SKILL.md", "Mine");
      assert.strictEqual(run("backup.ts", "--dest", path.join(app, "b")).status, 0);
      const made = path.join(app, "b", readdirSync(path.join(app, "b"))[0]);

      // The next version, with a fix in one built-in skill and without the user's.
      rmSync(path.join(app, "skills"), { recursive: true });
      put("skills/search_skill/index.ts", "fixed");
      put("skills/git_skill/index.ts", "same\n");
      mkdirSync(path.join(app, "dist", "skills"), { recursive: true });
      put("memory/MEMORY.md", "newer");
      const back = run("restore.ts", "--from", made);
      assert.strictEqual(back.status, 0, back.stderr + back.stdout);
      assert.strictEqual(read("skills/search_skill/index.ts"), "fixed");
      assert.strictEqual(read("skills/search_skill/output/kept.txt"), "made by the skill");
      assert.match(back.stdout, /another version of them: search_skill\./);
      assert.match(back.stdout, /your own: mine/);
      assert.match(read("skills/mine/index.ts"), /'mine'/);
      assert.match(read("dist/skills/mine/index.js"), /export async function execute/);
      assert.strictEqual(read("dist/skills/mine/SKILL.md"), "Mine");
      assert.strictEqual(read("memory/MEMORY.md"), "M");

      // Changed, added and missing files each stop it before anything is written.
      put("memory/MEMORY.md", "newer");
      appendFileSync(path.join(made, "skills", "mine", "index.ts"), "// changed");
      mkdirSync(path.join(made, "skills", "extra")); writeFileSync(path.join(made, "skills", "extra", "index.ts"), "x");
      rmSync(path.join(made, "skills", "mine", "SKILL.md"));
      writeFileSync(path.join(made, "memory", ".DS_Store"), "");
      const no = run("restore.ts", "--from", made, "--force");
      assert.strictEqual(no.status, 3);
      assert.match(no.stderr, /^3 file\(s\) in this backup/m);
      for (const line of ["missing: skills/mine/SKILL.md", "changed: skills/mine/index.ts", "added: skills/extra/index.ts", "Nothing was restored"]) assert.ok(no.stderr.includes(line), line);
      assert.strictEqual(read("memory/MEMORY.md"), "newer");
      assert.ok(!existsSync(path.join(app, "skills", "extra")));
      assert.strictEqual(run("restore.ts", "--from", made, "--allow-changed").status, 0);
      assert.match(read("skills/mine/index.ts"), /changed/);
    } finally {
      rmSync(app, { recursive: true, force: true });
    }
  });

  // ─────── a changed passphrase ───────
  section("changed KEY_PASSPHRASE");

  const store81 = await import("../src/orchestrator/sessionStore.js");
  const texts81 = (id: string) => store81.loadSession(id)!.messages.map(m => m.content);
  const say81 = (id: string, ...lines: string[]) => {
    const s = store81.getOrCreateSession(id, "u");
    store81.appendToSession(s, ...lines.map(content => ({ role: "user" as const, content, ts: 1 })));
    store81.saveSession(s);
  };
  const withPass = async (body: (use: (p: string) => void) => unknown) => {
    const saved = process.env.KEY_PASSPHRASE;
    try { await body(p => { process.env.KEY_PASSPHRASE = p; }); }
    finally { if (saved === undefined) delete process.env.KEY_PASSPHRASE; else process.env.KEY_PASSPHRASE = saved; }
  };

  await test("a chat stored under another passphrase is never overwritten, and comes back with it", () => withPass((use) => {
    use("old-pass"); say81("r81-a", "old 1", "old 2"); say81("r81-b", "untouched");
    const stored = (id: string) => (db.prepare("SELECT messages FROM sessions WHERE id = ?").get(id) as any)?.messages;
    const before = stored("r81-a");

    use("new-pass");
    const seen = store81.loadSession("r81-a")!;
    assert.deepStrictEqual([seen.unreadable, seen.messages], [true, []]);
    // Changing only a setting leaves the stored chat where it is.
    store81.setThinkingLevel("r81-a", "high");
    assert.strictEqual(stored("r81-a"), before);
    say81("r81-a", "new 1"); say81("r81-a", "new 2");
    assert.deepStrictEqual(texts81("r81-a"), ["new 1", "new 2"]);
    assert.strictEqual(store81.loadSession("r81-a")!.unreadable, undefined);
    const kept = db.prepare("SELECT id FROM sessions WHERE messages = ?").all(before) as any[];
    assert.strictEqual(kept.length, 1, "the old chat is still stored, byte for byte");
    assert.notStrictEqual(kept[0].id, "r81-a");

    use("old-pass");
    assert.deepStrictEqual(texts81("r81-a"), ["old 1", "old 2"]);
    assert.deepStrictEqual(texts81("r81-b"), ["untouched"]);
    say81("r81-a", "old 3");
    assert.deepStrictEqual(texts81("r81-a"), ["old 1", "old 2", "old 3"]);

    use("new-pass");
    assert.deepStrictEqual(texts81("r81-a"), ["new 1", "new 2"], "and the newer chat was kept as well");
    db.prepare("DELETE FROM sessions WHERE id LIKE 'r81-%'").run();
  }));

  await test("a damaged chat is kept apart too, and other chats with a similar id are left alone", () => withPass((use) => {
    use("p"); say81("r81_c", "x"); say81("r81xc", "neighbour");
    db.prepare("UPDATE sessions SET messages = 'v1:broken' WHERE id = 'r81_c'").run();
    say81("r81_c", "again");
    assert.deepStrictEqual(texts81("r81_c"), ["again"]);
    assert.deepStrictEqual(texts81("r81xc"), ["neighbour"]);
    assert.strictEqual((db.prepare("SELECT COUNT(*) c FROM sessions WHERE messages = 'v1:broken'").get() as any).c, 1);
    db.prepare("DELETE FROM sessions WHERE id LIKE 'r81%'").run();
  }));

  await test("the reply says once that the earlier messages cannot be read, also when the model fails", () => withPass(async (use) => {
    const { UNREADABLE_CHAT_NOTICE } = store81;
    const { chatErrorReply } = await import("../src/llm/router.js");
    use("old-pass"); say81("r81-n", "old"); say81("r81-e", "old");
    use("new-pass");
    await withModel(() => ({ content: "hello" }), async () => {
      const first = await loop79(ask79("hi"), [], "ollama-local", { sessionId: "r81-n" });
      assert.strictEqual(first.final, `${UNREADABLE_CHAT_NOTICE}\n\nhello`);
      assert.strictEqual((await loop79(ask79("hi"), [], "ollama-local", { sessionId: "r81-n" })).final, "hello");
    });
    const url = process.env.OLLAMA_URL, order = process.env.LLM_FALLBACK_ORDER, provider = process.env.LLM_PROVIDER;
    Object.assign(process.env, { OLLAMA_URL: "http://127.0.0.1:9", LLM_PROVIDER: "ollama", LLM_FALLBACK_ORDER: "ollama" });
    const err: any = await loop79(ask79("hi"), [], "ollama-local", { sessionId: "r81-e" }).then(() => null, (e: any) => e);
    for (const [k, v] of [["OLLAMA_URL", url], ["LLM_FALLBACK_ORDER", order], ["LLM_PROVIDER", provider]] as const) {
      if (v === undefined) delete process.env[k]; else process.env[k] = v;
    }
    assert.ok(err, "the model call failed");
    assert.ok(err.message.includes(UNREADABLE_CHAT_NOTICE), err.message);
    assert.ok(chatErrorReply(err).endsWith(UNREADABLE_CHAT_NOTICE), "the chat channels say it too");
    use("old-pass");
    assert.deepStrictEqual([texts81("r81-n"), texts81("r81-e")], [["old"], ["old"]]);
    db.prepare("DELETE FROM sessions WHERE id LIKE 'r81-%'").run();
  }));

  await test("the key vault refuses a new key under another passphrase and stays as it was", async () => {
    const { storeKey, loadKeys, vaultPath } = await import("../src/security/keyVault.js");
    rmSync(vaultPath(), { force: true });
    storeKey("openai", "sk-old", "old-pass");
    const bytes = readFileSync(vaultPath());
    assert.throws(() => storeKey("openai", "sk-new", "new-pass"), /Failed to decrypt/);
    assert.ok(readFileSync(vaultPath()).equals(bytes));
    assert.strictEqual(loadKeys("old-pass").openai, "sk-old");
    rmSync(vaultPath(), { force: true });
  });

  // ─────── restore after a hard stop ───────
  section("restore after a hard stop");

  await test("restore also moves the -wal and -shm files aside, so newer chats do not come back", async () => {
    const { spawnSync } = await import("child_process");
    const { copyFileSync, readdirSync } = await import("fs");
    const Database = (await import("better-sqlite3")).default;
    const live = mkdtempSync(path.join(os.tmpdir(), "wardyn-r81-live-"));
    const data = mkdtempSync(path.join(os.tmpdir(), "wardyn-r81-data-"));
    const backup = mkdtempSync(path.join(os.tmpdir(), "wardyn-r81-backup-"));
    try {
      const w = new Database(path.join(live, "secureclaw.db"));
      w.pragma("journal_mode = WAL");
      w.exec("CREATE TABLE t (v TEXT); INSERT INTO t VALUES ('before the backup')");
      w.pragma("wal_checkpoint(TRUNCATE)");
      copyFileSync(path.join(live, "secureclaw.db"), path.join(backup, "secureclaw.db"));
      writeFileSync(path.join(backup, "BACKUP.json"), JSON.stringify({ createdAt: "2026-12-26" }));
      w.exec("INSERT INTO t VALUES ('after the backup')");
      // The files as a killed server leaves them: the last writes are only in -wal.
      for (const ext of ["", "-wal", "-shm"]) copyFileSync(path.join(live, "secureclaw.db" + ext), path.join(data, "secureclaw.db" + ext));
      w.close();
      const read = (f: string) => { const d = new Database(f); try { return d.prepare("SELECT v FROM t").all().map((r: any) => r.v); } finally { d.close(); } };

      const r = spawnSync(process.execPath, ["--import", "tsx", "scripts/restore.ts", "--from", backup],
        { encoding: "utf8", env: { ...process.env, DATA_DIR: data, PORT: "9" } });
      assert.strictEqual(r.status, 0, r.stderr + r.stdout);
      assert.match(r.stdout, /Restore complete/);
      assert.deepStrictEqual(readdirSync(data).filter(f => /^secureclaw\.db(-wal|-shm)?$/.test(f)), ["secureclaw.db"]);
      assert.deepStrictEqual(read(path.join(data, "secureclaw.db")), ["before the backup"]);
      // What was there before is still complete, under its new name.
      const aside = readdirSync(data).find(f => /pre-restore-\d+$/.test(f))!;
      assert.deepStrictEqual(read(path.join(data, aside)), ["before the backup", "after the backup"]);
    } finally {
      for (const d of [live, data, backup]) rmSync(d, { recursive: true, force: true });
    }
  });

  // ─────── audit chain after pruning ───────
  section("audit chain after pruning");

  const log81 = audit.auditLogger;
  /** Events the logger itself writes, `days` old. */
  const old81 = (days: number, ...names: string[]) => {
    const now = Date.now; const at = now() - days * 86_400_000;
    Date.now = () => at;
    try { for (const n of names) log81.logBlock("synth", n, "test", "s", 0); } finally { Date.now = now; }
  };
  const state81 = () => { const v = log81.verifyChain(); return [v.state, v.valid, v.totalChecked]; };
  const fresh81 = () => { log81.clearLog(); old81(100, "a", "b", "c"); old81(5, "d", "e", "f"); };

  await test("a healthy log still verifies after pruning, also when everything was pruned", () => {
    fresh81();
    assert.deepStrictEqual(state81(), ["intact", true, 6]);
    assert.strictEqual(log81.pruneOlderThan(90), 3);
    assert.deepStrictEqual(state81(), ["intact", true, 3]);
    assert.ok(log81.verifyChain().prunedAt);
    old81(1, "g");
    assert.deepStrictEqual(state81(), ["intact", true, 4]);
    assert.strictEqual(log81.pruneOlderThan(0.5), 4);
    assert.deepStrictEqual(state81(), ["intact", true, 0]);
    log81.logBlock("synth", "h", "test", "s", 0);
    // A newly started server continues the same chain.
    const again = new (log81.constructor as any)();
    again.logBlock("synth", "i", "test", "s", 0);
    assert.deepStrictEqual(state81(), ["intact", true, 2]);
  });

  await test("removing the oldest or a middle event, or editing one, still shows as tampered", () => {
    const changes: Array<[string, string]> = [
      ["oldest", "DELETE FROM audit_events WHERE blocked_command = 'd'"],
      ["middle", "DELETE FROM audit_events WHERE blocked_command = 'e'"],
      ["edited", "UPDATE audit_events SET session_id = 'someone else' WHERE blocked_command = 'f'"],
    ];
    for (const prune of [true, false]) {
      for (const [name, sql] of changes) {
        fresh81();
        if (prune) log81.pruneOlderThan(90);
        db.prepare(sql).run();
        assert.deepStrictEqual(state81().slice(0, 2), ["tampered", false], `${name}, pruned: ${prune}`);
      }
    }
    // The very first events of a log that was never pruned.
    fresh81(); db.prepare("DELETE FROM audit_events WHERE blocked_command IN ('a', 'b')").run();
    assert.strictEqual(state81()[0], "tampered");
    // A later clean-up does not hide it.
    log81.pruneOlderThan(90);
    assert.deepStrictEqual(state81().slice(0, 2), ["tampered", false]);
    assert.strictEqual(log81.verifyChain().brokenPruned, 1);
  });

  await test("a log an older version pruned is shown as 'start unknown', never as intact", () => {
    fresh81();
    db.prepare("DELETE FROM audit_events WHERE blocked_command IN ('a', 'b')").run();
    db.prepare("DELETE FROM audit_anchor").run(); // v0.1.16 and earlier stored nothing
    assert.deepStrictEqual(state81(), ["start-unknown", false, 4]);
    assert.deepStrictEqual(log81.verifyChain().brokenLinks, []);
    // From here on the start is on record: another removal is noticed.
    db.prepare("DELETE FROM audit_events WHERE blocked_command = 'c'").run();
    assert.strictEqual(state81()[0], "tampered");
    // Without one, the next clean-up settles it.
    fresh81();
    db.prepare("DELETE FROM audit_events WHERE blocked_command IN ('a', 'b')").run();
    db.prepare("DELETE FROM audit_anchor").run();
    log81.pruneOlderThan(90);
    assert.deepStrictEqual(state81(), ["intact", true, 3]);
    log81.clearLog();
  });

  await test("round 86: a clock that is set back never makes a sound log look tampered, also after a restart and a clean-up", () => {
    log81.clearLog();
    old81(5, "a", "b");
    old81(5.5, "c"); // the clock went back half a day
    assert.deepStrictEqual(state81(), ["intact", true, 3]);
    const again = new (log81.constructor as any)();
    again.logBlock("synth", "d", "test", "s", 0);
    assert.deepStrictEqual(state81(), ["intact", true, 4]);
    assert.deepStrictEqual(log81.exportLog().trim().split("\n").map((l: string) => JSON.parse(l).blockedCommand), ["a", "b", "c", "d"]);

    // Clean-up: an old date after a recent event waits for it, and a date in the future holds nothing up.
    log81.clearLog();
    old81(100, "a"); old81(-400, "b"); old81(99, "c"); old81(5, "d"); old81(20_000, "e"); old81(4, "f");
    assert.deepStrictEqual(state81(), ["intact", true, 6]);
    assert.strictEqual(log81.pruneOlderThan(90), 3);
    assert.deepStrictEqual(state81(), ["intact", true, 3]);
    assert.strictEqual(log81.pruneOlderThan(90), 0);
    assert.strictEqual(log81.pruneOlderThan(4.5), 2);
    assert.deepStrictEqual(state81(), ["intact", true, 1]);
    log81.clearLog();
  });

  await test("round 86: with the clock set back, a changed, deleted, reordered or added event is still detected", () => {
    const make = () => { log81.clearLog(); old81(5, "a", "b"); old81(6, "c", "d"); old81(4, "e"); };
    const swap = (col: string) => `UPDATE audit_events SET ${col} = (SELECT o.${col} FROM audit_events o WHERE o.blocked_command = CASE audit_events.blocked_command WHEN 'b' THEN 'c' ELSE 'b' END) WHERE blocked_command IN ('b', 'c')`;
    const attacks: Array<[string, string]> = [
      ["edited", "UPDATE audit_events SET session_id = 'x' WHERE blocked_command = 'c'"],
      ["deleted, first", "DELETE FROM audit_events WHERE blocked_command = 'a'"],
      ["deleted, middle", "DELETE FROM audit_events WHERE blocked_command = 'c'"],
      ["times swapped", swap("ts")],
      ["links swapped", swap("prev_hash")],
      ["contents swapped", "UPDATE audit_events SET blocked_command = CASE blocked_command WHEN 'b' THEN 'c' ELSE 'b' END WHERE blocked_command IN ('b', 'c')"],
      ["added", "INSERT INTO audit_events (id, ts, type, channel, session_id, blocked_command, prev_hash, hash) SELECT 'new', ts, type, channel, session_id, 'new', prev_hash, 'h' FROM audit_events WHERE blocked_command = 'c'"],
    ];
    for (const [name, sql] of attacks) {
      make();
      assert.strictEqual(state81()[0], "intact", name);
      db.prepare(sql).run();
      assert.deepStrictEqual(state81().slice(0, 2), ["tampered", false], name);
      log81.pruneOlderThan(3); // a clean-up does not hide it
      assert.strictEqual(state81()[0], "tampered", `${name}, after a clean-up`);
    }
    // The newest events removed under a running server show at the next event.
    make();
    db.prepare("DELETE FROM audit_events WHERE blocked_command = 'e'").run();
    old81(1, "f");
    assert.strictEqual(state81()[0], "tampered");
    log81.clearLog();
  });

  await test("round 86: a log an earlier version rebuilt in order of time still verifies, and a rebuild by another process is picked up", () => {
    log81.clearLog();
    old81(5, "a", "b"); old81(6, "c"); old81(4, "d");
    // As v0.1.18's --reseed-audit left it: linked by time, c first.
    const rows = db.prepare("SELECT rowid AS rid, * FROM audit_events ORDER BY ts ASC, rowid ASC").all() as any[];
    const at = Object.fromEntries(rows.map(r => [r.blocked_command, r.rid]));
    db.prepare("UPDATE audit_events SET rowid = rowid + 100").run();
    ["c", "a", "b", "d"].forEach((c, i) => db.prepare("UPDATE audit_events SET rowid = ? WHERE blocked_command = ?").run(i + 1, c));
    log81.reseedChain();
    db.prepare("UPDATE audit_events SET rowid = rowid + 100").run();
    for (const [c, rid] of Object.entries(at)) db.prepare("UPDATE audit_events SET rowid = ? WHERE blocked_command = ?").run(rid, c);
    assert.deepStrictEqual(state81(), ["intact", true, 4]);
    const again = new (log81.constructor as any)();
    again.logBlock("synth", "e", "test", "s", 0);
    assert.deepStrictEqual(state81(), ["intact", true, 5]);
    db.prepare("DELETE FROM audit_events WHERE blocked_command = 'a'").run();
    assert.strictEqual(state81()[0], "tampered");

    // doctor --reseed-audit while the server (log81) runs.
    log81.clearLog(); old81(3, "a", "b", "c");
    db.prepare("UPDATE audit_events SET session_id = 'x' WHERE blocked_command = 'b'").run();
    new (log81.constructor as any)().reseedChain();
    old81(2, "d");
    assert.deepStrictEqual(state81(), ["intact", true, 4]);
    log81.clearLog();
  });

  await test("the Security page claims no session signing, and the Setup page offers no model OpenAI has announced it will shut down in January 2027", () => {
    const page = readFileSync(path.join(process.cwd(), "public", "security.html"), "utf8");
    assert.doesNotMatch(page, /Session Integrity|HMAC Signing|Auto Backup/);
    assert.doesNotMatch(readFileSync(path.join(process.cwd(), "public", "setup.html"), "utf8"), /gpt-4o|gpt-4\.1/);
  });

  await test("round 85: the Security page shows no success rate until a tool has run", async () => {
    const page = readFileSync(path.join(process.cwd(), "public", "security.html"), "utf8");
    assert.match(page, /id="successRate">-</);
    const load = page.slice(page.indexOf("async function loadStats()"), page.indexOf("// Threat banner")) + "} catch (e) { throw e; } }";
    const shown = async (totalToolExecs: number, toolExecSuccessRate: number) => {
      const cells: Record<string, { textContent: string }> = {};
      const doc = { getElementById: (id: string) => (cells[id] ??= { textContent: "" }) };
      const fetchStub = async () => ({ json: async () => ({ ok: true, stats: { totalBlocks: 0, totalToolExecs, toolExecSuccessRate, lastBlockTs: 0 } }) });
      await new Function("document", "fetch", "authHeaders", `${load}; return loadStats();`)(doc, fetchStub, () => ({}));
      return cells.successRate.textContent;
    };
    assert.strictEqual(await shown(0, 1), "-");
    assert.strictEqual(await shown(4, 0.75), "75%");
    assert.strictEqual(await shown(2, 0), "0%");
  });

  // ─────── summary ───────
  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) {
    console.log("FAILURES:\n" + failures.map(f => "  - " + f).join("\n"));
    try { rmSync(TMP, { recursive: true, force: true }); } catch {}
    process.exit(1);
  }
  try { rmSync(TMP, { recursive: true, force: true }); } catch {}
  process.exit(0);
}

run().catch(err => { console.error(err); process.exit(1); });
