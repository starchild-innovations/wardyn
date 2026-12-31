#!/usr/bin/env tsx
/**
 * Wardyn doctor (npm run doctor) — validate install state.
 *
 * Runs a battery of checks, prints pass/warn/fail, exits non-zero on any
 * FAIL. Designed to be safe to run anytime (no mutating operations).
 *
 *   npm run doctor
 *   npm run doctor -- --json
 *   npm run doctor -- --reseed-audit   # rewrites the audit chain from GENESIS (also while Wardyn runs)
 */
import { existsSync, statSync, readdirSync, readFileSync } from "fs";
import path from "path";
import dotenv from "dotenv";
import { getDb, closeDb } from "../src/db.js";
import { auditLogger } from "../src/security/auditLog.js";
import { loadKeys, vaultPath } from "../src/security/keyVault.js";
import { paths } from "../src/paths.js";
import { loadChannelConfig } from "../src/channels/channelConfig.js";
import { loadSkills } from "../src/skills/loader.js";
import { getProviderName, getModelConfig } from "../src/llm/router.js";
import { buildProblem } from "./buildStamp.mjs";
import { getHeartbeatHealth } from "../src/orchestrator/heartbeat.js";
import { assertProdAuthConfig, weakCookieSecretWarning } from "../src/security/auth.js";

dotenv.config();

type Level = "ok" | "warn" | "fail" | "skip";
interface Check { name: string; level: Level; detail: string; }
const results: Check[] = [];
const push = (name: string, level: Level, detail: string) => results.push({ name, level, detail });

function check(name: string, fn: () => { level: Level; detail: string } | Promise<{ level: Level; detail: string }>) {
  return Promise.resolve(fn()).then(r => push(name, r.level, r.detail), e => push(name, "fail", e.message));
}

function fmtBytes(n: number): string {
  const u = ["B", "KB", "MB", "GB"]; let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(1)} ${u[i]}`;
}

async function main() {
  // The app's own files (package.json) are under APP_ROOT; everything the
  // server writes is under DATA_DIR, through the same paths module it uses.
  const appRoot = paths.appRoot;

  if (process.argv.includes("--reseed-audit")) {
    const { fixed, total } = auditLogger.reseedChain();
    console.log(`audit chain reseed: rewrote ${fixed}/${total} event(s) from GENESIS`);
    closeDb();
    process.exit(0);
  }

  await check("working dir", () => {
    const pkg = path.join(appRoot, "package.json");
    if (!existsSync(pkg)) return { level: "fail", detail: `no package.json at ${appRoot}` };
    const j = JSON.parse(readFileSync(pkg, "utf8"));
    return { level: "ok", detail: `${j.name} v${j.version}` };
  });

  // The line above is the source's version; npm start runs the built files.
  await check("build", () => {
    const problem = buildProblem(appRoot);
    return problem ? { level: "fail", detail: problem } : { level: "ok", detail: "dist/ matches the source" };
  });

  await check("node version", () => {
    const major = Number(process.versions.node.split(".")[0]);
    if (major < 20) return { level: "fail", detail: `node ${process.versions.node} (<20)` };
    if (major !== 22 && major !== 24) return { level: "warn", detail: `node ${process.versions.node} (use 22 or 24)` };
    return { level: "ok", detail: `node ${process.versions.node}` };
  });

  await check("data dir", () => {
    const d = paths.data();
    if (!existsSync(d)) return { level: "warn", detail: `${d} missing — will be created on first start` };
    return { level: "ok", detail: d };
  });

  await check("sqlite database", () => {
    try {
      const db = getDb();
      const n = (db.prepare("SELECT COUNT(*) c FROM sessions").get() as any).c;
      const dbFile = paths.data("secureclaw.db");
      const size = existsSync(dbFile) ? fmtBytes(statSync(dbFile).size) : "?";
      return { level: "ok", detail: `${n} sessions, db=${size}` };
    } catch (e: any) { return { level: "fail", detail: e.message }; }
  });

  await check("audit chain", () => {
    try {
      const r = auditLogger.verifyChain();
      if (r.state === "tampered") {
        const pruned = r.brokenPruned > 0 ? `, and ${r.brokenPruned} in events since pruned` : "";
        return { level: "fail", detail: `${r.brokenLinks.length} broken link(s) of ${r.totalChecked}${pruned}` };
      }
      if (r.state === "start-unknown") {
        return { level: "warn", detail: `${r.totalChecked} events, consistent, but older ones were removed and there is no record of whether the clean-up of an earlier version did it` };
      }
      if (r.totalChecked === 0) return { level: "ok", detail: "no events yet" };
      return { level: "ok", detail: `${r.totalChecked} events, chain valid` };
    } catch (e: any) { return { level: "fail", detail: e.message }; }
  });

  await check("key vault", () => {
    const vault = vaultPath();
    if (!existsSync(vault)) return { level: "warn", detail: "not initialized — run npm run store-key" };
    const pp = process.env.KEY_PASSPHRASE;
    if (!pp) return { level: "warn", detail: "KEY_PASSPHRASE not set — vault cannot be read" };
    try {
      const keys = loadKeys(pp);
      // The vault also holds channel tokens and Wardyn's own signing key.
      const names = ["openai", "anthropic"].filter(k => !!keys[k]);
      const active = getProviderName();
      if (active !== "ollama" && !names.includes(active)) {
        const others = names.length ? ` (stored: ${names.join(", ")})` : "";
        return { level: "warn", detail: `no key stored for ${active}, the active provider${others}. Add it on the Setup page, or run npm run store-key` };
      }
      return { level: "ok", detail: `${names.length} provider key(s): ${names.join(", ") || "(none; Ollama needs none)"}` };
    } catch (e: any) { return { level: "fail", detail: `decrypt failed: ${e.message}` }; }
  });

  await check("llm provider", () => {
    const p = getProviderName();
    const models = getModelConfig();
    return { level: "ok", detail: `${p} (model=${models[p] ?? "?"})` };
  });

  // The same check the gateway makes at startup, so doctor never says "ok"
  // (or only warns) where the gateway would refuse to start.
  await check("startup secrets", () => {
    try {
      assertProdAuthConfig();
    } catch (e: any) {
      return { level: "fail", detail: `${String(e.message).replace(/^\[startup\] /, "")} — the gateway will not start` };
    }
    const weak = weakCookieSecretWarning();
    if (weak) return { level: "warn", detail: weak };
    return { level: "ok", detail: "API_TOKEN, KEY_PASSPHRASE and COOKIE_SECRET set" };
  });

  await check("channels", () => {
    const cfg = loadChannelConfig();
    const active: string[] = [];
    if (cfg.telegram?.botToken) active.push("telegram");
    if (cfg.discord?.botToken) active.push("discord");
    if (cfg.slack?.botToken) active.push("slack");
    if (process.env.WHATSAPP_ENABLED === "1") active.push("whatsapp(opt-in)");
    if (active.length === 0) return { level: "warn", detail: "no channels configured" };
    return { level: "ok", detail: active.join(", ") };
  });

  await check("skills", () => {
    try {
      const s = loadSkills();
      const missingExec = s.filter(x => !x.execute).map(x => x.name);
      if (missingExec.length > 0) return { level: "warn", detail: `${s.length} loaded, ${missingExec.length} without execute(): ${missingExec.slice(0,5).join(", ")}` };
      return { level: "ok", detail: `${s.length} skills loaded` };
    } catch (e: any) { return { level: "fail", detail: e.message }; }
  });

  await check("browser skill", async () => {
    const { chromium } = await import("playwright");
    if (existsSync(chromium.executablePath())) return { level: "ok", detail: "Chromium installed" };
    return { level: "warn", detail: "Chromium is not installed, so the browser skill cannot run: npx playwright install chromium" };
  });

  await check("signing keypair", () => {
    const pp = process.env.KEY_PASSPHRASE;
    if (!pp) return { level: "warn", detail: "KEY_PASSPHRASE not set — cannot inspect vault" };
    try {
      const keys = loadKeys(pp);
      const hasPriv = !!keys["_signing:private"];
      const hasPub = !!keys["_signing:public"];
      if (hasPriv && hasPub) return { level: "ok", detail: "Ed25519 keypair in vault" };
      return { level: "warn", detail: "not generated (gateway creates on first boot)" };
    } catch (e: any) { return { level: "fail", detail: `vault read failed: ${e.message}` }; }
  });

  await check("memory files", () => {
    const memDir = paths.memory();
    if (!existsSync(memDir)) return { level: "warn", detail: "memory/ missing" };
    const soul = existsSync(path.join(memDir, "SOUL.md"));
    const memory = existsSync(path.join(memDir, "MEMORY.md"));
    if (!soul) return { level: "warn", detail: "SOUL.md missing" };
    if (!memory) return { level: "warn", detail: "MEMORY.md missing" };
    return { level: "ok", detail: "SOUL.md + MEMORY.md present" };
  });

  await check("disk usage", () => {
    let total = 0, files = 0;
    const walk = (p: string) => {
      try {
        for (const e of readdirSync(p, { withFileTypes: true })) {
          if (e.name === "node_modules" || e.name === ".git") continue;
          const full = path.join(p, e.name);
          if (e.isDirectory()) walk(full);
          else { try { total += statSync(full).size; files++; } catch {} }
        }
      } catch {}
    };
    // With DATA_DIR set the database folder is DATA_DIR itself, which holds the
    // others: walk each folder once.
    const dirs = [paths.data(), paths.logs(), paths.sessions(), paths.uploads(), paths.output(), paths.backups()];
    const inside = (d: string, root: string) => d !== root && d.startsWith(root + path.sep);
    for (const dir of new Set(dirs)) {
      if (dirs.some(root => inside(dir, root))) continue;
      if (existsSync(dir)) walk(dir);
    }
    return { level: "ok", detail: `${files} files, ${fmtBytes(total)}` };
  });

  await check("uploads dir", () => {
    const d = paths.uploads();
    if (!existsSync(d)) return { level: "ok", detail: "not yet created" };
    const files = readdirSync(d).length;
    return { level: "ok", detail: `${files} pending upload(s)` };
  });

  await check("heartbeat liveness", () => {
    // getHeartbeatHealth tracks state in the gateway's running process. The
    // doctor is a separate process so it sees an empty map; this check is
    // primarily useful when the gateway routes /api/heartbeat/health, but
    // we still surface a friendly status.
    try {
      const jobs = getHeartbeatHealth();
      if (jobs.length === 0) return { level: "ok", detail: "no in-process job runs yet — query /api/heartbeat/health on the live gateway" };
      const stalled = jobs.filter(j => j.stalled);
      if (stalled.length > 0) {
        return { level: "warn", detail: `${stalled.length} stalled: ${stalled.map(s => `${s.name} (${s.stallReason})`).join("; ")}` };
      }
      return { level: "ok", detail: `${jobs.length} job(s) tracked, none stalled` };
    } catch (e: any) { return { level: "warn", detail: e.message }; }
  });

  await check("quota tracker", () => {
    try {
      const db = getDb();
      const recent = (db.prepare(
        "SELECT COUNT(*) c FROM quota_events WHERE ts > ?"
      ).get(Date.now() - 3600_000) as any).c;
      return { level: "ok", detail: `${recent} quota event(s) in last hour` };
    } catch (e: any) { return { level: "warn", detail: e.message }; }
  });

  const json = process.argv.includes("--json");
  if (json) {
    console.log(JSON.stringify(results, null, 2));
  } else {
    const icons: Record<Level, string> = { ok: "[ OK ]", warn: "[WARN]", fail: "[FAIL]", skip: "[SKIP]" };
    console.log("\nWardyn doctor\n");
    for (const r of results) {
      console.log(`  ${icons[r.level]}  ${r.name.padEnd(22)}  ${r.detail}`);
    }
    const pass = results.filter(r => r.level === "ok").length;
    const warn = results.filter(r => r.level === "warn").length;
    const fail = results.filter(r => r.level === "fail").length;
    console.log(`\n  summary: ${pass} ok, ${warn} warn, ${fail} fail\n`);
  }

  closeDb();
  process.exit(results.some(r => r.level === "fail") ? 1 : 0);
}

main().catch(err => {
  console.error("doctor crashed:", err);
  process.exit(2);
});
