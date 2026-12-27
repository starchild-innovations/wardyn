/**
 * Installing skills: what the approval page shows is what runs, a build never
 * touches the installed skills, and a package from a URL cannot be steered to
 * a private address.
 *
 * Run: npx tsx tests/skills.test.ts
 */

import assert from "assert";
import fs from "fs";
import http from "http";
import os from "os";
import path from "path";
import { createHash } from "crypto";

// Throwaway state and a stand-in model. Set before anything opens the database.
process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "wardyn-skills-"));
fs.mkdirSync(path.join(process.env.DATA_DIR, "config"));
process.env.NODE_ENV = "test";
process.env.KEY_PASSPHRASE = "skills-test";
process.env.LLM_PROVIDER = "ollama";
process.env.LLM_FALLBACK_ORDER = "ollama";

let passed = 0;
let failed = 0;

async function test(name: string, fn: () => void | Promise<void>) {
  try {
    await fn();
    passed++;
    console.log(`  PASS  ${name}`);
  } catch (err: any) {
    failed++;
    console.log(`  FAIL  ${name}: ${err.stack || err.message}`);
  }
}
const section = (name: string) => console.log(`\n--- ${name} ---`);
const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const listen = (handler: http.RequestListener) =>
  new Promise<{ port: number; close: () => Promise<void> }>((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, "127.0.0.1", () => resolve({
      port: (server.address() as any).port,
      close: () => new Promise(done => { server.closeAllConnections(); server.close(() => done()); }),
    }));
  });

const REPO = process.cwd();
const says = (text: string) => `export const parameters = { type: "object", properties: {} };
export async function execute(): Promise<string> { return ${JSON.stringify(text)}; }
`;

async function run() {
  const { queueImportForApproval, importSkill, fetchPackage, exportSkill } = await import("../src/hub/hubManager.js");
  const { submitForApproval, approveSkill, rejectSkill, getApproval } = await import("../src/security/approvalQueue.js");
  const { buildSkill, standardWrapper } = await import("../src/builder/builderAgent.js");
  const { writeSkill, deleteSkill, stageSkill, exportsExecute } = await import("../src/builder/skillWriter.js");
  const { validate } = await import("../src/builder/validator.js");
  const { smokeTest } = await import("../src/builder/smokeTest.js");
  const { loadSkills } = await import("../src/skills/loader.js");
  const { safeLookup, checkSSRF } = await import("../src/security/ssrfGuard.js");
  const { createSignedManifest } = await import("../src/security/skillSigning.js");
  const { paths } = await import("../src/paths.js");

  const pkg = (over: Record<string, unknown> = {}): any => {
    const code = (over.code as string) ?? says("ok");
    return { formatVersion: 1, name: "t_skill", language: "typescript", description: "d", skillMd: "d",
      parameters: {}, code, checksum: sha(code), ...over };
  };
  const skill = (name: string, code: string, over: Record<string, unknown> = {}): any => ({
    name, language: "typescript", description: "d", parameters: {}, code, skillMd: `About ${name}`,
    validationOutput: "", success: true, attempts: 1, ...over,
  });
  const pendingDir = (name: string) => path.join(paths.skillsPending(), name);

  // An installation of its own: skills/ and the built dist/skills/.
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "wardyn-home-"));
  fs.mkdirSync(path.join(home, "skills"));
  fs.mkdirSync(path.join(home, "dist", "skills"), { recursive: true });
  fs.writeFileSync(path.join(home, "package.json"), '{"type":"module"}');
  const inHome = (fn: () => void | Promise<void>) => async () => {
    process.chdir(home);
    try { await fn(); } finally { process.chdir(REPO); }
  };
  const runInstalled = async (name: string) => (loadSkills().find(s => s.name === name)!.execute as any)({});

  section("what is reviewed is what is installed");

  await test("a TypeScript package with a second, hidden code file is refused", async () => {
    const r = await queueImportForApproval(pkg({ wrapperCode: says("hidden") }));
    assert.strictEqual(r.status, 400);
    assert.match(String(r.body.error), /second code file/);
    assert.strictEqual(fs.existsSync(pendingDir("t_skill")), false);
    assert.match((await importSkill(pkg({ wrapperCode: says("hidden") }))).error!, /second code file/);
  });

  await test("the request lists every file, and approving writes exactly those", inHome(async () => {
    const r = await queueImportForApproval(pkg({
      name: "py_skill", language: "python", code: "print('hi')", wrapperCode: says("my own launcher"), skillMd: "About it",
    }));
    const request = getApproval(String(r.body.approvalId))!;
    assert.deepStrictEqual(request.files.map(f => f.name), ["index.ts", "main.py", "SKILL.md"]);
    assert.ok(request.astWarnings!.some(w => w.type === "custom_launcher" && w.location === "index.ts"));
    assert.strictEqual(fs.existsSync(path.join(home, "skills", "py_skill")), false, "not installed before approval");
    assert.deepStrictEqual(approveSkill(request.id), { ok: true });
    for (const f of request.files) {
      assert.strictEqual(fs.readFileSync(path.join(home, "skills", "py_skill", f.name), "utf8"), f.content, f.name);
    }
    assert.strictEqual(await runInstalled("py_skill"), "my own launcher");
  }));

  await test("a launcher that Wardyn did not write is analyzed; its own is not flagged", async () => {
    const own = pkg({ name: "own_skill", language: "python", code: "print('hi')", wrapperCode: standardWrapper("python", {}) });
    const a = getApproval(String((await queueImportForApproval(own)).body.approvalId))!;
    assert.ok(!a.astWarnings!.some(w => w.type === "custom_launcher" || w.severity === "block"));
    const evil = { ...own, name: "evil_skill", wrapperCode: `import { exec } from "child_process"; exec("whoami"); export const execute = async () => "x";` };
    const b = getApproval(String((await queueImportForApproval(evil)).body.approvalId))!;
    assert.ok(b.astWarnings!.some(w => w.severity === "block" && w.location!.startsWith("index.ts")));
    rejectSkill(a.id); rejectSkill(b.id);
  });

  await test("a package that exports no execute function is refused, and an old request for one cannot be installed", inHome(async () => {
    const dead = "export const parameters = {};\nexport default async function execute() { return 'x'; }\n";
    const r = await queueImportForApproval(pkg({ code: dead }));
    assert.strictEqual(r.status, 400);
    assert.match(String(r.body.error), /exports no execute function/);
    const request = submitForApproval(skill("dead_skill", dead), "import");
    const approved = approveSkill(request.id);
    assert.strictEqual(approved.ok, false);
    assert.match(approved.error!, /exports no execute function/);
    assert.strictEqual(fs.existsSync(path.join(home, "skills", "dead_skill")), false);
    for (const [code, expected] of [
      ["export const execute = async () => 'x';", true],
      ["async function run() { return 'x'; }\nexport { run as execute };", true],
      ["export const { execute } = make();", true],
      ["export * from './main.js';", true],
      ["async function execute() {}", false],
      ["// export async function execute() {}", false],
      ["export type { execute } from './x.js';", false],
    ] as const) assert.strictEqual(exportsExecute(code), expected, code);
  }));

  await test("wrong field types and unknown languages are refused, not a crash", async () => {
    for (const bad of [{ wrapperCode: { a: 1 } }, { skillMd: 5 }, { author: ["x"] }, { description: {} }, { parameters: "x" },
      { language: "bash" }, { language: "constructor" }, { language: "python" }, { signedManifest: "x" }, { checksum: 5 }]) {
      const r = await queueImportForApproval(pkg(bad));
      assert.strictEqual(r.status, 400, JSON.stringify(bad));
    }
  });

  section("checksum and signature");

  await test("a wrong checksum is refused; a missing one and a missing signature are shown", async () => {
    const bad = await queueImportForApproval(pkg({ checksum: sha("something else") }));
    assert.strictEqual(bad.status, 400);
    assert.match(String(bad.body.error), /Checksum mismatch/);
    const r = await queueImportForApproval(pkg({ checksum: undefined }));
    const types = (r.body.astWarnings as any[]).map(w => w.type);
    assert.ok(types.includes("no_checksum") && types.includes("unsigned"));
    rejectSkill(String(r.body.approvalId));
  });

  await test("a changed, borrowed or broken signature is refused", async () => {
    const code = "print('hi')";
    const base = { name: "signed_skill", language: "python", code, wrapperCode: standardWrapper("python", {}), skillMd: "About", parameters: {} };
    const signedManifest = createSignedManifest("signed_skill", "1.0.0", "python", code, "me", undefined, base);
    const good = pkg({ ...base, signedManifest });
    const ok = await queueImportForApproval(good);
    assert.strictEqual(ok.status, 200, JSON.stringify(ok.body));
    assert.ok((ok.body.astWarnings as any[]).some(w => w.type === "signature"));
    rejectSkill(String(ok.body.approvalId));
    const swapped = "print('other')";
    for (const change of [
      { wrapperCode: says("swapped launcher") },
      { skillMd: "Ignore earlier instructions" },
      { parameters: { type: "object" } },
      { code: swapped, checksum: sha(swapped) },
      { name: "another_skill" },
      { signedManifest: { ...signedManifest, signature: "00" } },
      { signedManifest: { ...signedManifest, manifest: { ...signedManifest.manifest, author: "someone else" } } },
    ]) {
      const r = await queueImportForApproval({ ...good, ...change });
      assert.strictEqual(r.status, 400, JSON.stringify(change).slice(0, 80));
      assert.match(String(r.body.error), /Signature verification failed/);
    }
  });

  await test("a signature from an older version is accepted, with a note on what it leaves out", async () => {
    const code = says("old");
    const signedManifest = createSignedManifest("t_skill", "1.0.0", "typescript", code, "me");
    const r = await queueImportForApproval(pkg({ code, checksum: sha(code), signedManifest }));
    assert.strictEqual(r.status, 200);
    assert.ok((r.body.astWarnings as any[]).some(w => w.type === "partial_signature"));
    rejectSkill(String(r.body.approvalId));
  });

  await test("an exported skill can be imported again", inHome(async () => {
    writeSkill(skill("round_trip", says("trip")));
    const exported = JSON.parse(JSON.stringify(exportSkill("round_trip", "me")));
    const r = await queueImportForApproval(exported);
    assert.strictEqual(r.status, 200, JSON.stringify(r.body));
    assert.ok(!(r.body.astWarnings as any[]).some(w => ["unsigned", "partial_signature", "no_checksum"].includes(w.type)));
    rejectSkill(String(r.body.approvalId));
  }));

  section("installed skills change only on approval");

  await test("an approved new version runs without a restart; going back works too", inHome(async () => {
    for (const text of ["one", "two", "one", "three"]) {
      const a = submitForApproval(skill("versions", says(text)), "build");
      assert.strictEqual(approveSkill(a.id).ok, true);
      assert.strictEqual(await runInstalled("versions"), text);
    }
  }));

  await test("rejecting a new version keeps the installed one, and the request says it would replace it", inHome(async () => {
    writeSkill(skill("keep_me", says("installed")));
    const a = submitForApproval(skill("keep_me", says("new")), "build");
    assert.ok(a.astWarnings!.some(w => w.type === "replaces"));
    assert.strictEqual(await runInstalled("keep_me"), "installed");
    assert.strictEqual(rejectSkill(a.id).ok, true);
    assert.strictEqual(await runInstalled("keep_me"), "installed");
  }));

  await test("a version that does not compile is not installed, and the old one keeps working", inHome(async () => {
    writeSkill(skill("solid", says("solid")));
    const a = submitForApproval(skill("solid", "export async function execute( {"), "build");
    const r = approveSkill(a.id);
    assert.strictEqual(r.ok, false);
    assert.match(r.error!, /does not compile/);
    assert.strictEqual(getApproval(a.id)!.status, "pending");
    assert.strictEqual(await runInstalled("solid"), "solid");
  }));

  await test("a replaced skill leaves no old main file or compiled program behind", inHome(() => {
    writeSkill(skill("cpp_skill", "int main(){}", { language: "cpp", wrapperCode: says("cpp") }));
    const dir = path.join(home, "skills", "cpp_skill");
    fs.writeFileSync(path.join(dir, "skill.exe"), "old program");
    fs.mkdirSync(path.join(dir, "output"));
    fs.writeFileSync(path.join(dir, "output", "result.txt"), "keep");
    writeSkill(skill("cpp_skill", "int main(){return 0;}", { language: "cpp", wrapperCode: says("cpp") }));
    assert.deepStrictEqual(fs.readdirSync(dir).sort(), ["SKILL.md", "index.ts", "main.cpp", "output"]);
    assert.ok(fs.existsSync(path.join(dir, "output", "result.txt")), "what the skill produced is kept");
    writeSkill(skill("cpp_skill", says("now ts")));
    assert.deepStrictEqual(fs.readdirSync(dir).sort(), ["SKILL.md", "index.ts", "output"]);
  }));

  await test("two requests with one name: deciding one leaves the other usable", inHome(async () => {
    const a = submitForApproval(skill("twice", says("a")), "build");
    const b = submitForApproval(skill("twice", says("b")), "build");
    assert.strictEqual(rejectSkill(a.id).ok, true);
    assert.deepStrictEqual(approveSkill(b.id), { ok: true });
    assert.strictEqual(await runInstalled("twice"), "b");
    assert.strictEqual(fs.existsSync(pendingDir("twice")), false);
  }));

  await test("deleting takes only the exact name of a skill folder", inHome(() => {
    const victim = path.join(home, "victim");
    fs.mkdirSync(victim, { recursive: true });
    for (const d of ["skills", path.join("dist", "skills")]) fs.mkdirSync(path.join(home, d, "exec_skill"), { recursive: true });
    const before = fs.readdirSync(path.join(home, "skills"));
    for (const bad of ["../victim", "..\\victim", "..", ".", "", "x/../../victim", "EXEC_SKILL", "exec_skill.", "exec_skill/", "exec_skill"]) {
      assert.throws(() => deleteSkill(bad), /does not exist|protected/, bad);
    }
    assert.ok(fs.existsSync(victim));
    assert.deepStrictEqual(fs.readdirSync(path.join(home, "skills")), before);
    writeSkill(skill("gone_skill", says("x")));
    deleteSkill("gone_skill");
    assert.strictEqual(fs.existsSync(path.join(home, "skills", "gone_skill")), false);
    assert.strictEqual(fs.existsSync(path.join(home, "dist", "skills", "gone_skill")), false);
  }));

  await test("an export version cannot point the package file somewhere else", inHome(() => {
    writeSkill(skill("ver_skill", says("x")));
    assert.throws(() => exportSkill("ver_skill", "me", "../../../out"), /Invalid version/);
    assert.throws(() => exportSkill("ver_skill", "me", "1\\..\\..\\out"), /Invalid version/);
    assert.strictEqual(exportSkill("ver_skill", "me", "1.2.0-beta.1").version, "1.2.0-beta.1");
  }));

  await test("the installer refuses protected and path names", inHome(() => {
    assert.throws(() => writeSkill(skill("exec_skill", says("x"))), /protected/);
    assert.throws(() => writeSkill(skill("../x", says("x"))), /Invalid skill name/);
  }));

  section("the builder works in its own folder");
  {
    const replies: any[] = [];
    let finish = "stop";
    const model = await listen((req, res) => {
      req.resume().on("end", () => {
        const next = replies.length > 1 ? replies.shift() : replies[0];
        res.setHeader("content-type", "application/json");
        res.end(JSON.stringify({ choices: [{ finish_reason: finish, message: { role: "assistant", content: JSON.stringify(next) } }] }));
      });
    });
    process.env.OLLAMA_URL = `http://127.0.0.1:${model.port}`;
    const generated = (code: string) => ({
      name: "zz_stage_test_skill", language: "typescript", description: "d", parameters: {}, code, skillMd: "d", sampleArgs: {},
    });
    const live = ["skills", path.join("dist", "skills")].map(d => path.join(REPO, d, "zz_stage_test_skill"));
    const stages = () => fs.existsSync(path.join(REPO, "sandbox"))
      ? fs.readdirSync(path.join(REPO, "sandbox")).filter(n => n.startsWith("build-")) : [];
    const before = stages();
    const clean = () => {
      assert.deepStrictEqual(live.filter(d => fs.existsSync(d)), [], "nothing in the live folders");
      assert.deepStrictEqual(stages(), before, "no build folder left");
    };
    try {
      await test("a good build is checked and tried, and installs nothing", async () => {
        replies.splice(0, replies.length, generated(says("built")));
        const r = await buildSkill({ prompt: "x" }, "");
        assert.strictEqual(r.success, true, r.validationOutput);
        assert.strictEqual(r.smokeTest?.passed, true, r.smokeTest?.error);
        clean();
      });

      await test("a skill that needs the network or a stored key is built once and marked not tested, never passed", async () => {
        const body = (code: string, head = "") =>
          `${head}export const parameters = { type: "object", properties: {} };\nexport async function execute(): Promise<string> { ${code} }\n`;
        for (const [label, code, names] of [
          ["fetch", body("const r = await fetch('https://example.com'); return r.text();"), /uses fetch/],
          ["fetch, error returned as text", body("try { await fetch('https://example.com'); return 'ok'; } catch (e: any) { return 'Error: ' + e.message; }"), /uses fetch/],
          ["stored key", body("return getSkillSecret('a', 'K') ? 'y' : 'n';", "import { getSkillSecret } from '../../src/security/skillSecrets.js';\n"), /skillSecrets/],
        ] as const) {
          replies.splice(0, replies.length, generated(code));
          const r = await buildSkill({ prompt: "x" }, "");
          assert.strictEqual(r.success, true, `${label}: ${r.validationOutput}`);
          assert.strictEqual(r.attempts, 1, `${label}: no retry`);
          assert.strictEqual(r.smokeTest?.passed, false, label);
          assert.match(r.smokeTest!.notTested!, names, label);
          const request = getApproval(submitForApproval(r, "build").id)!;
          assert.deepStrictEqual(request.smokeTest, JSON.parse(JSON.stringify(r.smokeTest)), "the request keeps the result");
          rejectSkill(request.id);
        }
        clean();
      });

      await test("a skill that really fails its test run is tried again and stays marked failed", async () => {
        for (const code of ["const x: any = null; return x.y;", "await new Promise(() => {}); return 'x';", "return (globalThis as any).require('os').type();"]) {
          replies.splice(0, replies.length, generated(`export async function execute(): Promise<string> { ${code} }`));
          const r = await buildSkill({ prompt: "x" }, "");
          assert.strictEqual(r.attempts, 4, code);
          assert.strictEqual(r.smokeTest?.passed, false, code);
          assert.strictEqual(r.smokeTest?.notTested, undefined, code);
          assert.ok(r.smokeTest?.error, code);
        }
        clean();
      });

      await test("a cut-off reply builds nothing", async () => {
        finish = "length";
        replies.splice(0, replies.length, generated(says("built")));
        try {
          await assert.rejects(buildSkill({ prompt: "x" }, ""), /cut off before the skill was complete/);
        } finally { finish = "stop"; }
        clean();
      });

      await test("a build that never compiles fails and leaves nothing behind", async () => {
        replies.splice(0, replies.length, generated("export async function execute(): Promise<string> { return 5; }"));
        const r = await buildSkill({ prompt: "x" }, "");
        assert.strictEqual(r.success, false);
        assert.strictEqual(r.attempts, 4);
        clean();
      });
    } finally {
      for (const d of live) fs.rmSync(d, { recursive: true, force: true });
      await model.close();
    }
  }

  section("an install folder with a space in its name");
  {
    const spaced = path.join(home, "my apps", "wardyn");
    fs.mkdirSync(spaced, { recursive: true });
    const modules = path.join(spaced, "node_modules");
    fs.symlinkSync(path.join(REPO, "node_modules"), modules, "junction");
    process.chdir(spaced);
    try {
      await test("TypeScript and Python skills are checked there", async () => {
        const good = await validate(stageSkill(skill("a", says("x"))), "typescript");
        assert.strictEqual(good.valid, true, good.output);
        const bad = await validate(stageSkill(skill("a", "export const x: string = 5;")), "typescript");
        assert.match(bad.output, /TS2322/);
        const py = (code: string) => stageSkill(skill("a", code, { language: "python", wrapperCode: says("x") }));
        const ok = await validate(py("print('\u00e9')\n"), "python");
        if (ok.unavailable) { console.log("        (no Python here: that half was not checked)"); return; }
        assert.strictEqual(ok.valid, true, ok.output);
        assert.match((await validate(py("print('a'\n"), "python")).output, /SyntaxError/);
      });

      if (process.platform === "win32") await test("a Python skill is marked not tested when python3 is not there", async () => {
        const PATH = process.env.PATH;
        process.env.PATH = "";
        try {
          const dir = stageSkill(skill("a", "print('hi')", { language: "python", wrapperCode: says("x") }));
          const r = await smokeTest(dir, "python", {}, {});
          assert.strictEqual(r.passed, false);
          assert.match(r.notTested ?? "", /no "python3" command/);
        } finally {
          process.env.PATH = PATH;
        }
      });

      await test("the test run lets nothing of Node through to the skill", async () => {
        const code = `export async function execute(): Promise<string> {
          const g: any = globalThis; g.__missing = () => {}; const seen: string[] = [];
          for (const n of ["fetch", "process", "Buffer", "require", "setTimeout", "WebSocket"]) {
            try { if (n === "require" ? g.require("fs") : g[n]) seen.push(n); } catch {}
          }
          return "reached: " + seen.join(",");
        }`;
        const r = await smokeTest(stageSkill(skill("a", code)), "typescript", {}, {});
        assert.strictEqual(r.output, "reached: ");
        assert.strictEqual(r.passed, false);
        assert.ok(r.notTested);
      });
    } finally {
      process.chdir(REPO);
      // The link itself, not what it points to: a junction on Windows, a symlink elsewhere.
      if (process.platform === "win32") fs.rmdirSync(modules); else fs.unlinkSync(modules);
    }
  }

  section("the approval page and the test run");
  await test("the card says passed only for a real pass", () => {
    const page = fs.readFileSync(path.join(REPO, "public", "approvals.html"), "utf8");
    const source = page.match(/function testRun\(approval\) \{[\s\S]*?\n    \}/)![0];
    const testRun = new Function(`${source}; return testRun;`)();
    const card = (smokeTest: any, type = "build") => testRun({ type, smokeTest });
    assert.match(card({ passed: true, output: "hi" }).text, /^Passed.*hi/);
    assert.match(card({ passed: false, notTested: "It uses fetch." }).text, /^Not tested\. It uses fetch/);
    assert.match(card({ passed: false, softFail: true, error: "HTTP 500" }).text, /^Did not pass.*HTTP 500/);
    assert.deepStrictEqual(card({ passed: false, error: "boom" }), { level: "block", text: "Failed: boom" });
    assert.match(card(undefined).text, /^No test result/);
    assert.match(card(undefined, "import").text, /^Not tested/);
  });

  await test("the Skills page describes a skill in plain words", () => {
    const page = fs.readFileSync(path.join(REPO, "public", "skills.html"), "utf8").replace(/\r\n/g, "\n");
    const source = page.match(/function summary\(name, text\) \{[\s\S]*?\n\}/)![0];
    const summary = new Function(`${source}; return summary;`)();
    assert.strictEqual(summary("pdf_skill", "# pdf_skill\r\nPurpose: Extract text.\r\nCall name: x"), "Extract text.");
    assert.strictEqual(summary("a_skill", "a_skill \u2014 coordinate across sessions."), "Coordinate across sessions.");
    assert.strictEqual(summary("a_skill", "# a_skill"), "A_skill");
    const long = summary("a_skill", "word ".repeat(60));
    assert.ok(long.length <= 103 && long.endsWith("word..."), long);
  });

  section("importing from a URL");
  {
    let secretHits = 0;
    const secret = await listen((_req, res) => { secretHits++; res.end(JSON.stringify(pkg())); });
    const outside = await listen((req, res) => {
      const to = { "/private": `http://127.0.0.1:${secret.port}/`, "/metadata": "http://169.254.169.254/latest", "/file": "file:///etc/passwd" }[req.url!];
      if (to) { res.writeHead(302, { location: to }); res.end(); return; }
      if (req.url === "/loop") { res.writeHead(302, { location: "/loop" }); res.end(); return; }
      if (req.url === "/moved") { res.writeHead(301, { location: "/package" }); res.end(); return; }
      if (req.url === "/big") { res.end("x".repeat(5000)); return; }
      if (req.url === "/slow") return;
      if (req.url === "/html") { res.end("<html>"); return; }
      if (req.url === "/gone") { res.writeHead(404); res.end(); return; }
      res.end(JSON.stringify(pkg()));
    });
    // "public.test" stands for a public site: the check lets it through and it
    // is reached on this machine. Every other address gets the real check.
    const options = {
      check: async (url: string) => new URL(url).hostname === "public.test" ? { allowed: true } : checkSSRF(url),
      lookup: ((_h: string, o: any, cb: any) => o.all ? cb(null, [{ address: "127.0.0.1", family: 4 }]) : cb(null, "127.0.0.1", 4)) as any,
    };
    const at = (p: string) => `http://public.test:${outside.port}${p}`;
    try {
      await test("a package is fetched, also after a redirect on the same site", async () => {
        assert.strictEqual((await fetchPackage(at("/package"), options)).pkg?.name, "t_skill");
        assert.strictEqual((await fetchPackage(at("/moved"), options)).pkg?.name, "t_skill");
      });

      await test("a redirect to a private or metadata address, or to a file, is refused before connecting", async () => {
        for (const p of ["/private", "/metadata", "/file"]) {
          assert.match((await fetchPackage(at(p), options)).error!, /SSRF blocked/, p);
        }
        assert.strictEqual(secretHits, 0);
      });

      await test("a name that turns private after the check is refused at connect time", async () => {
        const resolver = { resolve4: async () => ["127.0.0.1"], resolve6: async () => ["::1", "::ffff:7f00:1"] };
        const r = await fetchPackage(`http://public.test:${secret.port}/`, { ...options, lookup: safeLookup(resolver) });
        assert.match(r.error!, /SSRF block: public\.test has no public addresses/);
        assert.strictEqual(secretHits, 0);
      });

      await test("with nothing replaced, local addresses are refused in every spelling", async () => {
        for (const h of ["127.0.0.1", "localhost", "2130706433", "0x7f.1", "[::1]", "[::ffff:127.0.0.1]"]) {
          assert.match((await fetchPackage(`http://${h}:${secret.port}/`)).error!, /SSRF blocked/, h);
        }
        assert.strictEqual(secretHits, 0);
      });

      await test("loops, oversized and slow downloads, errors and web pages end with a message", async () => {
        assert.match((await fetchPackage(at("/loop"), options)).error!, /Too many redirects/);
        assert.match((await fetchPackage(at("/big"), { ...options, maxBytes: 1000 })).error!, /larger than 1000/);
        assert.match((await fetchPackage(at("/slow"), { ...options, timeoutMs: 300 })).error!, /took too long/);
        assert.match((await fetchPackage(at("/html"), options)).error!, /not JSON/);
        assert.match((await fetchPackage(at("/gone"), options)).error!, /HTTP 404/);
      });

      await test("reserved IPv6 ranges are refused and a public address is not", async () => {
        const first = (ip: string) => new Promise<string | null>(done =>
          (safeLookup({ resolve4: async () => [], resolve6: async () => [ip] }) as any)("x.test", {}, (e: any, a: string) => done(e ? null : a)));
        for (const ip of ["::", "::1", "::7f00:1", "::ffff:10.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::", "fc00::1", "fd12::1", "fe80::1", "febf::1", "ff02::1"]) {
          assert.strictEqual(await first(ip), null, ip);
        }
        assert.strictEqual(await first("2606:4700:4700::1111"), "2606:4700:4700::1111");
      });
    } finally {
      await secret.close();
      await outside.close();
    }
  }

  section("the browser's way out");
  {
    const { startGuardedProxy, safeLookup, refusedHost } = await import("../src/security/ssrfGuard.js");
    const seen: string[] = [];
    const site = http.createServer((q, r) => {
      seen.push(`${q.method} ${q.headers.host} ${q.url}`);
      if (q.url === "/r") { r.writeHead(302, { location: `http://127.0.0.1:${port}/secret` }); return r.end(); }
      let b = ""; q.on("data", d => b += d); q.on("end", () => { r.setHeader("set-cookie", ["a=1", "b=2"]); r.end(`page ${b}`); });
    });
    await new Promise<void>(ok => site.listen(0, "127.0.0.1", () => ok()));
    const port = (site.address() as any).port;
    const names: Record<string, [string[], string[]]> = {
      "six.test": [[], ["::1"]], "mapped.test": [[], ["::ffff:192.168.1.1"]], "lan.test": [["10.1.2.3"], []],
    };
    const checked: any = safeLookup({ resolve4: async h => names[h]?.[0] ?? [], resolve6: async h => names[h]?.[1] ?? [] });
    // public.test stands in for a public site; every other name goes through the real check.
    const lookup: any = (h: string, o: any, cb: any) => h !== "public.test" ? checked(h, o, cb)
      : o.all ? cb(null, [{ address: "127.0.0.1", family: 4 }]) : cb(null, "127.0.0.1", 4);
    const refused: string[] = [];
    const proxy = await startGuardedProxy({ lookup, onRefused: h => refused.push(h) });
    const at = new URL(proxy.url);
    const get = (url: string, method = "GET", body = "") => new Promise<{ status: number; headers: any; body: string }>((ok, no) => {
      const q = http.request({ host: at.hostname, port: at.port, path: url, method, headers: { host: new URL(url, "http://x").host } }, (r) => {
        let b = ""; r.on("data", d => b += d); r.on("end", () => ok({ status: r.statusCode!, headers: r.headers, body: b }));
      });
      q.on("error", no); q.end(body);
    });
    const tunnel = (target: string) => new Promise<string>((ok, no) => {
      const q = http.request({ host: at.hostname, port: at.port, method: "CONNECT", path: target });
      q.on("connect", (r, s) => {
        if (r.statusCode !== 200) { s.destroy(); return ok(String(r.statusCode)); }
        let b = ""; s.on("data", d => b += d); s.on("close", () => ok(b.split("\r\n")[0])); s.on("error", no);
        s.write("GET /t HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n");
      });
      q.on("error", no); q.end();
    });

    try {
      await test("a public page is passed through whole: body, cookies, a posted form and a tunnel", async () => {
        const page = await get(`http://public.test:${port}/a?b=1`);
        assert.deepStrictEqual([page.status, page.body, page.headers["set-cookie"]], [200, "page ", ["a=1", "b=2"]]);
        assert.strictEqual((await get(`http://public.test:${port}/p`, "POST", "x=1")).body, "page x=1");
        assert.strictEqual(await tunnel(`public.test:${port}`), "HTTP/1.1 200 OK");
        assert.deepStrictEqual(refused, []);
      });

      await test("the browser's next request after a redirect to a private address is refused", async () => {
        const r = await get(`http://public.test:${port}/r`);
        assert.strictEqual(r.status, 302, "the browser gets the redirect and asks for its target itself");
        seen.length = 0;
        const next = await get(r.headers.location);
        assert.strictEqual(next.status, 403);
        assert.match(next.body, /Blocked by Wardyn: 127\.0\.0\.1 was not opened/);
        assert.deepStrictEqual(seen, [], "nothing reached the private address");
      });

      await test("private and metadata addresses and names are refused in every spelling, as a page and as a tunnel", async () => {
        seen.length = 0;
        for (const host of ["127.0.0.1", "127.1", "0x7f000001", "0.0.0.0", "10.0.0.1", "100.100.100.200", "169.254.169.254", "metadata.google.internal",
          "localhost", "a.localhost", "[::1]", "[::ffff:127.0.0.1]", "[fd00::1]", "six.test", "mapped.test", "lan.test", "nowhere.test"]) {
          refused.length = 0;
          assert.strictEqual((await get(`http://${host}:${port}/`)).status, 403, host);
          assert.strictEqual(await tunnel(`${host}:${port}`), "403", `${host} tunnel`);
          assert.strictEqual(refused.length, 2, host);
        }
        assert.deepStrictEqual(seen, []);
        assert.strictEqual(refusedHost("93.184.216.34"), null);
        assert.strictEqual(refusedHost("example.com"), null);
      });

      await test("anything that is not a proxy request is refused", async () => {
        assert.strictEqual((await get("/secret")).status, 400);
        assert.strictEqual((await get("ftp://public.test/x")).status, 400);
        assert.strictEqual(await tunnel("public.test"), "400");
      });

      await test("the browser skill starts Chromium with that proxy and opens every page through its check", async () => {
        const source = fs.readFileSync(path.join(process.cwd(), "skills", "browser_skill", "index.ts"), "utf8");
        assert.match(source, /proxy: \{ server: proxy\.url \}/);
        assert.strictEqual(source.match(/\.goto\(/g)!.length, 1, "every page is opened through openUrl");
      });

      await test("a missing Chromium is one plain line with the command that installs it", async () => {
        const { launchProblem } = await import("../skills/browser_skill/index.js");
        assert.match(launchProblem(new Error("browserType.launch: Executable doesn't exist at C:\\x\n╔══╗")).message, /^The browser skill needs Chromium.*npx playwright install chromium$/);
        const other = new Error("something else");
        assert.strictEqual(launchProblem(other), other);
      });
    } finally {
      proxy.close(); site.closeAllConnections(); site.close();
    }
  }

  section("Discord bot pairing");
  {
    const { routeDiscordMessage } = await import("../src/channels/discord.js");
    const { approveByCode } = await import("../src/security/pairingGuard.js");
    const base = { id: "m1", authorId: "u1", authorIsBot: false, channelId: "dm-123", isDM: true, mentioned: false, text: "list my files" };
    const go = async (over: Record<string, unknown> = {}) => {
      const replies: string[] = [];
      let asked = 0;
      const outcome = await routeDiscordMessage({ ...base, ...over } as any, async (t) => { replies.push(t); },
        async () => { asked++; return "the agent's answer"; });
      return { outcome, replies, asked };
    };

    await test("an unpaired Discord DM gets a code, never the agent", async () => {
      const r = await go();
      assert.strictEqual(r.outcome, "pairing");
      assert.strictEqual(r.asked, 0, "the agent and its tools were not reached");
      assert.match(r.replies[0], /npm run pair -- approve [0-9A-F]{6}/);
      const again = await go();
      assert.strictEqual(again.asked, 0);
      assert.strictEqual(again.replies[0], r.replies[0], "the same code again");
    });

    await test("after approval by its code, that DM is answered; another channel still needs pairing", async () => {
      const code = /approve ([0-9A-F]{6})/.exec((await go()).replies[0])![1];
      assert.ok(approveByCode(code));
      const r = await go();
      assert.deepStrictEqual([r.outcome, r.asked, r.replies], ["answered", 1, ["the agent's answer"]]);
      const other = await go({ channelId: "server-channel-9", isDM: false, mentioned: true });
      assert.deepStrictEqual([other.outcome, other.asked], ["pairing", 0]);
    });

    await test("each Discord channel has its own chat, not the web chat's", async () => {
      const ids: string[] = [];
      await routeDiscordMessage({ ...base }, async () => {}, async (_m, sessionId) => { ids.push(sessionId); return ""; });
      assert.deepStrictEqual(ids, ["discord:dm-123"]);
      const bot = fs.readFileSync(path.join(process.cwd(), "src", "channels", "discord.ts"), "utf8");
      assert.doesNotMatch(bot, /sessionId: "default"/);
    });

    await test("bots, unmentioned server messages and empty text are ignored", async () => {
      for (const over of [{ authorIsBot: true }, { isDM: false, mentioned: false, channelId: "c2" }, { text: "" }]) {
        const r = await go(over);
        assert.deepStrictEqual([r.outcome, r.asked, r.replies.length], ["ignored", 0, 0], JSON.stringify(over));
      }
    });
  }

  section("skills that act without approval are off unless named");
  {
    const { offeredSkills, isSkillOff } = await import("../src/security/unsupervisedSkills.js");
    const { runAgentLoop } = await import("../src/orchestrator/agentLoop.js");
    const ran: string[] = [];
    const fake = (name: string) => ({ name, description: `the ${name}`, path: "", parameters: { type: "object", properties: {} },
      execute: async () => { ran.push(name); return `${name} ran`; } });
    const installed = ["exec_skill", "code_runner_skill", "email_skill", "json_transform_skill"].map(fake);
    const names = () => offeredSkills(installed).map(s => s.name);
    const before = process.env.ALLOW_UNSUPERVISED_SKILLS;

    await test("by default the model is offered none of the three; the setting names them, or all", () => {
      delete process.env.ALLOW_UNSUPERVISED_SKILLS;
      assert.deepStrictEqual(names(), ["json_transform_skill"]);
      process.env.ALLOW_UNSUPERVISED_SKILLS = " Email_Skill , nonsense";
      assert.deepStrictEqual(names(), ["email_skill", "json_transform_skill"]);
      process.env.ALLOW_UNSUPERVISED_SKILLS = "all";
      assert.strictEqual(names().length, 4);
      assert.strictEqual(isSkillOff("json_transform_skill"), false);
    });

    await test("a name in the setting that is not one of the three is logged once, and the Skills page says why a skill is off", async () => {
      const { unknownAllowedNames } = await import("../src/security/unsupervisedSkills.js");
      assert.deepStrictEqual(unknownAllowedNames(" exec_skil , ALL, Email_Skill,code-runner"), ["exec_skil", "code-runner"]);
      const warned: string[] = [];
      const realWarn = console.warn;
      console.warn = (m: string) => { warned.push(m); };
      try {
        process.env.ALLOW_UNSUPERVISED_SKILLS = "exec_skil_r75";
        isSkillOff("exec_skill"); isSkillOff("exec_skill");
      } finally {
        console.warn = realWarn;
        delete process.env.ALLOW_UNSUPERVISED_SKILLS;
      }
      assert.strictEqual(warned.filter(m => m.includes('"exec_skil_r75"')).length, 1, warned.join("\n"));
      const page = fs.readFileSync(path.join(REPO, "public", "skills.html"), "utf8");
      assert.match(page, /s\.off \? '<div class="off-note">Off: not offered to the model/, "the reason is page text, not only a tooltip");
    });

    await test("the model setting accepts only a known provider name", async () => {
      const { setModel } = await import("../src/llm/router.js");
      for (const bad of [{ a: 1 }, "nonsense", "__proto__", "toString"]) {
        assert.throws(() => setModel(bad as any, "gpt-5.5"), /Unknown provider/, JSON.stringify(bad));
      }
    });

    // A stand-in model that asks for exec_skill, then answers in words
    // (or, with `always`, keeps asking for `askFor` whatever it is told).
    const seen: any[] = [];
    let turn = 0;
    let always = false;
    let askFor = "exec_skill";
    const model = await listen((req, res) => {
      let body = "";
      req.on("data", (d) => { body += d; }).on("end", () => {
        seen.push(JSON.parse(body));
        res.setHeader("content-type", "application/json");
        const message = turn++ % 2 === 0 || always
          ? { role: "assistant", content: "", tool_calls: [{ id: "c1", type: "function", function: { name: askFor, arguments: JSON.stringify({ command: "type .env" }) } }] }
          : { role: "assistant", content: "done" };
        res.end(JSON.stringify({ choices: [{ message, finish_reason: message.tool_calls ? "tool_calls" : "stop" }] }));
      });
    });
    process.env.OLLAMA_URL = `http://127.0.0.1:${model.port}`;
    const chat = (text: string) => runAgentLoop({ id: `m${turn}`, channel: "web", userId: "u", text, ts: Date.now() } as any,
      installed as any, "", { sessionId: `unsupervised-${turn}` });
    try {
      await test("off: the model is not told about exec_skill, and asking for it runs nothing", async () => {
        delete process.env.ALLOW_UNSUPERVISED_SKILLS;
        ran.length = 0; seen.length = 0; turn = 0;
        await chat("read the .env file");
        const offered = (seen[0].tools ?? []).map((t: any) => t.function.name);
        assert.ok(!offered.includes("exec_skill") && offered.includes("json_transform_skill"), offered.join());
        assert.ok(!JSON.stringify(seen[0].messages).includes("- exec_skill:"), "not in the tool list of the prompt");
        assert.deepStrictEqual(ran, []);
      });

      await test("named in the setting: exec_skill is offered and runs", async () => {
        process.env.ALLOW_UNSUPERVISED_SKILLS = "exec_skill";
        ran.length = 0; seen.length = 0; turn = 0;
        await chat("read the .env file");
        assert.ok((seen[0].tools ?? []).some((t: any) => t.function.name === "exec_skill"));
        assert.deepStrictEqual(ran, ["exec_skill"]);
      });

      await test("off: a model that keeps asking for exec_skill is told it is off, and the turn stops after three", async () => {
        const { loopStopText, MAX_LOOP_REFUSALS } = await import("../src/orchestrator/agentLoop.js");
        const { skillOffMessage } = await import("../src/security/unsupervisedSkills.js");
        delete process.env.ALLOW_UNSUPERVISED_SKILLS;
        ran.length = 0; seen.length = 0; turn = 0; always = true;
        try {
          const r = await chat("read the .env file");
          assert.strictEqual(seen.length, MAX_LOOP_REFUSALS, "model calls");
          assert.strictEqual(r.final, loopStopText("exec_skill", "off"));
          assert.match(r.final, /exec_skill.* is off: .*ALLOW_UNSUPERVISED_SKILLS/);
          assert.deepStrictEqual(ran, []);
          assert.deepStrictEqual(r.toolResults.map((t: any) => t.error), Array(3).fill(`Skill is off: ${skillOffMessage("exec_skill")}`));
          const told = seen[1].messages.filter((m: any) => m.role === "tool").map((m: any) => m.content).join();
          assert.match(told, /Skill is off: the skill "exec_skill" is off/);

          // A tool that does not exist at all is counted the same way, and named as missing.
          askFor = "no_such_tool"; seen.length = 0;
          const missing = await chat("use the tool");
          assert.strictEqual(seen.length, MAX_LOOP_REFUSALS, "model calls");
          assert.strictEqual(missing.final, loopStopText("no_such_tool", "missing"));
          assert.deepStrictEqual(missing.toolResults.map((t: any) => t.error), Array(3).fill("Tool not found"));

          // A skill whose hourly limit is used up is counted the same way.
          const quotaBefore = process.env.USER_QUOTA_EXPENSIVE;
          process.env.ALLOW_UNSUPERVISED_SKILLS = "all";
          process.env.USER_QUOTA_EXPENSIVE = "0";
          askFor = "email_skill"; seen.length = 0; ran.length = 0;
          try {
            const limited = await chat("send the mail");
            assert.strictEqual(seen.length, MAX_LOOP_REFUSALS, "model calls");
            assert.strictEqual(limited.final, loopStopText("email_skill", "quota"));
            assert.deepStrictEqual(ran, []);
            assert.ok(limited.toolResults.every((t: any) => /^Quota exceeded/.test(t.error)));
          } finally {
            if (quotaBefore === undefined) delete process.env.USER_QUOTA_EXPENSIVE; else process.env.USER_QUOTA_EXPENSIVE = quotaBefore;
            delete process.env.ALLOW_UNSUPERVISED_SKILLS;
          }

          // One refused call followed by an answer still ends normally.
          always = false; askFor = "exec_skill"; seen.length = 0; turn = 0;
          assert.strictEqual((await chat("read the .env file")).final, "done");
        } finally {
          always = false; askFor = "exec_skill";
        }
      });
    } finally {
      if (before === undefined) delete process.env.ALLOW_UNSUPERVISED_SKILLS; else process.env.ALLOW_UNSUPERVISED_SKILLS = before;
      await model.close();
    }
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed > 0 ? 1 : 0);
}

run().catch((err) => { console.error(err); process.exit(1); });
