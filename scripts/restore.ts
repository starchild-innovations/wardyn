/**
 * Restore script — restores a backup created by scripts/backup.ts into the
 * live repo. Refuses to run while the server is up unless --force is passed.
 *
 * Usage:
 *   npm run restore -- --from backups/secureclaw-2026-04-15-120000
 *   npm run restore -- --from <dir> --force           # although a server answers on PORT
 *   npm run restore -- --from <dir> --allow-changed   # although files do not match the backup's checksums
 */
import "dotenv/config"; // read .env as the server does, so DATA_DIR and PORT set there are seen
import { promises as fs, existsSync, readdirSync, statSync } from "fs";
import path from "path";
import net from "net";
import { createHash } from "crypto";
import { BUILT_IN_SKILLS, skillFilesRoot, statePaths } from "./statePaths.js";
import { buildInstalledSkill } from "../src/builder/skillWriter.js";

// The same folders the server uses: DATA_DIR when set, else the current folder.
const STATE = statePaths();

function portOpen(port: number, host = "127.0.0.1"): Promise<boolean> {
  return new Promise(resolve => {
    const s = net.createConnection({ port, host, timeout: 500 });
    s.on("connect", () => { s.end(); resolve(true); });
    s.on("timeout", () => { s.destroy(); resolve(false); });
    s.on("error", () => resolve(false));
  });
}

async function copyDir(src: string, dst: string): Promise<number> {
  if (!existsSync(src)) return 0;
  let n = 0;
  await fs.mkdir(dst, { recursive: true });
  for (const e of readdirSync(src, { withFileTypes: true })) {
    const s = path.join(src, e.name);
    const d = path.join(dst, e.name);
    if (e.isDirectory()) n += await copyDir(s, d);
    else if (e.isFile()) { await fs.copyFile(s, d); n++; }
  }
  return n;
}

const sha256 = async (file: string) => createHash("sha256").update(await fs.readFile(file)).digest("hex");

function filesUnder(root: string, rel = ""): string[] {
  const dir = path.join(root, rel);
  if (!existsSync(dir)) return [];
  return readdirSync(dir, { withFileTypes: true }).flatMap(e => {
    const r = rel ? `${rel}/${e.name}` : e.name;
    return e.isDirectory() ? filesUnder(root, r) : e.isFile() ? [r] : [];
  });
}

/** Left by file managers, never by Wardyn. */
const CLUTTER = /(^|\/)(\.DS_Store|Thumbs\.db|desktop\.ini)$/i;

/** How the files differ from the ones the backup was made of. Null when it has no checksums. */
async function changedFiles(src: string, manifest: any): Promise<string[] | null> {
  const sums = manifest?.checksums;
  if (!sums || typeof sums !== "object") return null;
  const problems: string[] = [];
  for (const [rel, expected] of Object.entries(sums)) {
    const file = path.join(src, rel);
    if (!existsSync(file)) problems.push(`missing: ${rel}`);
    else if (await sha256(file) !== expected) problems.push(`changed: ${rel}`);
  }
  for (const part of ["config", "memory", "skills", "logs", "app-folder"]) {
    for (const rel of filesUnder(src, part)) {
      if (!Object.hasOwn(sums, rel) && !CLUTTER.test(rel)) problems.push(`added: ${rel}`);
    }
  }
  return problems;
}

/** Bring back the user's own skills. The built-in ones stay as this version ships them. */
async function restoreSkills(src: string, dst: string): Promise<void> {
  let files = 0;
  const own: string[] = [];
  const unbuilt: string[] = [];
  const kept: string[] = [];
  for (const e of readdirSync(src, { withFileTypes: true })) {
    if (!e.isDirectory()) continue;
    const from = path.join(src, e.name);
    const to = path.join(dst, e.name);
    if (BUILT_IN_SKILLS.has(e.name)) {
      // What the skill made when it ran is the user's.
      files += await copyDir(path.join(from, "output"), path.join(to, "output"));
      let differs = false;
      for (const rel of filesUnder(from)) {
        if (rel.startsWith("output/") || CLUTTER.test(rel)) continue;
        const now = path.join(to, rel);
        const text = async (f: string) => (await fs.readFile(f, "latin1")).replace(/\r\n/g, "\n");
        if (!existsSync(now) || await text(now) !== await text(path.join(from, rel))) differs = true;
      }
      if (differs) kept.push(e.name);
      continue;
    }
    files += await copyDir(from, to);
    own.push(e.name);
    if (existsSync(path.join(to, "index.ts"))) {
      try { buildInstalledSkill(e.name); } catch (err: any) { unbuilt.push(`${e.name} (${err.message})`); }
    }
  }
  console.log(`  skills: ${files} files${own.length > 0 ? ` (your own: ${own.join(", ")})` : ""}`);
  if (unbuilt.length > 0) console.log(`  These skills do not compile, so they will not run: ${unbuilt.join("; ")}`);
  if (kept.length > 0) {
    console.log(`  Not restored, because these skills come with Wardyn and the backup has another version of them: ${kept.join(", ")}.`);
    console.log(`  If you had replaced one with your own, copy its folder from ${src}, then run: npm run build`);
  }
}

async function main() {
  const args = process.argv.slice(2);
  const fromIdx = args.indexOf("--from");
  const force = args.includes("--force");
  if (fromIdx < 0) {
    console.error("Usage: npm run restore -- --from <backup-dir> [--force] [--allow-changed]");
    process.exit(2);
  }
  const src = path.resolve(args[fromIdx + 1]);
  if (!existsSync(src)) { console.error(`Backup not found: ${src}`); process.exit(2); }

  const manifestPath = path.join(src, "BACKUP.json");
  if (!existsSync(manifestPath)) {
    console.error(`Missing BACKUP.json in ${src} — refusing to restore.`);
    process.exit(2);
  }
  const manifest = JSON.parse(await fs.readFile(manifestPath, "utf8"));
  console.log(`Restoring from backup dated ${manifest.createdAt}`);

  // Before anything is written: a damaged or edited backup is not put in place.
  const problems = await changedFiles(src, manifest);
  if (problems === null) {
    console.log("  This backup has no checksums (an early version made it), so its files could not be checked.");
  } else if (problems.length > 0) {
    const allowed = args.includes("--allow-changed");
    const say = allowed ? console.warn : console.error;
    say(`${problems.length} file(s) in this backup are not as they were when it was made:`);
    for (const p of problems.slice(0, 20)) say(`  - ${p}`);
    if (problems.length > 20) say(`  - and ${problems.length - 20} more`);
    if (!allowed) {
      console.error("Nothing was restored. Use another backup, or add --allow-changed if you made these changes yourself.");
      process.exit(3);
    }
  }

  // The check looks at PORT (from the environment or .env, default 3000). A
  // server started on another port is not seen: stop Wardyn before restoring.
  const port = Number(process.env.PORT) || 3000;
  if (await portOpen(port) && !force) {
    console.error(`Server appears to be running on :${port}. Stop it first or pass --force.`);
    process.exit(1);
  }
  console.log(`Restoring into ${STATE.root} (checked that nothing answers on port ${port}).`);

  const dbSrc = path.join(src, "secureclaw.db");
  if (existsSync(dbSrc)) {
    const dbDst = STATE.db;
    await fs.mkdir(path.dirname(dbDst), { recursive: true });
    // Move the existing db aside, together with its -wal and -shm files (left
    // behind when the server did not stop cleanly). SQLite would replay a
    // leftover -wal over the restored file and bring the newer chats back.
    const aside = dbDst + ".pre-restore-" + Date.now();
    for (const ext of ["", "-wal", "-shm"]) {
      if (existsSync(dbDst + ext)) await fs.rename(dbDst + ext, aside + ext);
    }
    await fs.copyFile(dbSrc, dbDst);
    console.log(`  db: ${statSync(dbDst).size} bytes`);
  }

  const targets: Record<string, string> = {
    config: STATE.config, memory: STATE.memory, skills: STATE.skills, logs: STATE.logs,
  };
  for (const sub of ["config", "memory", "skills", "logs"]) {
    const s = path.join(src, sub);
    if (!existsSync(s)) continue;
    if (sub === "skills") { await restoreSkills(s, targets[sub]); continue; }
    const n = await copyDir(s, targets[sub]);
    console.log(`  ${sub}: ${n} files`);
  }

  // The skills' own files go back to the folder Wardyn is started from. When
  // that is now also the data folder, the memory restored above is kept.
  const appFiles = path.join(src, "app-folder");
  if (existsSync(appFiles)) {
    const appRoot = skillFilesRoot();
    let n = await copyDir(path.join(appFiles, "config"), path.join(appRoot ?? STATE.root, "config"));
    if (appRoot) n += await copyDir(path.join(appFiles, "memory"), path.join(appRoot, "memory"));
    else if (existsSync(path.join(appFiles, "memory"))) console.log(`  app-folder/memory was not restored, so it cannot replace the memory files above. It is in ${appFiles}.`);
    console.log(`  app-folder: ${n} files`);
  }

  console.log("Restore complete.");
}

main().catch(err => { console.error("Restore failed:", err); process.exit(1); });
