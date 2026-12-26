/**
 * Restore script — restores a backup created by scripts/backup.ts into the
 * live repo. Refuses to run while the server is up unless --force is passed.
 *
 * Usage:
 *   npm run restore -- --from backups/secureclaw-2026-04-15-120000
 *   npm run restore -- --from <dir> --force
 */
import "dotenv/config"; // read .env as the server does, so DATA_DIR and PORT set there are seen
import { promises as fs, existsSync, readdirSync, statSync } from "fs";
import path from "path";
import net from "net";
import { skillFilesRoot, statePaths } from "./statePaths.js";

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

async function main() {
  const args = process.argv.slice(2);
  const fromIdx = args.indexOf("--from");
  const force = args.includes("--force");
  if (fromIdx < 0) {
    console.error("Usage: npm run restore -- --from <backup-dir> [--force]");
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
