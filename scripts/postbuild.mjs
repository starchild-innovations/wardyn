/**
 * Copies non-TS assets (HTML + CJS preload) next to compiled Electron output,
 * because tsc only emits .ts files.
 */
import { promises as fs } from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { writeBuildStamp } from "./buildStamp.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(__dirname, "..");

async function copyAssets(src, dst, exts) {
  // The Docker image is built without the desktop app's folder.
  try {
    await fs.access(src);
  } catch {
    console.log(`  skipped ${path.relative(REPO, src)} (not here)`);
    return;
  }
  await fs.mkdir(dst, { recursive: true });
  for (const entry of await fs.readdir(src, { withFileTypes: true })) {
    if (!entry.isFile()) continue;
    if (!exts.some((e) => entry.name.endsWith(e))) continue;
    await fs.copyFile(path.join(src, entry.name), path.join(dst, entry.name));
    console.log(`  copied ${entry.name}`);
  }
}

await copyAssets(
  path.join(REPO, "electron"),
  path.join(REPO, "dist", "electron"),
  [".html", ".cjs"],
);

await copyAssets(
  path.join(REPO, "electron", "assets"),
  path.join(REPO, "dist", "electron", "assets"),
  [".ico", ".png"],
);

// Each skill's SKILL.md is its description: what the Skills page shows and
// what the model is told the tool does. tsc does not copy it, and without it
// every built-in skill is described only as "Skill at <name>".
let skillDocs = 0;
for (const entry of await fs.readdir(path.join(REPO, "skills"), { withFileTypes: true })) {
  if (!entry.isDirectory()) continue;
  const src = path.join(REPO, "skills", entry.name, "SKILL.md");
  const dstDir = path.join(REPO, "dist", "skills", entry.name);
  try {
    await fs.access(src);
    await fs.access(dstDir);
  } catch {
    continue;
  }
  await fs.copyFile(src, path.join(dstDir, "SKILL.md"));
  skillDocs++;
}
console.log(`  copied ${skillDocs} SKILL.md files`);

// doctor.ts imports it, and tsc does not copy .mjs files.
await fs.copyFile(path.join(REPO, "scripts", "buildStamp.mjs"), path.join(REPO, "dist", "scripts", "buildStamp.mjs"));
writeBuildStamp(REPO);
