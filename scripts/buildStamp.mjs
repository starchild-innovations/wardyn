/**
 * Says whether dist/ was built from the source that is here. `npm start` runs
 * dist/, which `git pull` does not change, so without this an update that was not
 * followed by `npm run build` would go on running the old version unnoticed.
 *
 * Plain JavaScript, because `npm start` uses it before anything is compiled.
 * skills/ is left out: Wardyn writes the skills you build there itself. The
 * version number still catches a release that changed only a built-in skill.
 */
import { createHash } from "crypto";
import { existsSync, readdirSync, readFileSync, writeFileSync } from "fs";
import path from "path";

const SOURCE_DIRS = ["src", "scripts", "electron"];
const stampFile = (root) => path.join(root, "dist", "build-stamp.json");

function sourceFiles(root, dir, out = []) {
  const full = path.join(root, dir);
  if (!existsSync(full)) return out;
  for (const e of readdirSync(full, { withFileTypes: true })) {
    const rel = `${dir}/${e.name}`;
    if (e.isDirectory()) {
      if (e.name !== "node_modules" && e.name !== "node-runtime") sourceFiles(root, rel, out);
    } else if (/\.(ts|mjs|cjs|html)$/.test(e.name)) out.push(rel);
  }
  return out;
}

function currentSource(root) {
  const hash = createHash("sha256");
  const files = SOURCE_DIRS.flatMap((d) => sourceFiles(root, d)).sort();
  for (const f of files) {
    // Git may change line endings on checkout; that is not a change of source.
    hash.update(f + "\0" + readFileSync(path.join(root, f), "utf8").replace(/\r\n/g, "\n") + "\0");
  }
  const { version } = JSON.parse(readFileSync(path.join(root, "package.json"), "utf8"));
  return { version, source: hash.digest("hex") };
}

export function writeBuildStamp(root) {
  writeFileSync(stampFile(root), JSON.stringify(currentSource(root)) + "\n");
}

/** null when dist/ matches the source, otherwise one plain line about what to do. */
export function buildProblem(root) {
  if (!existsSync(path.join(root, "dist", "src", "Gateway.js"))) {
    return "Wardyn has not been built yet. Run: npm run build";
  }
  // Only the built files are here (a packaged copy): nothing to compare with.
  if (!existsSync(path.join(root, "src"))) return null;
  const now = currentSource(root);
  let built;
  try {
    built = JSON.parse(readFileSync(stampFile(root), "utf8"));
  } catch {
    return `The built files in dist/ may be from an earlier version than this one (${now.version}). Run: npm run build`;
  }
  if (built.version !== now.version) {
    return `The built files in dist/ are version ${built.version}, but this is ${now.version}. Run: npm run build`;
  }
  if (built.source !== now.source) {
    return "The source has changed since dist/ was built. Run: npm run build";
  }
  return null;
}
