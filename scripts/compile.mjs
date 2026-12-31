/**
 * Compiles the source with tsc. An error anywhere stops the build, except in
 * skills/: Wardyn installs the skills you build or import there, and those are
 * checked less strictly when they are made than Wardyn's own code is. Such an
 * error is shown, but a skill that ran before must not keep Wardyn from being
 * built, and so from starting, after an update. tsc writes the JavaScript
 * either way.
 *
 * In CI every error stops the build, so the skills that ship stay clean.
 */
import { spawnSync } from "child_process";
import { createRequire } from "module";
import path from "path";
import { fileURLToPath } from "url";

/** What tsc printed, sorted: errors per skill folder, and whether there is any other error. */
export function sortErrors(output) {
  const skills = new Map();
  let other = false;
  for (const line of output.split(/\r?\n/)) {
    if (!/\berror TS\d+:/.test(line) || /^\s/.test(line)) continue;
    const name = /^skills[\\/]([^\\/]+)[\\/][^(]*\(\d+,\d+\): error TS/.exec(line)?.[1];
    if (name) skills.set(name, [...(skills.get(name) ?? []), line]);
    else other = true;
  }
  return { skills, other };
}

export function compile(root, { strictSkills = !!process.env.CI, project = "tsconfig.json" } = {}) {
  const tsc = createRequire(import.meta.url).resolve("typescript/lib/tsc.js");
  const run = spawnSync(process.execPath, [tsc, "-p", project, "--pretty", "false"], { cwd: root, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  if (run.status === 0) return 0;
  const output = `${run.stdout ?? ""}${run.stderr ?? ""}`;
  const { skills, other } = sortErrors(output);
  if (other || strictSkills || skills.size === 0) {
    console.error(output.trim() || `tsc did not finish: ${run.error?.message ?? `exit code ${run.status}`}`);
    return run.status || 1;
  }
  for (const [name, errors] of skills) {
    console.warn(`  skills/${name}: built with ${errors.length} type warning(s), the first: ${errors[0].replace(/^[^:]*: error /, "")}`);
  }
  return 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exit(compile(path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")));
}
