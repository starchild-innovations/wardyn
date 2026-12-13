/**
 * The two files shown on the Setup page under "Memory & Soul", and the shipped
 * examples a new data folder starts from.
 */

import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "fs";
import path from "path";
import { paths } from "./paths.js";

const MEMORY = "MEMORY.md";
const SOUL = "SOUL.md";

/**
 * A file that does not exist reads as empty. Any other failure throws, so the
 * page can tell "empty" from "could not be read" and never saves over a file
 * it could not show. The error names the file, not its path.
 */
function readOrEmpty(name: string): string {
  try {
    return readFileSync(paths.memory(name), "utf8");
  } catch (err: any) {
    if (err?.code === "ENOENT") return "";
    throw new Error(`Could not read ${name} (${err?.code ?? "unknown error"}).`);
  }
}

function save(name: string, content: string): void {
  const file = paths.memory(name);
  // An empty box for a file that is not there is not a change. An empty
  // SOUL.md would also keep the example from being copied in at the next start.
  if (content === "" && !existsSync(file)) return;
  writeFileSync(file, content, "utf8");
}

export function readMemoryFiles(): { memory: string; soul: string } {
  return { memory: readOrEmpty(MEMORY), soul: readOrEmpty(SOUL) };
}

export function saveMemoryFiles(files: { memory: string; soul: string }): void {
  mkdirSync(paths.memory(), { recursive: true });
  save(MEMORY, files.memory);
  save(SOUL, files.soul);
}

/**
 * Copy a shipped file into place when the user has none. In the Docker image
 * the examples are under defaults/, because a mounted memory/ or config/
 * folder hides the ones next to it.
 */
function seed(target: string, folder: string, example: string): void {
  if (existsSync(target)) return;
  for (const source of [
    path.join(paths.appRoot, folder, example),
    path.join(paths.appRoot, "defaults", folder, example),
  ]) {
    if (!existsSync(source)) continue;
    try {
      mkdirSync(path.dirname(target), { recursive: true });
      copyFileSync(source, target);
    } catch (err: any) {
      console.warn(`[setup] could not create ${path.basename(target)}: ${err?.code ?? err?.message}`);
    }
    return;
  }
}

/** Personal files are git-ignored; a fresh install gets the shipped examples. */
export function seedPersonalFiles(): void {
  seed(paths.memory(SOUL), "memory", "SOUL.example.md");
  // In a checkout these two are already in place. They are missing when
  // DATA_DIR points at a folder of its own.
  seed(paths.memory(MEMORY), "memory", MEMORY);
  seed(paths.memory("STRATEGIST.md"), "memory", "STRATEGIST.md");
  seed(paths.config("heartbeat.json"), "config", "heartbeat.example.json");
}
