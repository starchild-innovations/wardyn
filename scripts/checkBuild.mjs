// Runs before `npm start`: refuses to start built files that are not from this source.
import path from "path";
import { fileURLToPath } from "url";
import { buildProblem } from "./buildStamp.mjs";

const problem = buildProblem(path.resolve(path.dirname(fileURLToPath(import.meta.url)), ".."));
if (problem) {
  console.error(`[startup] ${problem}`);
  process.exit(1);
}
