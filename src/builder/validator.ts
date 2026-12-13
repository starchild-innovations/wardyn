import { spawn } from "child_process";
import { createRequire } from "module";
import path from "path";
import type { ValidationResult } from "./types.js";

const TSC = createRequire(import.meta.url).resolve("typescript/lib/tsc.js");
const TIMEOUT_MS = 30_000;

/** Check the skill files in `skillDir` (a build folder, see stageSkill). */
export async function validate(skillDir: string, language: string): Promise<ValidationResult> {

  switch (language) {
    case "typescript":
      return validateTypeScript(skillDir);
    case "python":
      return validatePython(path.join(skillDir, "main.py"));
    case "go":
      return validateGo(path.join(skillDir, "main.go"));
    case "cpp":
      return validateCpp(path.join(skillDir, "main.cpp"));
    default:
      return { valid: false, output: `Unknown language: ${language}` };
  }
}

/** Run with this Node, not through npx: no shell, so any install path works. */
function validateTypeScript(skillDir: string): Promise<ValidationResult> {
  const indexPath = path.join(skillDir, "index.ts");
  return runCommand(process.execPath, [
    TSC, "--noEmit", "--esModuleInterop",
    "--module", "nodenext", "--moduleResolution", "nodenext",
    "--target", "ES2022", "--skipLibCheck",
    indexPath,
  ]);
}

// Reads the file as bytes, so Python applies its own source-encoding rules.
const PYTHON_CHECK = `
import ast, sys
try:
    with open(sys.argv[1], "rb") as f:
        ast.parse(f.read())
    print("Syntax OK")
except (SyntaxError, ValueError) as e:
    print(f"{type(e).__name__}: {e}", file=sys.stderr)
    sys.exit(1)
`;

/** Parse the file without running it. */
function validatePython(filePath: string): Promise<ValidationResult> {
  return runCommand(process.platform === "win32" ? "python" : "python3", ["-I", "-c", PYTHON_CHECK, filePath]);
}

function validateGo(filePath: string): Promise<ValidationResult> {
  const nullDev = process.platform === "win32" ? "NUL" : "/dev/null";
  return runCommand("go", ["build", "-o", nullDev, filePath]);
}

function validateCpp(filePath: string): Promise<ValidationResult> {
  return runCommand("g++", ["-fsyntax-only", filePath]);
}

function runCommand(cmd: string, args: string[]): Promise<ValidationResult> {
  return new Promise((resolve) => {
    const proc = spawn(cmd, args, {
      cwd: process.cwd(),
      timeout: TIMEOUT_MS,
      stdio: ["ignore", "pipe", "pipe"],
    });

    let stdout = "";
    let stderr = "";

    proc.stdout.on("data", (d: Buffer) => { stdout += d.toString(); });
    proc.stderr.on("data", (d: Buffer) => { stderr += d.toString(); });

    proc.on("close", (code) => {
      const output = (stdout + "\n" + stderr).trim();
      resolve({ valid: code === 0, output: output || (code === 0 ? "Validation passed" : `Exit code ${code}`) });
    });

    proc.on("error", (err) => {
      resolve({
        valid: false, unavailable: true,
        output: `Command not found or failed: ${err.message}. Is ${cmd} installed?`,
      });
    });
  });
}
