import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync, rmSync } from "fs";
import { randomUUID } from "crypto";
import path from "path";
import ts from "typescript";
import type { BuilderResult } from "./types.js";

const skillsDir = () => path.join(process.cwd(), "skills");
const distSkillsDir = () => path.join(process.cwd(), "dist", "skills");

const PROTECTED_SKILLS = new Set([
  "exec_skill",
  "filesystem_skill",
  "browser_skill",
  "web_fetch_skill",
  "code_runner_skill",
  "database_skill",
]);

const LANGUAGE_FILES: Record<string, string> = {
  python: "main.py",
  go: "main.go",
  cpp: "main.cpp",
};

const BUILT_PROGRAMS = ["skill", "skill.exe", "skill_test", "skill_test.exe"];

export function sanitizeName(name: string): string {
  return name
    .toLowerCase()
    .replace(/[^a-z0-9_]/g, "")
    .slice(0, 50);
}

/**
 * True only for a name that is already a plain skill folder name: lower-case
 * letters, digits and underscores. Anything with a path separator, a dot or
 * other characters is refused, so a name can never point outside a skills
 * folder.
 */
export function isPlainSkillName(name: unknown): name is string {
  return typeof name === "string" && /^[a-z0-9_]{1,50}$/.test(name);
}

export function skillExists(name: string): boolean {
  return existsSync(path.join(skillsDir(), name));
}

export function isProtected(name: string): boolean {
  return PROTECTED_SKILLS.has(name);
}

export interface SkillFile {
  name: string;
  content: string;
}

/**
 * The files a skill is made of, exactly as they are installed. The approval
 * page, the pending copy, the build folder and the installer all use this one
 * list, so what is reviewed is what runs. index.ts is the file Wardyn loads;
 * for a Python, Go or C++ skill it is the launcher that starts the main file.
 */
export function skillFiles(
  skill: Pick<BuilderResult, "language" | "code" | "wrapperCode" | "skillMd">
): SkillFile[] {
  const files: SkillFile[] = [{ name: "index.ts", content: skill.wrapperCode ?? skill.code }];
  const mainFile = Object.hasOwn(LANGUAGE_FILES, skill.language) ? LANGUAGE_FILES[skill.language] : undefined;
  if (mainFile) files.push({ name: mainFile, content: skill.code });
  files.push({ name: "SKILL.md", content: skill.skillMd });
  return files;
}

/**
 * Put a skill in a folder of its own under sandbox/ to be checked and tried.
 * Nothing loads skills from there. It sits at the same depth as a folder in
 * skills/, so imports such as "../../src/..." resolve the same way.
 */
export function stageSkill(result: BuilderResult): string {
  const dir = path.join(process.cwd(), "sandbox", `build-${randomUUID()}`);
  mkdirSync(dir, { recursive: true });
  for (const file of skillFiles(result)) {
    writeFileSync(path.join(dir, file.name), file.content, "utf8");
  }
  return dir;
}

export function removeStage(dir: string): void {
  try { rmSync(dir, { recursive: true, force: true }); } catch {}
}

/** index.ts as JavaScript. Throws when it does not parse. */
function compileIndex(source: string): string {
  const out = ts.transpileModule(source, {
    fileName: "index.ts",
    reportDiagnostics: true,
    compilerOptions: {
      target: ts.ScriptTarget.ES2022,
      module: ts.ModuleKind.ES2022,
      esModuleInterop: true,
    },
  });
  const errors = (out.diagnostics ?? []).filter(d => d.category === ts.DiagnosticCategory.Error);
  if (errors.length > 0) {
    throw new Error(`index.ts does not compile: ${ts.flattenDiagnosticMessageText(errors[0].messageText, " ")}`);
  }
  return out.outputText;
}

export const NO_EXECUTE = "index.ts exports no execute function, so Wardyn could not run it.";

/**
 * True when index.ts has an export called `execute`, the function Wardyn calls.
 * Read from the source without running it. `export *` counts, because what it
 * brings in cannot be seen here.
 */
export function exportsExecute(source: string): boolean {
  const file = ts.createSourceFile("index.ts", source, ts.ScriptTarget.ES2022, true);
  const binds = (name: ts.BindingName): boolean =>
    ts.isIdentifier(name)
      ? name.text === "execute"
      : name.elements.some(e => !ts.isOmittedExpression(e) && binds(e.name));
  return file.statements.some(s => {
    if (ts.isExportDeclaration(s)) {
      if (s.isTypeOnly) return false;
      if (!s.exportClause) return true;
      return ts.isNamedExports(s.exportClause)
        ? s.exportClause.elements.some(e => !e.isTypeOnly && e.name.text === "execute")
        : s.exportClause.name.text === "execute";
    }
    const flags = ts.canHaveModifiers(s) ? ts.getModifiers(s)?.map(m => m.kind) ?? [] : [];
    if (!flags.includes(ts.SyntaxKind.ExportKeyword) || flags.includes(ts.SyntaxKind.DefaultKeyword)) return false;
    if (ts.isFunctionDeclaration(s)) return s.name?.text === "execute";
    return ts.isVariableStatement(s) && s.declarationList.declarations.some(d => binds(d.name));
  });
}

/**
 * Install a skill into the folders Wardyn loads from. Call this only for a
 * skill that may run: one that was approved, or any when the queue is off.
 * It is compiled first, so a skill that does not compile changes nothing and
 * an installed version keeps working.
 */
export function writeSkill(result: BuilderResult): void {
  if (!isPlainSkillName(result.name)) throw new Error("Invalid skill name");
  if (isProtected(result.name)) throw new Error(`Cannot overwrite protected skill: ${result.name}`);

  const files = skillFiles(result);
  const js = compileIndex(files[0].content);
  if (!exportsExecute(files[0].content)) throw new Error(NO_EXECUTE);

  const skillDir = path.join(skillsDir(), result.name);
  mkdirSync(skillDir, { recursive: true });

  // Files of the previous version that this one does not have. The compiled
  // C++ program goes too: the launcher would go on running the old one.
  const names = new Set(files.map(f => f.name));
  for (const old of [...Object.values(LANGUAGE_FILES), ...BUILT_PROGRAMS]) {
    if (!names.has(old)) rmSync(path.join(skillDir, old), { force: true });
  }
  for (const file of files) {
    writeFileSync(path.join(skillDir, file.name), file.content, "utf8");
  }

  // The built server loads dist/skills. Without a build it loads skills/.
  if (existsSync(distSkillsDir())) {
    const distDir = path.join(distSkillsDir(), result.name);
    mkdirSync(distDir, { recursive: true });
    writeFileSync(path.join(distDir, "index.js"), js, "utf8");
    writeFileSync(path.join(distDir, "SKILL.md"), result.skillMd, "utf8");
  }
}

/**
 * Compile a skill that is already in skills/ for the built server, which loads
 * dist/skills. Without a build there is nothing to do. Throws when index.ts
 * does not compile.
 */
export function buildInstalledSkill(name: string): void {
  if (!existsSync(distSkillsDir())) return;
  const skillDir = path.join(skillsDir(), name);
  const js = compileIndex(readFileSync(path.join(skillDir, "index.ts"), "utf8"));
  const distDir = path.join(distSkillsDir(), name);
  mkdirSync(distDir, { recursive: true });
  writeFileSync(path.join(distDir, "index.js"), js, "utf8");
  const md = path.join(skillDir, "SKILL.md");
  if (existsSync(md)) writeFileSync(path.join(distDir, "SKILL.md"), readFileSync(md));
}

/**
 * True when `root` has a folder with exactly this name. Compared against the
 * folder listing, so "../x", "." or, on Windows, "EXEC_SKILL" and "exec_skill."
 * (other spellings of the same folder) never match.
 */
function listsFolder(root: string, name: string): boolean {
  if (!existsSync(root)) return false;
  return readdirSync(root, { withFileTypes: true }).some(d => d.isDirectory() && d.name === name);
}

export function deleteSkill(name: string): void {
  if (isProtected(name)) {
    throw new Error(`Cannot delete protected skill: ${name}`);
  }
  if (!listsFolder(skillsDir(), name) && !listsFolder(distSkillsDir(), name)) {
    throw new Error(`Skill "${name}" does not exist`);
  }
  const skillDir = path.join(skillsDir(), name);
  const distDir = path.join(distSkillsDir(), name);

  if (existsSync(skillDir)) {
    rmSync(skillDir, { recursive: true, force: true });
  }

  // Also clean up compiled version in dist/ to prevent stale/orphaned skills
  if (existsSync(distDir)) {
    rmSync(distDir, { recursive: true, force: true });
  }
}
