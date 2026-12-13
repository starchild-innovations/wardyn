import { existsSync, readFileSync, writeFileSync, mkdirSync, rmSync } from "fs";
import { createHash } from "crypto";
import path from "path";
import type { ClawPackage, HubRegistryEntry } from "./hubTypes.js";
import { writeSkill, stageSkill, removeStage, isProtected, sanitizeName, isPlainSkillName, exportsExecute, NO_EXECUTE } from "../builder/skillWriter.js";
import { standardWrapper } from "../builder/builderAgent.js";
import { submitForApproval } from "../security/approvalQueue.js";
import { assertSafe } from "../security/safetySpine.js";
import { assertCodeSafe, type ASTWarning } from "../security/astAnalyzer.js";
import { validate } from "../builder/validator.js";
import { smokeTest } from "../builder/smokeTest.js";
import { loadSkills } from "../skills/loader.js";
import type { BuilderResult } from "../builder/types.js";
import { guardedGet, type GuardedGetOptions } from "../security/ssrfGuard.js";
import { createSignedManifest, verifySkillCode, contentHash } from "../security/skillSigning.js";
import { getDb } from "../db.js";
import { paths } from "../paths.js";

const HUB_DIR = paths.hub();

function ensureHubDir(): void {
  if (!existsSync(HUB_DIR)) mkdirSync(HUB_DIR, { recursive: true });
}

function computeChecksum(code: string): string {
  return createHash("sha256").update(code).digest("hex");
}

function detectLanguage(skillDir: string): string {
  if (existsSync(path.join(skillDir, "main.py"))) return "python";
  if (existsSync(path.join(skillDir, "main.go"))) return "go";
  if (existsSync(path.join(skillDir, "main.cpp"))) return "cpp";
  return "typescript";
}

/** A package file directly inside the hub folder, whatever the stored name says. */
const packagePath = (fileName: string) => path.join(HUB_DIR, path.basename(fileName));

export function exportSkill(skillName: string, author: string, version = "1.0.0"): ClawPackage {
  const name = sanitizeName(skillName);
  if (!name) throw new Error("Invalid skill name");
  // The version becomes part of the file name.
  if (typeof version !== "string" || !/^[0-9A-Za-z][0-9A-Za-z.+_-]{0,49}$/.test(version)) {
    throw new Error("Invalid version: use letters, digits, dots, plus signs, underscores and dashes (for example 1.0.0).");
  }
  if (isProtected(name)) throw new Error(`Cannot export protected skill: ${name}`);

  const skillDir = path.join(process.cwd(), "skills", name);
  if (!existsSync(skillDir)) throw new Error(`Skill "${name}" not found`);

  const language = detectLanguage(skillDir);

  // Read main code
  let code: string;
  let wrapperCode: string | undefined;
  if (language === "typescript") {
    code = readFileSync(path.join(skillDir, "index.ts"), "utf8");
  } else {
    const langFiles: Record<string, string> = { python: "main.py", go: "main.go", cpp: "main.cpp" };
    code = readFileSync(path.join(skillDir, langFiles[language]), "utf8");
    const wrapperPath = path.join(skillDir, "index.ts");
    if (existsSync(wrapperPath)) {
      wrapperCode = readFileSync(wrapperPath, "utf8");
    }
  }

  // Read SKILL.md
  const mdPath = path.join(skillDir, "SKILL.md");
  const skillMd = existsSync(mdPath) ? readFileSync(mdPath, "utf8").trim() : name;

  // Get parameters from loaded skills
  const skills = loadSkills();
  const meta = skills.find(s => s.name === name);
  const parameters = meta?.parameters ?? {};

  const checksum = computeChecksum(code);
  const exportedAt = new Date().toISOString();
  const fileName = `${name}-${version}.claw`;

  // Sign the skill manifest with Ed25519
  const signed = createSignedManifest(name, version, language, code, author, undefined,
    { code, wrapperCode, skillMd, parameters });

  const pkg: ClawPackage = {
    formatVersion: 1,
    name,
    language,
    description: skillMd.split("\n")[0],
    parameters,
    code,
    wrapperCode,
    skillMd,
    version,
    author,
    exportedAt,
    checksum,
    signedManifest: signed,
  };

  // Write .claw file
  ensureHubDir();
  writeFileSync(path.join(HUB_DIR, fileName), JSON.stringify(pkg, null, 2), "utf8");

  // Update registry in SQLite
  const db = getDb();
  db.prepare(`
    INSERT INTO hub_packages (name, version, language, description, author, exported_at, file_name, checksum)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(name) DO UPDATE SET
      version = excluded.version, language = excluded.language,
      description = excluded.description, author = excluded.author,
      exported_at = excluded.exported_at, file_name = excluded.file_name,
      checksum = excluded.checksum
  `).run(name, version, language, pkg.description, author, exportedAt, fileName, checksum);

  return pkg;
}

const LANGUAGES = ["typescript", "python", "go", "cpp"];

/**
 * Check a package's shape, checksum and signature before anything is done with
 * it. A wrong checksum or signature is an error. What the reviewer should know
 * (no signature, a launcher Wardyn did not write) comes back as notes.
 */
export function checkPackage(pkg: any): { error?: string; notes: ASTWarning[] } {
  const notes: ASTWarning[] = [];
  const refuse = (error: string) => ({ error, notes });

  if (!pkg || typeof pkg !== "object" || typeof pkg.code !== "string" || !pkg.code) {
    return refuse("Missing required fields");
  }
  for (const field of ["language", "description", "skillMd", "author", "wrapperCode"]) {
    if (pkg[field] != null && typeof pkg[field] !== "string") return refuse(`Invalid package: "${field}" must be text.`);
  }
  for (const field of ["parameters", "sampleArgs"]) {
    if (pkg[field] != null && (typeof pkg[field] !== "object" || Array.isArray(pkg[field]))) {
      return refuse(`Invalid package: "${field}" must be an object.`);
    }
  }

  const language = pkg.language || "typescript";
  if (!LANGUAGES.includes(language)) return refuse(`Unsupported language: ${language}`);
  // index.ts is the file that runs. A TypeScript skill has only that one, so a
  // second piece of code could only be there to run in place of the one shown.
  if (language === "typescript" && pkg.wrapperCode && pkg.wrapperCode !== pkg.code) {
    return refuse("This TypeScript package carries a second code file (wrapperCode) that would run instead of its code.");
  }
  if (language !== "typescript" && !pkg.wrapperCode) {
    return refuse(`This ${language} package has no launcher (wrapperCode), so it cannot run.`);
  }

  if (!exportsExecute(pkg.wrapperCode || pkg.code)) return refuse(`This package cannot run: ${NO_EXECUTE}`);

  if (pkg.checksum != null && pkg.checksum !== "") {
    if (pkg.checksum !== computeChecksum(pkg.code)) {
      return refuse("Checksum mismatch -- package may be corrupted");
    }
  } else {
    notes.push({ type: "no_checksum", severity: "warn", description: "The package has no checksum." });
  }

  if (pkg.signedManifest) {
    const sig = verifySkillCode(pkg.signedManifest, pkg.code);
    if (!sig.valid) return refuse(`Signature verification failed: ${sig.reason}`);
    const manifest = pkg.signedManifest.manifest;
    if (manifest.name !== pkg.name || manifest.language !== language) {
      return refuse("Signature verification failed: it was made for a different skill.");
    }
    if (manifest.contentHash != null) {
      if (manifest.contentHash !== contentHash(pkg)) {
        return refuse("Signature verification failed: the launcher, description or parameters were changed after signing.");
      }
    } else {
      notes.push({
        type: "partial_signature", severity: "warn",
        description: "Signed by an older version: the signature covers the main code only, not SKILL.md or the parameters"
          + (language === "typescript" ? "." : ", nor index.ts."),
      });
    }
    notes.push({
      type: "signature", severity: "info",
      description: "The signature is valid: the package was not changed after signing. It does not prove who signed it.",
    });
  } else {
    notes.push({ type: "unsigned", severity: "warn", description: "The package is not signed." });
  }

  if (language !== "typescript" && pkg.wrapperCode !== standardWrapper(language, pkg.parameters)) {
    notes.push({
      type: "custom_launcher", severity: "warn", location: "index.ts",
      description: `Not Wardyn's own launcher for a ${language} skill. It is the file that runs, so read it.`,
    });
  }
  return { notes };
}

/** Analyze everything in a package that would run. */
async function analyzePackage(pkg: ClawPackage, language: string): Promise<ASTWarning[]> {
  const warnings = [...(await assertCodeSafe(pkg.code, language)).warnings];
  // Wardyn's own launcher starts a process by design; only flag another one.
  if (language !== "typescript" && pkg.wrapperCode !== standardWrapper(language, pkg.parameters)) {
    const wrapper = await assertCodeSafe(pkg.wrapperCode!, "typescript");
    warnings.push(...wrapper.warnings.map(w => ({
      ...w, location: w.location ? `index.ts ${w.location}` : "index.ts",
    })));
  }
  return warnings;
}

function packageToResult(pkg: ClawPackage, name: string): BuilderResult {
  return {
    name,
    language: pkg.language || "typescript",
    description: pkg.description || name,
    parameters: pkg.parameters || {},
    secrets: undefined,
    code: pkg.code,
    wrapperCode: pkg.wrapperCode || undefined,
    skillMd: pkg.skillMd || pkg.description || name,
    validationOutput: "",
    success: true,
    attempts: 1,
    sampleArgs: pkg.sampleArgs,
  };
}

/** Install a package directly. Used only when the approval queue is off. */
export async function importSkill(
  pkg: ClawPackage,
  runSmokeTestFlag = false
): Promise<{ success: boolean; error?: string }> {
  if (pkg?.formatVersion !== 1) return { success: false, error: "Unsupported format version" };
  if (!pkg.name || !pkg.code || !pkg.language) return { success: false, error: "Missing required fields" };

  const name = sanitizeName(String(pkg.name));
  if (!name) return { success: false, error: "Invalid skill name" };
  if (isProtected(name)) return { success: false, error: `Cannot overwrite protected skill: ${name}` };

  const checked = checkPackage(pkg);
  if (checked.error) return { success: false, error: checked.error };

  // Safety check -- regex + AST analysis
  try {
    assertSafe(pkg.code);
    if (pkg.wrapperCode) assertSafe(pkg.wrapperCode);
  } catch (err: any) {
    return { success: false, error: err.message };
  }
  const blockers = (await analyzePackage(pkg, pkg.language)).filter(w => w.severity === "block");
  if (blockers.length > 0) {
    return { success: false, error: `AST analysis blocked: ${blockers.map(b => b.description).join("; ")}` };
  }

  // Check it in a build folder first, so an import that fails leaves an
  // installed skill of the same name as it was.
  const result = packageToResult(pkg, name);
  const stage = stageSkill(result);
  try {
    const validation = await validate(stage, pkg.language);
    if (!validation.valid) return { success: false, error: `Validation failed: ${validation.output}` };

    if (runSmokeTestFlag && pkg.sampleArgs) {
      const smoke = await smokeTest(stage, pkg.language, pkg.parameters ?? {}, pkg.sampleArgs);
      if (smoke.notTested) {
        return { success: false, error: `Not installed, because it could not be tested: ${smoke.notTested} To install it anyway, import it without the test.` };
      }
      if (!smoke.passed && !smoke.softFail) {
        return { success: false, error: `Smoke test failed: ${smoke.error || smoke.output}` };
      }
    }
    writeSkill(result);
  } catch (err: any) {
    return { success: false, error: err.message };
  } finally {
    removeStage(stage);
  }

  return { success: true };
}

/**
 * Put an imported package into the approval queue instead of installing it.
 * The package name becomes a folder name, so it is checked first: a name with
 * a path in it, or the name of a protected built-in skill, is refused. So is a
 * package whose checksum or signature is wrong. Nothing is written for those.
 */
export async function queueImportForApproval(
  pkg: any
): Promise<{ status: number; body: Record<string, unknown> }> {
  const refuse = (error: string) => ({ status: 400, body: { ok: false, error } });
  if (!pkg || typeof pkg !== "object" || typeof pkg.code !== "string" || !pkg.code) {
    return refuse("Missing required fields");
  }
  if (!isPlainSkillName(pkg.name)) {
    return refuse("Invalid skill name: use lower-case letters, digits and underscores only (at most 50 characters).");
  }
  if (isProtected(pkg.name)) return refuse(`Cannot overwrite protected skill: ${pkg.name}`);

  const checked = checkPackage(pkg);
  if (checked.error) return refuse(checked.error);

  const result = packageToResult(pkg, pkg.name);
  const notes = [...checked.notes, ...(await analyzePackage(pkg, result.language))];
  const approval = submitForApproval(result, "import", notes, pkg.author ?? undefined);
  return {
    status: 200,
    body: {
      ok: true, requiresApproval: true,
      approvalId: approval.id, skillName: pkg.name,
      astWarnings: approval.astWarnings ?? [],
    },
  };
}

/** Download a .claw package from a URL. Private addresses are refused at every step. */
export async function fetchPackage(
  url: string,
  options: GuardedGetOptions = {}
): Promise<{ pkg?: ClawPackage; error?: string }> {
  try {
    const res = await guardedGet(url, options);
    if (res.status < 200 || res.status > 299) return { error: `HTTP ${res.status}: ${res.statusText}` };
    return { pkg: JSON.parse(res.body) };
  } catch (err: any) {
    if (err instanceof SyntaxError) return { error: "Fetch failed: the address did not return a package (not JSON)." };
    const message = String(err?.message ?? err);
    return { error: message.startsWith("SSRF block") ? message : `Fetch failed: ${message}` };
  }
}

export async function importFromUrl(
  url: string,
  runSmokeTestFlag = false
): Promise<{ success: boolean; error?: string }> {
  const fetched = await fetchPackage(url);
  if (!fetched.pkg) return { success: false, error: fetched.error ?? "The address returned no package" };
  return importSkill(fetched.pkg, runSmokeTestFlag);
}

export function listPackages(): HubRegistryEntry[] {
  const db = getDb();
  const rows = db.prepare("SELECT * FROM hub_packages ORDER BY name").all() as any[];
  return rows.map(r => ({
    name: r.name, version: r.version, language: r.language,
    description: r.description, author: r.author,
    exportedAt: r.exported_at, fileName: r.file_name, checksum: r.checksum,
  }));
}

export function getPackage(name: string): ClawPackage | null {
  const db = getDb();
  const entry = db.prepare("SELECT file_name FROM hub_packages WHERE name = ?").get(name) as any;
  if (!entry) return null;

  const filePath = packagePath(entry.file_name);
  if (!existsSync(filePath)) return null;

  try {
    return JSON.parse(readFileSync(filePath, "utf8"));
  } catch {
    return null;
  }
}

export function deletePackage(name: string): void {
  const db = getDb();
  const entry = db.prepare("SELECT file_name FROM hub_packages WHERE name = ?").get(name) as any;
  if (!entry) throw new Error(`Package "${name}" not found in registry`);

  const filePath = packagePath(entry.file_name);
  if (existsSync(filePath)) rmSync(filePath);

  db.prepare("DELETE FROM hub_packages WHERE name = ?").run(name);
}
