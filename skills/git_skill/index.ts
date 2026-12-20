import { execFile } from "child_process";
import { mkdirSync } from "fs";
import os from "os";
import crypto from "crypto";
import path from "path";

export const parameters = {
  type: "object",
  properties: {
    action: {
      type: "string",
      enum: ["status", "log", "diff", "branch", "checkout", "commit", "add", "stash", "blame", "show"],
      description: "Git action to perform",
    },
    repoPath: {
      type: "string",
      description: "Relative path to repo inside sandbox (default: sandbox root). Must be within sandbox/.",
    },
    // Action-specific args
    message: { type: "string", description: "Commit message (required for commit)" },
    files: {
      type: "array",
      items: { type: "string" },
      description: "Files to add/stage (for add action). Use ['.'] for all.",
    },
    branch: { type: "string", description: "Branch name (for checkout/branch)" },
    createBranch: { type: "boolean", description: "Create new branch on checkout (default: false)" },
    filePath: { type: "string", description: "File path for blame/diff (relative to repo)" },
    count: { type: "number", description: "Number of log entries (default: 10, max: 50)" },
    stashAction: { type: "string", enum: ["push", "pop", "list", "drop"], description: "Stash sub-action (default: push)" },
    ref: { type: "string", description: "Commit ref for show (default: HEAD)" },
  },
  required: ["action"],
};

/* ────────────────────── constants ────────────────────── */

const SANDBOX_DIR = path.join(process.cwd(), "sandbox");
const TIMEOUT = 15000;
const MAX_OUTPUT = 20000; // chars

// Blocked git commands that could be destructive or escape sandbox
const BLOCKED_ACTIONS = new Set(["push", "pull", "fetch", "remote", "clone", "submodule", "rebase", "reset"]);

/* ────────────────────── settings a repository cannot change ────────────────────── */

// A folder that does not exist, so git never finds a hook to run.
const NO_HOOKS_DIR = path
  .join(os.tmpdir(), `wardyn-no-hooks-${crypto.randomBytes(8).toString("hex")}`)
  .replace(/\\/g, "/");

/**
 * A repository's own config (.git/config) can name programs for git to run:
 * a file-system monitor, hooks, a signing program. Anything able to write
 * that file could then run a program through this skill. These settings go
 * on git's command line, which wins over the repository's config.
 */
export const PINNED_CONFIG: readonly string[] = [
  "core.fsmonitor=false",              // no file-system monitor program
  `core.hooksPath=${NO_HOOKS_DIR}`,    // no hooks
  "safe.bareRepository=explicit",      // a folder that only looks like a bare repository is not used
  "commit.gpgSign=false",              // no signing program
  "log.showSignature=false",           // no signature-checking program
  "credential.helper=",                // no credential program
  "core.askPass=",
  "submodule.recurse=false",           // git is not run inside submodules
  "diff.ignoreSubmodules=all",
  "diff.submodule=short",
  "status.submoduleSummary=false",
  "gc.auto=0",                         // no housekeeping run after a commit
  "maintenance.auto=false",
];

/** The options that go before every git command this skill runs. */
export function pinnedArgs(): string[] {
  return ["--no-pager", ...PINNED_CONFIG.flatMap(setting => ["-c", setting])];
}

// Settings under names the repository chooses, which cannot be pinned above:
// filter, diff and merge programs, and a work tree somewhere else.
const REFUSED_REPO_KEYS: RegExp[] = [
  /^filter\..*\.(clean|smudge|process)$/i,
  /^diff\..*\.(command|textconv)$/i,
  /^diff\.external$/i,
  /^merge\..*\.driver$/i,
  /^core\.worktree$/i,
  /^extensions\.worktreeconfig$/i,
];

/** The names in a repository's own config that make this skill refuse it. */
export function refusedRepoKeys(names: string[]): string[] {
  return [...new Set(names.filter(name => REFUSED_REPO_KEYS.some(re => re.test(name))))];
}

/**
 * Reads the names set in the repository's own config (included files too)
 * and refuses the repository when one of them names a program for git to run
 * or moves the work tree. Reading the config runs nothing.
 */
async function assertRepoConfigSafe(cwd: string): Promise<void> {
  let listed: string;
  try {
    listed = await runGit(["config", "--local", "--includes", "--list", "--name-only", "-z"], cwd);
  } catch (err: any) {
    if (/inside a git repository|not a git repository/i.test(err.message)) {
      throw new Error("fatal: not a git repository (git is not allowed to look above the sandbox for one)");
    }
    throw new Error(`Git was not run, because this repository's config could not be read: ${err.message}`);
  }
  const refused = refusedRepoKeys(listed.split("\0").map(name => name.trim()).filter(Boolean));
  if (refused.length > 0) {
    throw new Error(
      `Git was not run: this repository's own config sets ${refused.join(", ")}, ` +
      "which names a program for git to run or moves its work tree. Remove that setting to use the git skill here."
    );
  }
}

/* ────────────────────── path safety ────────────────────── */

function safeRepoPath(relPath?: string): string {
  if (!relPath) return SANDBOX_DIR;
  if (path.isAbsolute(relPath)) throw new Error("Absolute paths not allowed");
  const resolved = path.resolve(SANDBOX_DIR, relPath);
  const normalSandbox = path.resolve(SANDBOX_DIR) + path.sep;
  if (!resolved.startsWith(normalSandbox) && resolved !== path.resolve(SANDBOX_DIR)) {
    throw new Error("Path escapes sandbox boundary");
  }
  return resolved;
}

/* ────────────────────── argument safety ────────────────────── */

/**
 * A branch, ref or file name handed to git must not start with "-": git would
 * read it as an option (for example `--output=<file>` makes `git show` write
 * a file anywhere).
 */
function plainArg(value: unknown, what: string): string {
  if (typeof value !== "string" || !value) throw new Error(`${what} must be a non-empty string`);
  if (value.startsWith("-")) throw new Error(`${what} must not start with "-"`);
  return value;
}

/* ────────────────────── execute ────────────────────── */

export async function execute(args: any): Promise<string> {
  const start = Date.now();
  const { action, repoPath } = args;

  if (BLOCKED_ACTIONS.has(action)) {
    return JSON.stringify({
      status: "error",
      action,
      error: `Action "${action}" is blocked for security — no remote operations allowed from sandbox.`,
      elapsedMs: 0,
    });
  }

  try {
    const cwd = safeRepoPath(repoPath);
    let gitArgs: string[];

    switch (action) {
      case "status":
        gitArgs = ["status", "--porcelain", "-b", "--ignore-submodules=all"];
        break;

      case "log": {
        const count = Math.min(Math.max(1, Number(args.count) || 10), 50);
        gitArgs = ["log", `--max-count=${count}`, "--pretty=format:%H|%an|%ai|%s", "--no-color"];
        break;
      }

      case "diff": {
        gitArgs = ["diff", "--stat", "--no-ext-diff", "--no-textconv", "--ignore-submodules=all"];
        if (args.filePath) gitArgs.push("--", plainArg(args.filePath, "filePath"));
        break;
      }

      case "branch": {
        if (args.branch) {
          // Create branch
          gitArgs = ["branch", plainArg(args.branch, "branch")];
        } else {
          // List branches
          gitArgs = ["branch", "-a", "--no-color"];
        }
        break;
      }

      case "checkout": {
        if (!args.branch) throw new Error("branch is required for checkout");
        const branch = plainArg(args.branch, "branch");
        // The trailing "--" tells git the name is a branch, never a file path.
        gitArgs = args.createBranch ? ["checkout", "-b", branch] : ["checkout", branch, "--"];
        break;
      }

      case "add": {
        const files = args.files;
        if (!files || !Array.isArray(files) || files.length === 0) {
          throw new Error("files array is required for add (use ['.'] for all)");
        }
        gitArgs = ["add", "--", ...files.map((f: unknown) => plainArg(f, "each file"))];
        break;
      }

      case "commit": {
        if (!args.message || typeof args.message !== "string") {
          throw new Error("message is required for commit");
        }
        gitArgs = ["commit", "--no-gpg-sign", "-m", args.message];
        break;
      }

      case "stash": {
        const sub = args.stashAction || "push";
        switch (sub) {
          case "push":
            gitArgs = ["stash", "push"];
            if (args.message) gitArgs.push("-m", args.message);
            break;
          case "pop":
            gitArgs = ["stash", "pop"];
            break;
          case "list":
            gitArgs = ["stash", "list"];
            break;
          case "drop":
            gitArgs = ["stash", "drop"];
            break;
          default:
            throw new Error(`Unknown stash action: ${sub}`);
        }
        break;
      }

      case "blame": {
        if (!args.filePath) throw new Error("filePath is required for blame");
        gitArgs = ["blame", "--porcelain", "--no-textconv", "--", plainArg(args.filePath, "filePath")];
        break;
      }

      case "show": {
        const ref = plainArg(args.ref || "HEAD", "ref");
        gitArgs = ["show", "--stat", "--no-color", "--no-ext-diff", "--no-textconv", ref, "--"];
        break;
      }

      default:
        throw new Error(`Unknown action: ${action}`);
    }

    await assertRepoConfigSafe(cwd);
    const output = await runGit(gitArgs, cwd);
    const truncated = output.length > MAX_OUTPUT;

    return JSON.stringify({
      status: "ok",
      action,
      output: truncated ? output.slice(0, MAX_OUTPUT) : output,
      truncated,
      elapsedMs: Date.now() - start,
    });
  } catch (err: any) {
    return JSON.stringify({ status: "error", action, error: err.message, elapsedMs: Date.now() - start });
  }
}

/* ────────────────────── helpers ────────────────────── */

// What git needs from the environment to run; Wardyn's secrets and provider
// keys are left out, since any program git starts gets git's environment.
const GIT_ENV_KEEP = new Set([
  "PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR",
  "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA",
  "PROGRAMFILES", "PROGRAMDATA", "LANG", "LC_ALL",
]);

export function gitEnv(source: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const key of Object.keys(source)) {
    if (GIT_ENV_KEEP.has(key.toUpperCase())) env[key] = source[key];
  }
  // Stop git from walking up out of the sandbox. Without this, running in a
  // sandbox folder that is not a repository makes git act on the repository
  // above it, which is Wardyn's own checkout when Wardyn runs from a clone.
  env.GIT_CEILING_DIRECTORIES = path.dirname(path.resolve(SANDBOX_DIR));
  env.GIT_TERMINAL_PROMPT = "0";
  // No transport at all: nothing is fetched, also not when a repository's
  // config says missing objects come from a "remote" that is really a command.
  env.GIT_ALLOW_PROTOCOL = "none";
  env.GIT_NO_LAZY_FETCH = "1";
  // ":" is git's name for "no editor".
  env.GIT_EDITOR = ":";
  return env;
}

function runGit(args: string[], cwd: string): Promise<string> {
  return new Promise((resolve, reject) => {
    mkdirSync(SANDBOX_DIR, { recursive: true });
    execFile("git", [...pinnedArgs(), ...args], { timeout: TIMEOUT, maxBuffer: 5 * 1024 * 1024, cwd, env: gitEnv() }, (err, stdout, stderr) => {
      if (err) {
        const msg = stderr?.trim() || err.message;
        return reject(new Error(msg));
      }
      resolve((stdout + (stderr ? `\n${stderr}` : "")).trim());
    });
  });
}
