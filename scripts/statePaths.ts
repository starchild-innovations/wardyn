/**
 * Where Wardyn's live state is, for the backup and restore scripts. These are
 * the same places the server uses: everything follows DATA_DIR when it is set
 * (the database then sits directly in DATA_DIR, not in a data/ folder), and
 * the current folder otherwise. User-built skills live with the app, in
 * skills/ under the folder Wardyn is started from.
 */
import path from "path";
import { paths } from "../src/paths.js";

/** What the built-in skills keep in config/ under the folder Wardyn is started from. */
export const SKILL_CONFIG_FILES = [
  "cron_jobs.json", "reminders.json", "watchlists.json", "portfolio.json", "portfolio.backup.json",
];

/**
 * The skills that ship with this version. Restore leaves them as installed: a
 * backup holds the ones of the version it was made with.
 */
export const BUILT_IN_SKILLS: ReadonlySet<string> = new Set([
  "browser_skill", "canvas_skill", "clipboard_skill", "code_runner_skill",
  "cron_skill", "database_skill", "email_skill", "exchange_data_skill",
  "exec_skill", "filesystem_skill", "git_skill", "grayscale_image_download_skill",
  "hyperliquid_skill", "image_gen_skill", "json_transform_skill", "market_scanner_skill",
  "pdf_skill", "portfolio_skill", "reminder_skill", "risk_calculator_skill",
  "search_skill", "sentiment_skill", "session_bridge_skill", "taapi_io_price_retriever_skill",
  "web_fetch_skill", "wikipedia_retriever_skill",
]);

/**
 * With DATA_DIR set to another folder, the skills' own files stay in the
 * folder Wardyn is started from (see "Filesystem layout" in the README).
 * Null when both are the same folder.
 */
export function skillFilesRoot(): string | null {
  const app = path.resolve(process.cwd());
  return path.relative(app, path.resolve(paths.dataDir)) === "" ? null : app;
}

export function statePaths() {
  return {
    root: paths.dataDir,
    db: paths.data("secureclaw.db"),
    config: paths.config(),
    memory: paths.memory(),
    logs: paths.logs(),
    skills: path.join(process.cwd(), "skills"),
    backups: paths.backups(),
  };
}
