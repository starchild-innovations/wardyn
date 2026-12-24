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
