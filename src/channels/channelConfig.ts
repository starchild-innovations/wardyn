import { existsSync, readFileSync, writeFileSync, mkdirSync } from "fs";
import path from "path";
import { loadKeys, storeKey } from "../security/keyVault.js";
import { paths } from "../paths.js";

export interface ChannelConfig {
  telegram?: { botToken: string };
  discord?: { botToken: string };
  slack?: { botToken: string; signingSecret: string };
}

const CONFIG_PATH = paths.config("channels.json");
const VAULT_PREFIX = "channel:";

let cached: ChannelConfig | null = null;

function getPassphrase(): string {
  return process.env.KEY_PASSPHRASE ?? "";
}

/**
 * channels.json shows a stored secret as "****" and its last four characters.
 * That text is not the secret: it is never used as one and never stored as one.
 */
export const realSecret = (value: unknown): string => (typeof value === "string" && !value.startsWith("****") ? value : "");

/**
 * Load channel config from encrypted vault first, fall back to legacy plaintext.
 * Secrets in vault are stored as channel:<channel>:<field> keys.
 */
export function loadChannelConfig(): ChannelConfig {
  if (cached) return cached;

  // Try loading from encrypted vault
  const config = loadFromVault();

  // Fall back to legacy plaintext file
  if (!config.telegram && !config.discord && !config.slack) {
    if (existsSync(CONFIG_PATH)) {
      try {
        cached = toConfig(JSON.parse(readFileSync(CONFIG_PATH, "utf8")));
        return cached;
      } catch {}
    }
  }

  cached = config;
  return cached;
}

/** A config of the real secrets in `raw`. Slack's two are independent: one can be saved before the other. */
function toConfig(raw: any): ChannelConfig {
  const config: ChannelConfig = {};
  const telegram = realSecret(raw?.telegram?.botToken);
  const discord = realSecret(raw?.discord?.botToken);
  const slack = { botToken: realSecret(raw?.slack?.botToken), signingSecret: realSecret(raw?.slack?.signingSecret) };
  if (telegram) config.telegram = { botToken: telegram };
  if (discord) config.discord = { botToken: discord };
  if (slack.botToken || slack.signingSecret) config.slack = slack;
  return config;
}

function loadFromVault(): ChannelConfig {
  const pp = getPassphrase();
  if (!pp) return {};
  try {
    const keys = loadKeys(pp);
    const key = (name: string) => keys[`${VAULT_PREFIX}${name}`];
    return toConfig({
      telegram: { botToken: key("telegram:botToken") },
      discord: { botToken: key("discord:botToken") },
      slack: { botToken: key("slack:botToken"), signingSecret: key("slack:signingSecret") },
    });
  } catch {
    return {};
  }
}

/**
 * Save channel config to encrypted vault AND update legacy file (masked).
 * The plaintext file now only stores masked values for UI display reference.
 */
export function saveChannelConfig(config: ChannelConfig): void {
  const pp = getPassphrase();
  const dir = path.dirname(CONFIG_PATH);
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });

  // Store secrets in encrypted vault
  if (pp) {
    if (realSecret(config.telegram?.botToken)) {
      storeKey(`${VAULT_PREFIX}telegram:botToken`, config.telegram!.botToken, pp);
    }
    if (realSecret(config.discord?.botToken)) {
      storeKey(`${VAULT_PREFIX}discord:botToken`, config.discord!.botToken, pp);
    }
    if (realSecret(config.slack?.botToken)) {
      storeKey(`${VAULT_PREFIX}slack:botToken`, config.slack!.botToken, pp);
    }
    if (realSecret(config.slack?.signingSecret)) {
      storeKey(`${VAULT_PREFIX}slack:signingSecret`, config.slack!.signingSecret, pp);
    }
  }

  // Write masked version to plaintext file (safe to commit)
  const mask = (val?: string) => val ? "****" + val.slice(-4) : "";
  const masked = {
    telegram: config.telegram ? { botToken: mask(config.telegram.botToken) } : undefined,
    discord: config.discord ? { botToken: mask(config.discord.botToken) } : undefined,
    slack: config.slack ? {
      botToken: mask(config.slack.botToken),
      signingSecret: mask(config.slack.signingSecret),
    } : undefined,
  };
  writeFileSync(CONFIG_PATH, JSON.stringify(masked, null, 2), "utf8");

  cached = config;
}

export function clearChannelConfigCache(): void {
  cached = null;
}

export function getMaskedConfig(): Record<string, Record<string, string>> {
  const cfg = loadChannelConfig();
  const mask = (val?: string) => val ? "****" + val.slice(-4) : "";
  return {
    telegram: { botToken: mask(cfg.telegram?.botToken) },
    discord: { botToken: mask(cfg.discord?.botToken) },
    slack: { botToken: mask(cfg.slack?.botToken), signingSecret: mask(cfg.slack?.signingSecret) },
  };
}

/**
 * Migrate legacy plaintext channels.json into encrypted vault.
 * Returns count of secrets migrated.
 */
export function migrateChannelSecrets(): { migrated: number } {
  if (!existsSync(CONFIG_PATH)) return { migrated: 0 };
  const pp = getPassphrase();
  if (!pp) return { migrated: 0 };

  try {
    const raw = readFileSync(CONFIG_PATH, "utf8");
    const legacy = JSON.parse(raw) as ChannelConfig;
    let count = 0;

    // Only migrate if values look like real tokens (not masked)
    if (legacy.telegram?.botToken && !legacy.telegram.botToken.startsWith("****")) {
      storeKey(`${VAULT_PREFIX}telegram:botToken`, legacy.telegram.botToken, pp);
      count++;
    }
    if (legacy.discord?.botToken && !legacy.discord.botToken.startsWith("****")) {
      storeKey(`${VAULT_PREFIX}discord:botToken`, legacy.discord.botToken, pp);
      count++;
    }
    if (legacy.slack?.botToken && !legacy.slack.botToken.startsWith("****")) {
      storeKey(`${VAULT_PREFIX}slack:botToken`, legacy.slack.botToken, pp);
      count++;
    }
    if (legacy.slack?.signingSecret && !legacy.slack.signingSecret.startsWith("****")) {
      storeKey(`${VAULT_PREFIX}slack:signingSecret`, legacy.slack.signingSecret, pp);
      count++;
    }

    if (count > 0) {
      // Replace plaintext file with masked version
      const mask = (val?: string) => val ? "****" + val.slice(-4) : "";
      const masked = {
        telegram: legacy.telegram ? { botToken: mask(legacy.telegram.botToken) } : undefined,
        discord: legacy.discord ? { botToken: mask(legacy.discord.botToken) } : undefined,
        slack: legacy.slack ? {
          botToken: mask(legacy.slack.botToken),
          signingSecret: mask(legacy.slack.signingSecret),
        } : undefined,
      };
      writeFileSync(CONFIG_PATH, JSON.stringify(masked, null, 2), "utf8");
      cached = null;
    }

    return { migrated: count };
  } catch {
    return { migrated: 0 };
  }
}
