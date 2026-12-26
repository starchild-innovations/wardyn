import type { CallPayload, LLMProvider, LLMResponse } from "./types.js";
import { openaiProvider } from "./providers/openai.js";
import { anthropicProvider } from "./providers/anthropic.js";
import { ollamaProvider } from "./providers/ollama.js";
import { readFileSync, writeFileSync, existsSync, mkdirSync } from "fs";
import path from "path";
import { loadKeys } from "../security/keyVault.js";
import { recordUsage, isBudgetExceeded } from "./usageStore.js";
import { paths } from "../paths.js";

export interface CallContext {
  sessionId?: string;
  channel?: string;
}

const providers: Record<string, LLMProvider> = {
  openai: openaiProvider,
  anthropic: anthropicProvider,
  ollama: ollamaProvider
};

const ENV_PROVIDER = process.env.LLM_PROVIDER || "openai";

const PROVIDER_LABELS: Record<string, string> = { openai: "OpenAI", anthropic: "Anthropic", ollama: "Ollama" };

/** What a chat user is told when their message could not be answered. */
export function chatErrorReply(err: any): string {
  const note = err?.userNote ? `\n\n${err.userNote}` : "";
  if (err && err.noKey) return String(err.message).split("\n")[0] + note;
  return "Sorry, I couldn't answer that. The Wardyn server log has the details." + note;
}

/** The plain-words message for a provider with no key in the vault. */
export function noKeyMessage(providerName: string): string {
  const label = PROVIDER_LABELS[providerName] || providerName;
  return `No ${label} key stored. Add it on the Setup page (/ui/setup.html), or switch the provider to Ollama.`;
}
const PROVIDER_CONFIG_PATH = paths.config("provider.json");
const MODELS_CONFIG_PATH = paths.config("models.json");

// Fallback order: try primary, then each fallback in sequence
const FALLBACK_ORDER: string[] = (process.env.LLM_FALLBACK_ORDER || "openai,anthropic,ollama")
  .split(",")
  .map(s => s.trim())
  .filter(s => providers[s]);

export function getProviderName(): string {
  // Config file takes priority over env var
  if (existsSync(PROVIDER_CONFIG_PATH)) {
    try {
      const cfg = JSON.parse(readFileSync(PROVIDER_CONFIG_PATH, "utf8"));
      if (cfg.provider && providers[cfg.provider]) return cfg.provider;
    } catch {}
  }
  return ENV_PROVIDER;
}

export function setProviderName(name: string): void {
  if (!providers[name]) throw new Error(`Unknown provider: "${name}". Available: ${Object.keys(providers).join(", ")}`);
  const cfgDir = paths.config();
  if (!existsSync(cfgDir)) mkdirSync(cfgDir, { recursive: true });
  writeFileSync(PROVIDER_CONFIG_PATH, JSON.stringify({ provider: name }, null, 2), "utf8");
}

const MODEL_DEFAULTS: Record<string, string> = {
  openai: process.env.OPENAI_MODEL || "gpt-5.4",
  anthropic: process.env.ANTHROPIC_MODEL || "claude-sonnet-5-5",
};

export function getModelConfig(): Record<string, string> {
  const cfg: Record<string, string> = { ...MODEL_DEFAULTS };
  if (existsSync(MODELS_CONFIG_PATH)) {
    try {
      const saved = JSON.parse(readFileSync(MODELS_CONFIG_PATH, "utf8"));
      for (const [k, v] of Object.entries(saved)) {
        if (typeof v === "string") cfg[k] = v;
      }
    } catch {}
  }
  // Ollama model is in its own config
  const ollamaCfgPath = paths.config("ollama.json");
  if (existsSync(ollamaCfgPath)) {
    try {
      const ollCfg = JSON.parse(readFileSync(ollamaCfgPath, "utf8"));
      if (ollCfg.model) cfg.ollama = ollCfg.model;
    } catch {}
  }
  return cfg;
}

export function setModel(provider: string, model: string): void {
  if (!model || typeof model !== "string") throw new Error("model is required");
  if (typeof provider !== "string" || !Object.prototype.hasOwnProperty.call(providers, provider)) {
    throw new Error(`Unknown provider. Available: ${Object.keys(providers).join(", ")}`);
  }
  const cfgDir = paths.config();
  if (!existsSync(cfgDir)) mkdirSync(cfgDir, { recursive: true });

  let existing: Record<string, string> = {};
  if (existsSync(MODELS_CONFIG_PATH)) {
    try { existing = JSON.parse(readFileSync(MODELS_CONFIG_PATH, "utf8")); } catch {}
  }
  existing[provider] = model;
  writeFileSync(MODELS_CONFIG_PATH, JSON.stringify(existing, null, 2), "utf8");
}

export function getProvider(name?: string): LLMProvider {
  const key = name || getProviderName();
  const provider = providers[key];
  if (!provider) throw new Error(`Unknown LLM provider: "${key}". Available: ${Object.keys(providers).join(", ")}`);
  return provider;
}

/**
 * Call LLM with automatic fallback routing.
 * If the primary provider fails, tries each fallback provider in order.
 * Logs which provider was used on fallback.
 */
export async function callLLM(
  payload: CallPayload,
  apiKey: string,
  providerName?: string,
  ctx?: CallContext,
): Promise<LLMResponse> {
  const primaryName = providerName || getProviderName();
  const provider = providers[primaryName];
  if (!provider) throw new Error(`Unknown LLM provider: "${primaryName}"`);

  // Enforce optional daily budget (set via LLM_DAILY_BUDGET_USD).
  if (isBudgetExceeded()) {
    throw new Error("LLM daily budget exceeded — refusing new calls. Raise LLM_DAILY_BUDGET_USD or wait for rollover.");
  }

  const trace = (
    name: string,
    fallback: boolean,
    fn: () => Promise<LLMResponse>,
  ): Promise<LLMResponse> => {
    const started = Date.now();
    return fn().then(
      (res) => {
        recordUsage({
          ts: started,
          provider: name,
          model: res.usage?.model,
          sessionId: ctx?.sessionId,
          channel: ctx?.channel,
          promptTokens: res.usage?.promptTokens,
          outputTokens: res.usage?.outputTokens,
          cachedTokens: res.usage?.cachedTokens,
          cacheWriteTokens: res.usage?.cacheWriteTokens,
          durationMs: Date.now() - started,
          fallbackUsed: fallback,
        });
        return res;
      },
      (err) => {
        recordUsage({
          ts: started,
          provider: name,
          sessionId: ctx?.sessionId,
          channel: ctx?.channel,
          durationMs: Date.now() - started,
          fallbackUsed: fallback,
          error: (err?.message ?? String(err)).slice(0, 400),
        });
        throw err;
      },
    );
  };

  // No key for the primary provider: say so plainly instead of sending an
  // empty key and reporting the provider's 401.
  const missingKey = !apiKey && primaryName !== "ollama";

  // Try primary provider first
  try {
    if (missingKey) {
      const err: any = new Error(noKeyMessage(primaryName));
      err.noKey = true;
      throw err;
    }
    return await trace(primaryName, false, () => provider.callLLM(payload, apiKey));
  } catch (primaryErr: any) {
    // If a specific provider was requested, don't fallback
    if (providerName) {
      throw primaryErr.noKey ? primaryErr : formatError(provider.name, primaryErr);
    }

    // Build fallback list: all providers except the primary that failed
    const fallbacks = FALLBACK_ORDER.filter(name => name !== primaryName);

    if (fallbacks.length === 0) {
      throw primaryErr.noKey ? primaryErr : formatError(provider.name, primaryErr);
    }

    const detail = String(primaryErr.response?.data?.error?.message
      || primaryErr.response?.data?.error
      || primaryErr.message).split("\n")[0].replace(/\.+$/, "");
    console.warn(
      `[router] Primary provider ${primaryName} failed: ${detail}. Trying fallbacks: ${fallbacks.join(", ")}`
    );

    // Try each fallback
    const errors: string[] = [failureLine(primaryName, primaryErr)];

    for (const fbName of fallbacks) {
      const fbProvider = providers[fbName];
      if (!fbProvider) continue;

      // Need an API key for the fallback provider
      // Try to get it from env vars
      const fbKey = getFallbackKey(fbName, apiKey);
      if (!fbKey) {
        errors.push(`${fbName}: no API key configured`);
        continue;
      }

      try {
        console.warn(`[router] Trying fallback provider: ${fbName}`);
        const result = await trace(fbName, true, () => fbProvider.callLLM(payload, fbKey));
        console.warn(`[router] Fallback ${fbName} succeeded`);
        return result;
      } catch (fbErr: any) {
        errors.push(failureLine(fbName, fbErr));
        continue;
      }
    }

    // All providers failed. A missing key is the likeliest cause: lead with it.
    if (primaryErr.noKey) {
      const err: any = new Error(
        `${primaryErr.message}\nFallbacks also failed:\n${errors.slice(1).map(e => `  - ${e}`).join("\n")}`
      );
      err.noKey = true;
      throw err;
    }
    throw new Error(
      `All LLM providers failed:\n${errors.map(e => `  - ${e}`).join("\n")}`
    );
  }
}

/** Try to find an API key for a fallback provider. */
function getFallbackKey(providerName: string, currentKey: string): string | null {
  // Check env vars first
  if (providerName === "openai" && process.env.OPENAI_API_KEY) return process.env.OPENAI_API_KEY;
  if (providerName === "anthropic" && process.env.ANTHROPIC_API_KEY) return process.env.ANTHROPIC_API_KEY;
  if (providerName === "ollama") return "ollama-local"; // Ollama doesn't need a key

  // Try loading from encrypted vault
  try {
    const keys = loadKeys(process.env.KEY_PASSPHRASE ?? "");
    if (keys[providerName]) return keys[providerName];
  } catch {}

  // Last resort: use the current key (works if same provider type)
  return null;
}

function formatError(providerName: string, err: any): Error {
  const plain = plainProviderError(providerName, err);
  if (plain) return new Error(plain);
  const msg = err.response?.data?.error?.message
    || err.response?.data?.error?.type
    || err.message
    || "LLM call failed";
  return new Error(`[${providerName}] ${msg}`);
}

/**
 * Plain words for the provider replies a user can act on: a refused key, an
 * unknown model, a rate limit. Null for anything else, which keeps the
 * provider's own message.
 */
export function plainProviderError(providerName: string, err: any): string | null {
  const status = err?.response?.status;
  const label = PROVIDER_LABELS[providerName] || providerName;
  if (status === 401 || status === 403) {
    return `${label} refused the API key (HTTP ${status}). Check the ${label} key on the Setup page (/ui/setup.html).`;
  }
  if (status === 404) {
    const model = getModelConfig()[providerName] ?? "?";
    return `${label} does not know the model "${model}" (HTTP 404). The name may be wrong or retired: pick another model on the Setup page.`;
  }
  if (status === 429) {
    return `${label} is limiting requests (HTTP 429): too many at once, or the account has run out of credit. Wait a minute and try again, or check your ${label} account.`;
  }
  return null;
}

/** One line of the "All LLM providers failed" list. */
function failureLine(providerName: string, err: any): string {
  return `${providerName}: ${plainProviderError(providerName, err) ?? err?.message ?? String(err)}`;
}

// Re-export types for convenience
export type { CallPayload, LLMResponse, LLMProvider, ToolDef, ChatMessage } from "./types.js";
