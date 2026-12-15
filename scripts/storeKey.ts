import "dotenv/config";
import { storeKey, vaultPath } from "../src/security/keyVault.js";

// Stores the key for LLM_PROVIDER (default openai), read from OPENAI_API_KEY or
// ANTHROPIC_API_KEY, encrypted under KEY_PASSPHRASE.
const provider = (process.env.LLM_PROVIDER || "openai").toLowerCase();
const envName = { openai: "OPENAI_API_KEY", anthropic: "ANTHROPIC_API_KEY" }[provider];
if (!envName) throw new Error(`store-key handles openai and anthropic; LLM_PROVIDER is "${provider}" (Ollama needs no key)`);
const key = process.env[envName]; const pass = process.env.KEY_PASSPHRASE;
if (!key || !pass) throw new Error(`${envName} and KEY_PASSPHRASE required`);
storeKey(provider, key, pass);
console.log(`Stored the encrypted ${provider} key at ${vaultPath()}`);
