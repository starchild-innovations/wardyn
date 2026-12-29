import "dotenv/config";
import { storeKey, vaultPath } from "../src/security/keyVault.js";

// Stores the key for LLM_PROVIDER (default openai), read from OPENAI_API_KEY or
// ANTHROPIC_API_KEY, encrypted under KEY_PASSPHRASE.
const provider = (process.env.LLM_PROVIDER || "openai").toLowerCase();
const envName = { openai: "OPENAI_API_KEY", anthropic: "ANTHROPIC_API_KEY" }[provider];
function stop(message: string): never {
  console.error(message);
  process.exit(1);
}
if (!envName) stop(`store-key handles openai and anthropic; LLM_PROVIDER is "${provider}" (Ollama needs no key).`);
const key = process.env[envName]; const pass = process.env.KEY_PASSPHRASE;
if (!key || !pass) {
  const missing = [!key && envName, !pass && "KEY_PASSPHRASE"].filter(Boolean).join(" and ");
  stop(`${missing} not set. Put it in .env (or the environment) and run npm run store-key again.`);
}
try {
  storeKey(provider, key, pass);
} catch (err: any) {
  stop(`The key was not stored: ${err.message}`);
}
console.log(`Stored the encrypted ${provider} key at ${vaultPath()}`);
