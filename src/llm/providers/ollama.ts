import axios from "axios";
import { readFileSync, existsSync } from "fs";
import type { LLMProvider, CallPayload, LLMResponse } from "../types.js";
import { paths } from "../../paths.js";
import { readChatCompletion } from "../chatCompletion.js";

const CONFIG_PATH = paths.config("ollama.json");

function getConfig(): { url: string; model: string } {
  // Config file takes priority, then env vars, then defaults
  if (existsSync(CONFIG_PATH)) {
    try {
      const cfg = JSON.parse(readFileSync(CONFIG_PATH, "utf8"));
      return {
        url: cfg.url || process.env.OLLAMA_URL || "http://localhost:11434",
        model: cfg.model || process.env.OLLAMA_MODEL || "llama3.1"
      };
    } catch {}
  }
  return {
    url: process.env.OLLAMA_URL || "http://localhost:11434",
    model: process.env.OLLAMA_MODEL || "llama3.1"
  };
}

export const ollamaProvider: LLMProvider = {
  name: "ollama",

  async callLLM(payload: CallPayload, _apiKey: string): Promise<LLMResponse> {
    const { url, model } = getConfig();
    // Ollama's OpenAI-compatible endpoint
    const res = await axios.post(`${url}/v1/chat/completions`, {
      model,
      messages: payload.messages,
      tools: payload.tools?.length ? payload.tools.map(t => ({
        type: "function",
        function: {
          name: t.name,
          description: t.description ?? "Skill tool",
          parameters: t.parameters ?? { type: "object", properties: {}, additionalProperties: true }
        }
      })) : undefined
    }, { timeout: 120_000, signal: payload.signal }).catch((err: any) => {
      // Plain words for the two usual first-run problems.
      if (err?.response?.status === 404) {
        throw new Error(`Ollama has no model "${model}". Run \`ollama pull ${model}\`, or pick an installed model in Settings.`);
      }
      if (err?.code === "ECONNREFUSED") {
        throw new Error(`Ollama is not running at ${url}. Start Ollama, or choose another provider in Settings.`);
      }
      throw err;
    });

    return readChatCompletion(res.data, "Ollama");
  }
};
