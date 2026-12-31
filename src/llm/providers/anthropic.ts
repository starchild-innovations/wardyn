import axios from "axios";
import { readFileSync, existsSync } from "fs";
import type { LLMProvider, CallPayload, LLMResponse } from "../types.js";
import { paths } from "../../paths.js";
import { llmTimeoutMs, explainTimeout } from "../timeout.js";
import { cutOffReply, unreadableReplyError } from "../chatCompletion.js";

const MODELS_PATH = paths.config("models.json");
const API_URL = "https://api.anthropic.com/v1/messages";

function getModel(): string {
  if (existsSync(MODELS_PATH)) {
    try {
      const cfg = JSON.parse(readFileSync(MODELS_PATH, "utf8"));
      if (cfg.anthropic) return cfg.anthropic;
    } catch {}
  }
  return process.env.ANTHROPIC_MODEL || "claude-sonnet-5-5";
}

export const anthropicProvider: LLMProvider = {
  name: "anthropic",

  async callLLM(payload: CallPayload, apiKey: string): Promise<LLMResponse> {
    // Convert OpenAI-style messages to Anthropic format
    const systemMessages = payload.messages.filter(m => m.role === "system");
    const system = systemMessages.map(m => m.content).filter(Boolean).join("\n\n");

    const messages = convertMessages(payload.messages.filter(m => m.role !== "system"));

    // Sanitize tool property names to Anthropic's ^[a-zA-Z0-9_.-]{1,64}$ rule.
    // Track sanitized→original per tool so we can reverse the rename on tool_use input.
    const renameMaps = new Map<string, Record<string, string>>();
    const tools = payload.tools?.length ? payload.tools.map(t => {
      const { schema, renames } = sanitizeSchema(
        t.parameters ?? { type: "object", properties: {} },
        t.name,
      );
      if (Object.keys(renames).length > 0) renameMaps.set(t.name, renames);
      return {
        name: t.name,
        description: t.description ?? "Skill tool",
        input_schema: schema,
      };
    }) : undefined;

    const model = getModel();
    const thinkingParams = thinkingFor(model, payload.thinkingLevel ?? "medium");

    const res = await axios.post(API_URL, {
      model,
      system,
      messages,
      tools,
      ...thinkingParams,
    }, {
      headers: {
        "x-api-key": apiKey,
        "anthropic-version": "2023-06-01",
        "content-type": "application/json"
      },
      signal: payload.signal,
      timeout: llmTimeoutMs(),
    }).catch((err: any) => { throw explainTimeout(err, "Anthropic"); });

    return parseResponse(res.data, getModel(), renameMaps);
  }
};

/**
 * Thinking settings per model. Claude 4.6 and later (every 5.x model) use
 * adaptive thinking with an effort level; `budget_tokens` is rejected on 4.7+
 * and 5.x, and some 5.x models cannot turn thinking off. Older models keep the
 * fixed thinking budget. Thinking counts toward max_tokens, hence the headroom.
 * Wardyn does not replay thinking blocks; sending none back is valid, the model
 * just starts each turn without its earlier reasoning.
 */
export function thinkingFor(model: string, level: string): Record<string, unknown> {
  const adaptive = /^claude-[a-z]+-(4-6|4-7|4-8|5)(-|$)/.test(model);
  if (adaptive) {
    const hasXhigh = !/^claude-[a-z]+-4-6/.test(model);
    const effort =
      level === "off" || level === "minimal" || level === "low" ? "low"
      : level === "high" ? "high"
      : level === "xhigh" ? (hasXhigh ? "xhigh" : "high")
      : "medium";
    // More thinking at xhigh needs more room; 32000 stays within a non-streaming request.
    return { max_tokens: effort === "xhigh" ? 32000 : 16000, thinking: { type: "adaptive" }, output_config: { effort } };
  }
  const budgets: Record<string, number> = { off: 0, minimal: 0, low: 1024, medium: 2048, high: 4096, xhigh: 8192 };
  const budget = budgets[level] ?? 0;
  return budget > 0
    ? { max_tokens: 4096 + budget, thinking: { type: "enabled", budget_tokens: budget } }
    : { max_tokens: 4096 };
}

const PROP_KEY_RE = /^[a-zA-Z0-9_.-]{1,64}$/;

function sanitizeKey(key: string): string {
  let s = key.replace(/[^a-zA-Z0-9_.-]/g, "_");
  if (s.length > 64) s = s.slice(0, 64);
  if (s.length === 0) s = "_";
  return s;
}

function sanitizeSchema(schema: any, toolName: string): { schema: any; renames: Record<string, string> } {
  const renames: Record<string, string> = {};
  if (!schema || typeof schema !== "object" || !schema.properties || typeof schema.properties !== "object") {
    return { schema, renames };
  }
  const newProps: Record<string, any> = {};
  for (const [key, val] of Object.entries(schema.properties)) {
    if (PROP_KEY_RE.test(key)) {
      newProps[key] = val;
    } else {
      const sanitized = sanitizeKey(key);
      newProps[sanitized] = val;
      renames[sanitized] = key;
      console.warn(`[anthropic] Tool "${toolName}" property "${key}" → "${sanitized}" (Anthropic key rule)`);
    }
  }
  const newSchema = { ...schema, properties: newProps };
  if (Array.isArray(schema.required)) {
    newSchema.required = schema.required.map((k: string) =>
      PROP_KEY_RE.test(k) ? k : sanitizeKey(k),
    );
  }
  return { schema: newSchema, renames };
}

function convertMessages(msgs: CallPayload["messages"]): any[] {
  const result: any[] = [];

  for (const msg of msgs) {
    if (msg.role === "assistant" && msg.tool_calls?.length) {
      // Convert OpenAI tool_calls to Anthropic tool_use content blocks
      const content: any[] = [];
      if (msg.content) content.push({ type: "text", text: msg.content });
      for (const tc of msg.tool_calls) {
        content.push({
          type: "tool_use",
          id: tc.id,
          name: tc.function.name,
          input: JSON.parse(tc.function.arguments || "{}")
        });
      }
      result.push({ role: "assistant", content });
    } else if (msg.role === "tool") {
      // Convert OpenAI tool result to Anthropic tool_result
      // Merge consecutive tool results into one user message
      const last = result[result.length - 1];
      const block = {
        type: "tool_result",
        tool_use_id: msg.tool_call_id,
        content: msg.content ?? ""
      };
      if (last?.role === "user" && Array.isArray(last.content) && last.content[0]?.type === "tool_result") {
        last.content.push(block);
      } else {
        result.push({ role: "user", content: [block] });
      }
    } else if (msg.role === "user" && Array.isArray(msg.content)) {
      // Multimodal content — convert OpenAI image_url blocks to Anthropic image blocks
      const content: any[] = [];
      for (const part of msg.content) {
        if (part.type === "text") {
          content.push({ type: "text", text: part.text });
        } else if (part.type === "image_url") {
          const url: string = part.image_url?.url ?? "";
          const match = url.match(/^data:([^;]+);base64,(.+)$/);
          if (match) {
            content.push({
              type: "image",
              source: { type: "base64", media_type: match[1], data: match[2] },
            });
          }
        }
      }
      result.push({ role: "user", content });
    } else {
      result.push({ role: msg.role, content: msg.content ?? "" });
    }
  }

  return result;
}

function parseResponse(data: any, model: string, renameMaps?: Map<string, Record<string, string>>): LLMResponse {
  // A body that is not a Messages reply (for example JSON cut off on the way)
  // is an error, not an empty answer.
  if (!data || typeof data !== "object" || !Array.isArray(data.content)) throw unreadableReplyError("Anthropic");
  const content = data.content;
  // Anthropic reports cache reads/writes separately from input_tokens, so we sum
  // them into a single `promptTokens` (total input) and track the subsets.
  const uncached = data.usage?.input_tokens ?? 0;
  const cached   = data.usage?.cache_read_input_tokens ?? 0;
  const writes   = data.usage?.cache_creation_input_tokens ?? 0;
  const usage = {
    promptTokens: uncached + cached + writes,
    outputTokens: data.usage?.output_tokens,
    cachedTokens: cached,
    cacheWriteTokens: writes,
    model: data.model ?? model,
  };

  const toolUseBlocks = content.filter((b: any) => b.type === "tool_use");
  const textBlocks = content.filter((b: any) => b.type === "text");
  const text = textBlocks.map((b: any) => b.text).join("\n") || null;

  // Current Claude models can decline a request (stop_reason "refusal"), often
  // with no text; say so plainly instead of returning an empty reply. What came
  // before the refusal is not complete, so a tool call in it is not run.
  if (data.stop_reason === "refusal") {
    return { tool_calls: null, text: "The model declined this request.", declined: true, usage };
  }

  if (data.stop_reason === "max_tokens" || data.stop_reason === "model_context_window_exceeded") {
    return { ...cutOffReply(text, toolUseBlocks.map((b: any) => b.name)), usage };
  }

  // Check for tool use
  if (toolUseBlocks.length > 0) {
    // Normalize to OpenAI tool_calls format so agentLoop doesn't need to change.
    // Reverse any property renames applied by sanitizeSchema so the skill receives
    // the original key names it declared.
    const tool_calls = toolUseBlocks.map((b: any) => {
      const renames = renameMaps?.get(b.name);
      let input = b.input ?? {};
      if (renames && input && typeof input === "object") {
        input = Object.fromEntries(
          Object.entries(input).map(([k, v]) => [renames[k] ?? k, v]),
        );
      }
      return {
        id: b.id,
        type: "function",
        function: {
          name: b.name,
          arguments: JSON.stringify(input)
        }
      };
    });
    return { tool_calls, text: null, usage };
  }

  return { tool_calls: null, text, usage };
}
