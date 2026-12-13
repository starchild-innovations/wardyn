import type { LLMResponse } from "./types.js";

type Reply = Pick<LLMResponse, "tool_calls" | "text" | "truncated" | "cutToolCalls">;

/**
 * A reply the model did not finish. Its tool calls are dropped, all of them: a
 * half-written file or order looks like a finished one once it is parsed. Their
 * names are kept for the notice.
 */
export function cutOffReply(text: string | null | undefined, toolNames: unknown[]): Reply {
  return {
    tool_calls: null,
    text: text || null,
    truncated: true,
    ...(toolNames.length > 0 ? { cutToolCalls: toolNames.map(n => String(n ?? "a tool")) } : {}),
  };
}

/** Read a reply in OpenAI's chat-completions format (OpenAI and Ollama). */
export function readChatCompletion(data: any): Reply {
  const choice = data.choices[0];
  const message = choice.message;
  const calls: any[] = message.tool_calls ?? [];
  // "length": the output limit. "content_filter": the provider stopped it.
  if (choice.finish_reason === "length" || choice.finish_reason === "content_filter") {
    return cutOffReply(message.content, calls.map(c => c?.function?.name));
  }
  if (calls.length > 0) return { tool_calls: calls, text: null };
  return { tool_calls: null, text: message.content };
}
