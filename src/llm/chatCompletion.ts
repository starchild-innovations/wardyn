import type { LLMResponse } from "./types.js";

type Reply = Pick<LLMResponse, "tool_calls" | "text" | "truncated" | "cutToolCalls" | "declined">;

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

/**
 * The error for a reply body that is not what the provider's API sends, for
 * example JSON cut off in transit. Nothing in it is acted on.
 */
export function unreadableReplyError(providerLabel: string): Error {
  return new Error(`${providerLabel} sent a reply Wardyn could not read (it may have been cut off on the way). Nothing in that reply was run. Please try again.`);
}

/** Read a reply in OpenAI's chat-completions format (OpenAI and Ollama). */
export function readChatCompletion(data: any, providerLabel = "The model provider"): Reply {
  const choice = data && typeof data === "object" && Array.isArray(data.choices) ? data.choices[0] : undefined;
  const message = choice?.message;
  if (!message || typeof message !== "object") throw unreadableReplyError(providerLabel);
  const calls: any[] = message.tool_calls ?? [];
  // "length": the output limit. "content_filter": the provider stopped it.
  if (choice.finish_reason === "length" || choice.finish_reason === "content_filter") {
    return cutOffReply(message.content, calls.map(c => c?.function?.name));
  }
  // OpenAI puts a refusal in its own field and leaves content empty.
  if (typeof message.refusal === "string" && message.refusal.trim() && !(typeof message.content === "string" && message.content.trim())) {
    return { tool_calls: null, text: `The model declined this request: ${message.refusal.trim()}`, declined: true };
  }
  if (calls.length > 0) return { tool_calls: calls, text: null };
  return { tool_calls: null, text: message.content };
}
