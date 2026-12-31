export interface ToolDef {
  name: string;
  description?: string;
  parameters?: Record<string, unknown>;
}

export interface ChatMessage {
  role: "system" | "user" | "assistant" | "tool";
  content: string | null;
  tool_calls?: any[];
  tool_call_id?: string;
}

export type ThinkingLevel = "off" | "minimal" | "low" | "medium" | "high" | "xhigh";

export interface CallPayload {
  messages: ChatMessage[];
  tools?: ToolDef[];
  thinkingLevel?: ThinkingLevel;
  /** Optional abort signal — providers pass this to their HTTP client so a
   * cancelled agent loop can stop the in-flight LLM request immediately. */
  signal?: AbortSignal;
}

export interface LLMUsage {
  /** Total input tokens (includes any cached reads and cache writes). */
  promptTokens?: number;
  outputTokens?: number;
  /** Subset of promptTokens served from cache (OpenAI prompt_tokens_details.cached_tokens,
   *  Anthropic cache_read_input_tokens). Billed at cheap cache-hit rate. */
  cachedTokens?: number;
  /** Anthropic-only: subset of input tokens written to cache (cache_creation_input_tokens).
   *  Priced higher than base input. OpenAI does not charge for cache writes. */
  cacheWriteTokens?: number;
  /** Provider-reported cost in USD when available. */
  costUsd?: number;
  /** Model string echoed from the provider response, if known. */
  model?: string;
}

export interface LLMResponse {
  tool_calls: any[] | null;
  text: string | null;
  /** The reply was cut off (output limit or content filter). `tool_calls` is then always null. */
  truncated?: boolean;
  /** Names of the tools a cut-off reply was asking for. They are not run. */
  cutToolCalls?: string[];
  /** The model declined the request; `text` says so. */
  declined?: boolean;
  usage?: LLMUsage;
}

export interface LLMProvider {
  name: string;
  callLLM(payload: CallPayload, apiKey: string): Promise<LLMResponse>;
}
