import { Message, Attachment, ToolCall, ToolResult, SkillMeta, OnStream } from "../types.js";
import { readFileSync, appendFileSync, mkdirSync, existsSync } from "fs";
import { offeredSkills, isSkillOff, skillOffMessage } from "../security/unsupervisedSkills.js";
import path from "path";
import { callLLM } from "../llm/router.js";
import { readAttachmentContent } from "../uploads/uploadHandler.js";
import { checkSafe } from "../security/safetySpine.js";
import { auditLogger } from "../security/auditLog.js";
import { checkLoop } from "../security/loopGuard.js";
import { checkLLMQuota, checkSkillQuota, getQuotaStatus } from "../security/quotaTracker.js";
import { paths } from "../paths.js";
import { alreadyRanText, cutOffReplyText, finalReplyText } from "./replyGuard.js";
import { inSessionTurn } from "./sessionQueue.js";
import {
  Session, SessionMessage, ThinkingLevel, THINKING_LEVELS,
  getOrCreateSession, appendToSession, compactIfNeeded, turnsForModel, saveSession, UNREADABLE_CHAT_NOTICE
} from "./sessionStore.js";

// Phrases that ENTER strategist mode (intentional, not accidental)
const STRATEGIST_ENTRY = /\b(strategist mode|run strategist|find me ideas|idea scan|product scan|viral hunter mode|money maker mode|creator tools mode|leverage builder mode|what should i build|any good ideas|bank this signal|deep scan|show my ideas|idea pipeline|what'?s in the pipeline|show signals|signal bank|idea stats)\b/i;

// Phrases that EXIT strategist mode
const STRATEGIST_EXIT = /\b(exit strategist|stop strategist|done with ideas|leave strategist)\b/i;

// Per-session thinking-level trigger: "/thinking high" or "thinking: medium"
const THINKING_TRIGGER = /\b(?:\/?thinking(?:\s+level)?[:\s]+)(off|minimal|low|medium|high|xhigh)\b/i;

// Strategist mode is persisted on Session.strategistMode — survives restarts.

function loadContext(strategistActive: boolean) {
  const memPath = paths.memory("MEMORY.md");
  const soulPath = paths.memory("SOUL.md");
  const stratPath = paths.memory("STRATEGIST.md");
  const memory = existsSync(memPath) ? readFileSync(memPath, "utf8") : "";
  const soul = existsSync(soulPath) ? readFileSync(soulPath, "utf8") : "";

  // Load strategist instructions only when mode is active
  let strategist = "";
  if (strategistActive) {
    strategist = existsSync(stratPath) ? readFileSync(stratPath, "utf8") : "";
  }

  return { memory, soul, strategist };
}

/** Loop-guard refusals in a row after which the turn ends. */
export const MAX_LOOP_REFUSALS = 3;

/** Why a tool call was refused before it ran. */
export type RefusalKind = "loop" | "off" | "missing" | "quota" | "badargs";

/** What the user is told when a turn ends because the model kept repeating a refused call. */
export function loopStopText(toolName: string, kind: RefusalKind = "loop"): string {
  const spared = "this turn ended here instead of using up your model calls";
  if (kind === "off") return `Stopped: the model kept asking for ${toolName}, and ${skillOffMessage(toolName)}. So ${spared}.`;
  if (kind === "quota") return `Stopped: the model kept asking for ${toolName}, which has used up its hourly limit. So ${spared}. Try again later.`;
  if (kind === "badargs") return `Stopped: the model kept asking for ${toolName} with arguments Wardyn could not read. So ${spared}. Try asking in a different way.`;
  if (kind === "missing") return `Stopped: the model kept asking for ${toolName}, and Wardyn has no tool by that name. So ${spared}. Try asking in a different way.`;
  return `Stopped: the model kept asking for ${toolName} again after Wardyn's loop guard refused it, so ${spared}. Try asking in a different way.`;
}

function sanitizeId(id: string): string {
  return id.replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 64);
}

function log(sessionId: string, data: any) {
  const logDir = paths.logs(); mkdirSync(logDir, { recursive: true });
  appendFileSync(path.join(logDir, `${sanitizeId(sessionId)}.log`), JSON.stringify(data) + "\n");
}

export interface AgentLoopOptions {
  sessionId?: string;
  onStream?: OnStream;
  /** Caller-supplied abort signal (e.g. WS disconnect). Composed with the
   * process-wide shutdown signal, so callers don't have to track shutdown
   * themselves. */
  signal?: AbortSignal;
}

/**
 * Process-wide abort controller. `abortAllAgentLoops()` signals every
 * in-flight runAgentLoop call to stop at its next iteration boundary,
 * cancelling any in-flight LLM HTTP request. Wired into Gateway shutdown.
 */
const shutdownAbort = new AbortController();
export function abortAllAgentLoops(reason = "shutting down"): void {
  if (!shutdownAbort.signal.aborted) shutdownAbort.abort(new Error(reason));
}
export function isShutdownAborted(): boolean {
  return shutdownAbort.signal.aborted;
}

class AgentAbortError extends Error {
  constructor(reason: string) { super(`agent loop cancelled: ${reason}`); this.name = "AgentAbortError"; }
}

function combineSignals(caller?: AbortSignal): AbortSignal {
  if (!caller) return shutdownAbort.signal;
  if (caller.aborted) return caller;
  if (shutdownAbort.signal.aborted) return shutdownAbort.signal;
  // Native AbortSignal.any when available (Node 20.3+). Fall back to a
  // manual composition for older runtimes.
  if (typeof (AbortSignal as any).any === "function") {
    return (AbortSignal as any).any([caller, shutdownAbort.signal]);
  }
  const combined = new AbortController();
  const onAbort = (s: AbortSignal) => () => combined.abort(s.reason);
  caller.addEventListener("abort", onAbort(caller), { once: true });
  shutdownAbort.signal.addEventListener("abort", onAbort(shutdownAbort.signal), { once: true });
  return combined.signal;
}

function checkpointAbort(signal: AbortSignal): void {
  if (signal.aborted) {
    const reason = (signal.reason as Error)?.message ?? "aborted";
    throw new AgentAbortError(reason);
  }
}

/** Run one turn. Turns in the same session run one after the other. */
export async function runAgentLoop(
  msg: Message,
  installed: SkillMeta[],
  providerKey: string,
  onStreamOrOpts?: OnStream | AgentLoopOptions
) {
  const opts = typeof onStreamOrOpts === "object" ? onStreamOrOpts : undefined;
  return inSessionTurn(
    opts?.sessionId ?? "default",
    () => runTurn(msg, installed, providerKey, onStreamOrOpts),
    // A scheduled job slower than its own interval must not pile up runs.
    { signal: combineSignals(opts?.signal), ...(msg.channel === "heartbeat" ? { maxWaiting: 1 } : {}) },
  );
}

async function runTurn(
  msg: Message,
  installed: SkillMeta[],
  providerKey: string,
  onStreamOrOpts?: OnStream | AgentLoopOptions
) {
  // Support both old signature (onStream callback) and new options object
  let sessionId: string | undefined;
  let onStream: OnStream | undefined;
  let callerSignal: AbortSignal | undefined;

  if (typeof onStreamOrOpts === "function") {
    onStream = onStreamOrOpts;
  } else if (onStreamOrOpts) {
    sessionId = onStreamOrOpts.sessionId;
    onStream = onStreamOrOpts.onStream;
    callerSignal = onStreamOrOpts.signal;
  }
  const signal = combineSignals(callerSignal);
  // exec, code runner and email send only when ALLOW_UNSUPERVISED_SKILLS names them:
  // a skill that is off is neither listed for the model nor run if it asks for it.
  const tools = offeredSkills(installed);

  // Load or create session — unified across all channels (single-user agent)
  const sid = sessionId ?? "default";
  const session = getOrCreateSession(sid, msg.userId);

  // Determine strategist mode: entry activates, exit deactivates, otherwise inherit
  // Persisted on the session record so mode survives server restarts.
  if (STRATEGIST_EXIT.test(msg.text)) {
    session.strategistMode = false;
  } else if (STRATEGIST_ENTRY.test(msg.text)) {
    session.strategistMode = true;
  }
  const strategistActive = session.strategistMode;

  // The stored chat could not be read. saveSession keeps it apart, and this
  // turn's reply (shown and stored) starts by saying so.
  const notice = session.unreadable ? `${UNREADABLE_CHAT_NOTICE}\n\n` : "";

  // Per-session thinking-level control. "/thinking high" updates the session
  // and persists across turns.
  const thinkingMatch = msg.text.match(THINKING_TRIGGER);
  if (thinkingMatch) {
    const lvl = thinkingMatch[1].toLowerCase() as ThinkingLevel;
    if (THINKING_LEVELS.includes(lvl)) session.thinkingLevel = lvl;
  }

  const ctx = loadContext(strategistActive);
  const toolDefs = tools.map(t => ({ name: t.name, description: t.description, parameters: t.parameters }));
  const toolList = tools.map(t => `- ${t.name}: ${t.description}`).join("\n");
  const strategistBlock = ctx.strategist ? `\n\n${ctx.strategist}` : "";
  const systemPrompt = `${ctx.soul}\n\n${ctx.memory}\n\nAvailable tools:\n${toolList}${strategistBlock}`;

  // Compact history if it's getting long
  await compactIfNeeded(session, providerKey);

  // Build messages: system + summary context + session history + new user message
  const messages: any[] = [{ role: "system", content: systemPrompt }];

  if (session.summary) {
    messages.push({
      role: "system",
      content: `Conversation summary so far:\n${session.summary}`
    });
  }

  // Replay session history (only user/assistant messages, skip tool details for token efficiency)
  const { turns, omitted } = turnsForModel(session.messages);
  if (omitted > 0) {
    messages.push({
      role: "system",
      content: `${omitted} earlier message(s) of this conversation are stored but not included here, because they could not be summarized yet. If the user refers to something you cannot see, say so.`
    });
  }
  for (const m of turns) {
    messages.push({ role: m.role, content: m.content });
  }

  // Add the new user message (multimodal if attachments present)
  const userContent = await buildUserContent(msg.text, msg.attachments);
  messages.push({ role: "user", content: userContent });

  // Track in session (store text-only summary for history)
  const sessionText = msg.attachments?.length
    ? `${msg.text}\n\n[Attachments: ${msg.attachments.map(a => a.name).join(", ")}]`
    : msg.text;
  appendToSession(session, { role: "user", content: sessionText, ts: Date.now() });

  let toolResults: ToolResult[] = [];
  // Tools that were really started this turn (refused calls are not in it).
  const ranTools: string[] = [];
  let iterations = 0;
  // Refusals in a row in this turn: by the loop guard, by the skill's hourly
  // limit, because the arguments were not readable JSON, or because the tool
  // is off or does not exist. A model that keeps repeating a refused call would
  // otherwise spend a model call per refusal until the iteration limit or the
  // hourly quota stops it.
  let loopRefusals = 0;
  let lastLoopRefusal = "";
  let lastRefusalKind: RefusalKind = "loop";

  // Persist the user-turn-with-strategist-flag immediately so the session
  // reflects the new mode even if the first LLM call blows up.
  saveSession(session);

  const maxIterations = Number(process.env.AGENT_MAX_ITERATIONS) || 150;
  try {
  while (iterations++ < maxIterations) {
    checkpointAbort(signal);

    // Per-user LLM quota check
    const quota = checkLLMQuota(msg.userId);
    if (!quota.allowed) {
      const mins = Math.ceil(quota.resetInMs / 60_000);
      const finalText = `${notice}Rate limit reached. You have used all ${getQuotaStatus(msg.userId).llmLimit} LLM calls this hour. Resets in ~${mins} minutes.`;
      appendToSession(session, { role: "assistant", content: finalText, ts: Date.now() });
      saveSession(session);
      return { final: finalText, toolResults, sessionId: sid };
    }

    onStream?.({ type: "thinking", iteration: iterations });

    const llmResponse = await callLLM({ messages, tools: toolDefs, thinkingLevel: session.thinkingLevel, signal }, providerKey);

    if (!llmResponse.tool_calls) {
      // An empty reply becomes a plain notice, so the user sees what happened
      // and the session never stores an empty assistant turn.
      const finalText = notice + (llmResponse.truncated
        ? cutOffReplyText(llmResponse.text, llmResponse.cutToolCalls)
        : finalReplyText(llmResponse.text, ranTools));
      log(msg.id, { final: finalText, toolResults });

      // Save assistant reply to session
      appendToSession(session, { role: "assistant", content: finalText, ts: Date.now() });
      saveSession(session);

      return { final: finalText, toolResults, sessionId: sid };
    }

    // Append the assistant message with tool_calls
    messages.push({
      role: "assistant",
      content: null,
      tool_calls: llmResponse.tool_calls
    });

    // Execute each tool call and append tool results as proper messages
    let badArgsCounted = false;
    for (const tc of llmResponse.tool_calls) {
      checkpointAbort(signal);
      let parsed: ToolCall;
      try {
        parsed = {
          name: tc.function.name,
          args: JSON.parse(tc.function.arguments || "{}")
        };
      } catch (parseErr: any) {
        // LLM produced malformed JSON arguments — feed error back so it can retry
        const errMsg = `Invalid JSON in tool arguments for ${tc.function.name}: ${parseErr.message}. Please retry with properly escaped JSON.`;
        toolResults.push({ name: tc.function.name, output: "", error: errMsg });
        onStream?.({ type: "tool_result", name: tc.function.name, output: "", error: errMsg });
        messages.push({ role: "tool", tool_call_id: tc.id, content: `Error: ${errMsg}` });
        // Counted once per reply, so the model still gets to correct several bad calls sent together.
        if (!badArgsCounted) {
          badArgsCounted = true;
          loopRefusals++;
          lastLoopRefusal = tc.function.name;
          lastRefusalKind = "badargs";
        }
        continue;
      }

      onStream?.({ type: "tool_call", name: parsed.name, args: parsed.args });

      const skill = tools.find(t => t.name === parsed.name);

      let output = "";
      let error: string | undefined;
      const startTime = Date.now();

      if (!skill?.execute) {
        // A skill that is installed but off is named as such, so the model
        // (and the user, in the tool result) can see why nothing ran.
        const off = isSkillOff(parsed.name) && installed.some(t => t.name === parsed.name);
        error = off ? `Skill is off: ${skillOffMessage(parsed.name)}` : "Tool not found";
        loopRefusals++;
        lastLoopRefusal = parsed.name;
        lastRefusalKind = off ? "off" : "missing";
      } else {
        // Per-user skill quota check (expensive skills only)
        const skillQuota = checkSkillQuota(msg.userId, parsed.name);
        if (!skillQuota.allowed) {
          error = `Quota exceeded: ${parsed.name} is rate-limited (${skillQuota.remaining} remaining this hour)`;
          loopRefusals++;
          lastLoopRefusal = parsed.name;
          lastRefusalKind = "quota";
        } else {
          // Loop guard: detect repeated identical calls
          // Heartbeat jobs make many legitimate tool calls — use relaxed limits
          const loopConfig = msg.channel === "heartbeat"
            ? { maxDuplicates: 6, maxTotalCalls: 200, windowMs: 300_000, cooldownMs: 5_000 }
            : {};
          const loopCheck = checkLoop(sid, parsed.name, parsed.args, loopConfig);
          if (!loopCheck.allowed) {
            error = `Loop guard: ${loopCheck.reason}`;
            loopRefusals++;
            lastLoopRefusal = parsed.name;
            lastRefusalKind = "loop";
          } else {
            loopRefusals = 0;
            try {
              validateArgs(parsed.args, msg.channel, sid);
              // Inject caller context so skills can detect autonomous execution
              const argsWithContext = { ...parsed.args, _caller: msg.channel, _channel: msg.channel, _sessionId: sid };
              ranTools.push(parsed.name);
              output = await skill.execute(argsWithContext, msg);
            } catch (err: any) {
              error = err.message;
            }
          }
        }
      }

      const durationMs = Date.now() - startTime;

      // Log tool execution to audit trail
      const problem = error ?? toolProblem(output);
      if (problem && isAddressRefusal(problem)) {
        auditLogger.logBlock("private address", addressOf(parsed.args) ?? problem, msg.channel, sid);
      }
      auditLogger.logToolExec(
        parsed.name, parsed.args, msg.channel, sid,
        durationMs, !problem, problem
      );

      toolResults.push({ name: parsed.name, output, error });
      onStream?.({ type: "tool_result", name: parsed.name, output, error });

      messages.push({
        role: "tool",
        tool_call_id: tc.id,
        content: error ? `Error: ${error}` : output
      });
    }

    // Checkpoint after each tool batch so a crash/network error mid-chain
    // doesn't leave the session silently empty. User will at least see the
    // last user turn preserved; assistant partial is appended in catch below.
    saveSession(session);

    if (loopRefusals >= MAX_LOOP_REFUSALS) {
      const finalText = notice + loopStopText(lastLoopRefusal, lastRefusalKind);
      log(msg.id, { final: finalText, toolResults });
      appendToSession(session, { role: "assistant", content: finalText, ts: Date.now() });
      saveSession(session);
      return { final: finalText, toolResults, sessionId: sid };
    }
  }

  const finalText = notice + "Stopped: iteration limit reached.";
  log(msg.id, { final: finalText, toolResults });

  appendToSession(session, { role: "assistant", content: finalText, ts: Date.now() });
  saveSession(session);

  return { final: finalText, toolResults, sessionId: sid };
  } catch (err: any) {
    const aborted = err instanceof AgentAbortError
      || err?.name === "AgentAbortError"
      || err?.code === "ERR_CANCELED"
      || err?.name === "CanceledError"
      || err?.name === "AbortError";
    // Mid-chain failure (LLM provider error, network drop, rate limit, etc).
    // Persist a visible partial-response marker so the session isn't orphaned.
    const completedToolNames = toolResults.map(t => t.name).filter(Boolean);
    const partialNote = aborted
      ? `[Cancelled mid-turn after ${completedToolNames.length} tool call(s). You can retry.]`
      : completedToolNames.length > 0
        ? `[Partial response — error after ${completedToolNames.length} tool call(s) (${completedToolNames.slice(-3).join(", ")}). Reason: ${err?.message ?? err}. You can retry.]`
        : `[Error before any tool calls completed: ${err?.message ?? err}. You can retry.]`;
    log(msg.id, { error: err?.message ?? String(err), aborted, toolResults });
    appendToSession(session, { role: "assistant", content: notice + partialNote, ts: Date.now() });
    saveSession(session);
    if (!aborted && ranTools.length > 0 && err instanceof Error) {
      err.message += `\n${alreadyRanText(ranTools)}`;
    }
    if (notice && err instanceof Error) {
      err.message += `\n${UNREADABLE_CHAT_NOTICE}`;
      (err as any).userNote = UNREADABLE_CHAT_NOTICE; // chat channels do not show err.message
    }
    throw err;
  }
}

/**
 * Build user message content — plain string for text-only, multimodal array
 * for messages with attachments (OpenAI/Anthropic vision format).
 * Async because PDF/DOCX extraction requires async operations.
 */
async function buildUserContent(text: string, attachments?: Attachment[]): Promise<any> {
  if (!attachments?.length) return text;

  const parts: any[] = [];

  // Add text part first
  if (text) {
    parts.push({ type: "text", text });
  }

  // Add each attachment as appropriate content block
  for (const att of attachments) {
    const content = await readAttachmentContent(att);
    switch (content.type) {
      case "image":
        parts.push({
          type: "image_url",
          image_url: { url: `data:${content.mimeType};base64,${content.base64}` },
        });
        break;
      case "text":
        parts.push({
          type: "text",
          text: `--- File: ${att.name} ---\n${content.content}\n--- End of ${att.name} ---`,
        });
        break;
      case "file":
        parts.push({ type: "text", text: content.description });
        break;
    }
  }

  return parts;
}

/** The error in a result such as {"status":"error","error":"..."}: the call ran, but what it was for failed. */
export function toolProblem(output: unknown): string | undefined {
  if (typeof output !== "string" || !output.startsWith("{") || !output.includes('"status":"error"')) return undefined;
  try {
    const result = JSON.parse(output);
    return result.status === "error" ? String(result.error || "failed") : undefined;
  } catch {
    return undefined;
  }
}

/** Web fetch or the browser refused a private, local or cloud-metadata address. */
const isAddressRefusal = (problem: string): boolean =>
  /^Blocked: .*(?:SSRF protection|IPv6 addresses are not allowed)/.test(problem);

/** The address asked for, without a password or query, which can hold secrets. */
function addressOf(args: any): string | undefined {
  try {
    const url = new URL(args.url);
    return `${url.protocol}//${url.host}${url.pathname}`;
  } catch {
    return undefined;
  }
}

function validateArgs(args: any, channel?: string, sessionId?: string) {
  if (!args || typeof args !== "object") return;
  const scan = (val: any) => {
    if (Array.isArray(val)) return val.forEach(scan);
    if (val && typeof val === "object") {
      for (const [k, v] of Object.entries(val)) {
        if (typeof v === "string" && /(command|cmd|script)/i.test(k)) {
          const result = checkSafe(v);
          if (result.blocked) {
            auditLogger.logBlock(
              result.label ?? "unknown",
              v,
              channel ?? "unknown",
              sessionId ?? "unknown",
              result.patternIndex
            );
            throw new Error(`Blocked by SafetySpine [${result.label}]: command matches forbidden pattern`);
          }
        }
        scan(v);
      }
    }
  };
  scan(args);
}
