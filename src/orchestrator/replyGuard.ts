/**
 * Guards around the text a model returns.
 *
 * A model can end a turn with no text at all: for example it reaches its
 * output limit while still thinking. Stored as it is, that empty assistant
 * turn is sent back to the provider on every later message, and providers
 * refuse a conversation that contains an empty turn, so the session would
 * stop working until it was cleared.
 */

export const EMPTY_REPLY_NOTICE =
  "The model returned an empty reply (it may have reached its output limit before writing an answer). Nothing was done. Please try again, or ask for a shorter answer.";

/** Names the tools a turn had already run, so the user checks before asking again. */
export function alreadyRanText(ranTools: string[]): string {
  return `Before that, this turn had already run: ${[...new Set(ranTools)].join(", ")}. Check what was done before you ask again, so that nothing is done twice.`;
}

/** The text to show and store for a final reply: never empty, and never "nothing was done" when tools ran. */
export function finalReplyText(text: string | null | undefined, ranTools: string[] = []): string {
  if (typeof text === "string" && text.trim()) return text;
  if (ranTools.length === 0) return EMPTY_REPLY_NOTICE;
  return `The model returned an empty reply (it may have reached its output limit before writing an answer). ${alreadyRanText(ranTools)}`;
}

/**
 * The text for a reply the model did not finish. What was written is kept, with
 * a notice that says it is not the whole answer and which step was not run.
 */
export function cutOffReplyText(text: string | null | undefined, toolNames: string[] = []): string {
  const notice = toolNames.length > 0
    ? `[The model's reply was cut off while it was asking for ${[...new Set(toolNames)].join(", ")}, so that step was not run. Try again, or ask for it in smaller parts.]`
    : "[This reply was cut off before the model finished it. Ask it to go on, or ask for a shorter answer.]";
  return typeof text === "string" && text.trim() ? `${text.trimEnd()}\n\n${notice}` : notice;
}

/**
 * The user/assistant turns of a stored session that can be replayed to a
 * provider. Assistant turns with no text (saved by an earlier version) are
 * left out so an old session that hit this problem works again.
 */
export function replayableTurns<T extends { role: string; content: unknown }>(messages: T[]): T[] {
  return messages.filter(m => {
    if (m.role !== "user" && m.role !== "assistant") return false;
    if (m.role === "assistant" && !(typeof m.content === "string" && m.content.trim())) return false;
    return true;
  });
}
