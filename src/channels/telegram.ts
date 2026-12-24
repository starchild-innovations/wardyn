import axios from "axios";
import { loadChannelConfig } from "./channelConfig.js";

function getToken(): string {
  const cfg = loadChannelConfig();
  return cfg.telegram?.botToken || process.env.TELEGRAM_BOT_TOKEN || "";
}

/** The longest message Telegram accepts. */
const TELEGRAM_LIMIT = 4096;

/** Cut a long reply into messages Telegram accepts, at a line break or a space where there is one. */
export function splitForTelegram(text: string, limit = TELEGRAM_LIMIT): string[] {
  const parts: string[] = [];
  let rest = text;
  while (rest.length > limit) {
    let at = rest.lastIndexOf("\n", limit);
    if (at < limit / 2) at = rest.lastIndexOf(" ", limit);
    if (at < limit / 2) at = limit;
    // Never cut an emoji (two code units) in half.
    if (/[\uD800-\uDBFF]/.test(rest[at - 1])) at--;
    parts.push(rest.slice(0, at));
    rest = rest.slice(at).replace(/^[\n ]/, "");
  }
  parts.push(rest);
  return parts.filter(p => p.trim());
}

/**
 * Send a reply. Telegram refuses a message whose Markdown it cannot read (a
 * lone "_" or "*" is enough), so a refused part is sent again as plain text.
 */
export async function sendTelegramReply(chatId: string | number, text: string) {
  const token = getToken();
  if (!token) throw new Error("Telegram bot token not configured");
  const send = (part: string, extra: object) =>
    axios.post(`https://api.telegram.org/bot${token}/sendMessage`, { chat_id: chatId, text: part, ...extra });
  for (const part of splitForTelegram(text)) {
    try {
      await send(part, { parse_mode: "Markdown" });
    } catch (err: any) {
      if (err?.response?.status !== 400) throw err;
      await send(part, {});
    }
  }
}

/** Log a reply that did not reach Telegram: the reason only, never the token or the message. */
export function logTelegramFailure(err: any): void {
  const token = getToken();
  let why = String(err?.response?.data?.description ?? err?.message ?? err);
  if (token) why = why.split(token).join("<token>");
  console.error(`[telegram] a reply could not be sent: ${why}`);
}

export function extractChatId(body: any): string | number {
  return body.message?.chat?.id ?? body.message?.from?.id ?? 0;
}
