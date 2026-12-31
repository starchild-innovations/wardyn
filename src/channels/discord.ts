import { Client, ClientUser, GatewayIntentBits, Message as DiscordMessage, Partials } from "discord.js";
import { chatErrorReply } from "../llm/router.js";
import { loadChannelConfig } from "./channelConfig.js";
import { Message, SkillMeta } from "../types.js";
import { runAgentLoop } from "../orchestrator/agentLoop.js";
import { createPublicKey, verify as cryptoVerify } from "crypto";
import { checkPairing, pairingMessage } from "../security/pairingGuard.js";

let client: Client | null = null;

/** A Discord message as the bot sees it. */
export interface DiscordIncoming {
  id: string;
  authorId: string;
  authorIsBot: boolean;
  /** A DM, or a server channel; pairing is per channel, as for /webhook/discord. */
  channelId: string;
  isDM: boolean;
  mentioned: boolean;
  /** The text with the bot's mention removed. */
  text: string;
}

/** The chat a Discord channel or DM uses: its own, as /webhook/discord and the other channels do. */
export function discordSessionId(channelId: string): string {
  return `discord:${channelId}`;
}

/**
 * What the bot does with one message: ignore it, answer with a pairing code, or
 * hand it to the agent. An unpaired DM or channel never reaches the agent and its
 * tools; the operator approves it with `npm run pair -- approve <code>`.
 */
export async function routeDiscordMessage(
  m: DiscordIncoming,
  reply: (text: string) => Promise<void>,
  answer: (msg: Message, sessionId: string) => Promise<string | undefined>,
): Promise<"ignored" | "pairing" | "answered"> {
  if (m.authorIsBot) return "ignored";
  // Only when mentioned or in a DM
  if (!m.isDM && !m.mentioned) return "ignored";
  if (!m.text) return "ignored";

  const pairing = checkPairing("discord", m.channelId || "unknown");
  if (!pairing.approved) {
    try { await reply(pairingMessage("discord", pairing.code!)); } catch {}
    return "pairing";
  }

  const final = await answer(
    { id: m.id, channel: "discord", userId: m.authorId, text: m.text, ts: Date.now() },
    discordSessionId(m.channelId),
  );
  if (final) {
    // Discord has a 2000 char limit per message — split if needed
    for (const chunk of splitMessage(final, 2000)) await reply(chunk);
  }
  return "answered";
}

/**
 * Is the bot itself addressed: by its own mention, by a reply to it, or by the
 * role Discord made for it when it joined (it has the bot's name)? @everyone,
 * @here and a role the bot shares with people do not count.
 */
export function mentionsBot(msg: Pick<DiscordMessage, "mentions" | "guild">, me: ClientUser): boolean {
  if (msg.mentions.has(me, { ignoreEveryone: true, ignoreRoles: true })) return true;
  const ownRole = msg.guild?.members.me?.roles.botRole;
  return !!ownRole && msg.mentions.roles.has(ownRole.id);
}

function getToken(): string {
  const cfg = loadChannelConfig();
  return cfg.discord?.botToken || process.env.DISCORD_BOT_TOKEN || "";
}

/**
 * Start the Discord gateway bot.
 * Connects to Discord via WebSocket and listens for messages.
 */
export function startDiscordBot(
  skills: SkillMeta[],
  getProviderKey: () => string
): void {
  const token = getToken();
  if (!token) {
    console.log("Discord: no bot token configured, skipping gateway connection");
    return;
  }

  if (client) {
    console.log("Discord: bot already running");
    return;
  }

  client = new Client({
    intents: [
      GatewayIntentBits.Guilds,
      GatewayIntentBits.GuildMessages,
      GatewayIntentBits.MessageContent,
      GatewayIntentBits.DirectMessages,
    ],
    partials: [Partials.Channel], // needed for DMs
  });

  client.on("ready", () => {
    console.log(`Discord: bot connected as ${client!.user?.tag}`);
  });

  client.on("messageCreate", async (msg: DiscordMessage) => {
    const me = client!.user;
    const incoming: DiscordIncoming = {
      id: msg.id,
      authorId: msg.author.id,
      authorIsBot: msg.author.bot,
      channelId: msg.channelId,
      isDM: !msg.guild,
      mentioned: !!me && mentionsBot(msg, me),
      text: me ? msg.content.replace(new RegExp(`<@!?${me.id}>`, "g"), "").trim() : msg.content.trim(),
    };

    try {
      await routeDiscordMessage(
        incoming,
        async (text) => { await msg.reply(text); },
        async (normalized, sessionId) => {
          // Show typing indicator while processing
          if ("sendTyping" in msg.channel) await msg.channel.sendTyping();
          const result = await runAgentLoop(normalized, skills, getProviderKey(), { sessionId });
          return result.final;
        },
      );
    } catch (err: any) {
      console.error("Discord: error processing message:", err.message);
      try {
        await msg.reply(chatErrorReply(err));
      } catch {}
    }
  });

  client.login(token).catch((err) => {
    console.error("Discord: failed to login:", err.message);
    client = null;
  });
}

/**
 * Stop the Discord bot gracefully.
 */
export function stopDiscordBot(): void {
  if (client) {
    client.destroy();
    client = null;
    console.log("Discord: bot disconnected");
  }
}

/**
 * Check if the Discord bot is currently connected.
 */
export function isDiscordBotRunning(): boolean {
  return client !== null && client.isReady();
}

/**
 * Split a message into chunks respecting Discord's character limit.
 */
function splitMessage(text: string, limit: number): string[] {
  if (text.length <= limit) return [text];
  const chunks: string[] = [];
  let remaining = text;
  while (remaining.length > 0) {
    if (remaining.length <= limit) {
      chunks.push(remaining);
      break;
    }
    // Try to split at a newline near the limit
    let splitAt = remaining.lastIndexOf("\n", limit);
    if (splitAt < limit * 0.5) splitAt = limit; // no good newline, hard split
    chunks.push(remaining.slice(0, splitAt));
    remaining = remaining.slice(splitAt);
  }
  return chunks;
}

// Legacy exports kept for the webhook route (can be removed once fully migrated)
export async function sendDiscordReply(channelId: string, text: string) {
  // Use discord.js client if available, otherwise fall back to REST
  if (client && client.isReady()) {
    try {
      const channel = await client.channels.fetch(channelId);
      if (channel && channel.isTextBased() && "send" in channel) {
        const chunks = splitMessage(text, 2000);
        for (const chunk of chunks) {
          await (channel as any).send(chunk);
        }
        return;
      }
    } catch {}
  }

  // REST fallback
  const { default: axios } = await import("axios");
  const token = getToken();
  if (!token) throw new Error("Discord bot token not configured");
  await axios.post(`https://discord.com/api/v10/channels/${channelId}/messages`, {
    content: text
  }, {
    headers: { Authorization: `Bot ${token}` }
  });
}

export function extractChannelId(body: any): string {
  return body.channel_id ?? "";
}

/**
 * Verify an Ed25519 signature on a Discord interaction webhook.
 * Discord signs `timestamp + rawBody` with the application's public key.
 * Returns false when the public key is missing or signature does not verify.
 */
export function verifyDiscordSignature(
  publicKeyHex: string,
  signatureHex: string,
  timestamp: string,
  rawBody: string,
): boolean {
  try {
    if (!publicKeyHex || !signatureHex || !timestamp || !rawBody) return false;
    const pubRaw = Buffer.from(publicKeyHex, "hex");
    if (pubRaw.length !== 32) return false;
    // Wrap raw 32-byte key in a DER SubjectPublicKeyInfo for Ed25519.
    const der = Buffer.concat([
      Buffer.from("302a300506032b6570032100", "hex"),
      pubRaw,
    ]);
    const key = createPublicKey({ key: der, format: "der", type: "spki" });
    const sig = Buffer.from(signatureHex, "hex");
    const data = Buffer.from(timestamp + rawBody, "utf8");
    return cryptoVerify(null, data, key, sig);
  } catch {
    return false;
  }
}
