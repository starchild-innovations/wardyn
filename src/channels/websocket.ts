import { WebSocketServer, WebSocket } from "ws";
import type { RawData } from "ws";
import { isHostAllowed } from "../security/localGuard.js";
import type { Server, IncomingMessage } from "http";
import { randomUUID, createHmac, timingSafeEqual } from "crypto";
import { Message, Attachment, SkillMeta, OnStream } from "../types.js";
import { runAgentLoop } from "../orchestrator/agentLoop.js";
import { getAttachmentById } from "../uploads/uploadHandler.js";
import { checkRateLimit } from "../security/rateLimit.js";
import { parseCookies } from "../security/auth.js";

interface WsIncoming {
  type: "message" | "new_session";
  text?: string;
  userId?: string;
  sessionId?: string;
  attachmentIds?: string[];
}

/* ───────── Durable rate limiter (SQLite-backed) ───────── */

const WS_RATE_WINDOW_MS = 60_000;
const WS_RATE_MAX = Number(process.env.WS_RATE_LIMIT) || 20; // messages per minute per key

interface RateState { warned: boolean }

function checkWsRate(key: string): boolean {
  return checkRateLimit("ws", key, WS_RATE_WINDOW_MS, WS_RATE_MAX);
}

function safeEq(a: string, b: string): boolean {
  const ab = Buffer.from(a); const bb = Buffer.from(b);
  if (ab.length !== bb.length) return false;
  return timingSafeEqual(ab, bb);
}

/**
 * Cookie-auth WebSocket connections need an explicit Origin allowlist —
 * cookies are auto-attached cross-site and SameSite=Strict does not apply
 * to WebSockets, so without this check a malicious page can hijack a
 * logged-in admin's session (CSWSH).
 *
 * Token-auth (header / query) connections skip this since the caller had
 * to know the secret to attach it.
 */
function buildAllowedOrigins(): Set<string> {
  const allowed = new Set<string>();
  const explicit = (process.env.WARDYN_ALLOWED_ORIGINS || "")
    .split(",").map(s => s.trim()).filter(Boolean);
  for (const o of explicit) allowed.add(o.toLowerCase());

  const host = process.env.HOST || "127.0.0.1";
  const port = process.env.PORT || "3000";
  const adminPort = process.env.ADMIN_PORT;
  const hosts = new Set([host, "127.0.0.1", "localhost"]);
  for (const h of hosts) {
    allowed.add(`http://${h}:${port}`);
    allowed.add(`https://${h}:${port}`);
    if (adminPort) {
      allowed.add(`http://${h}:${adminPort}`);
      allowed.add(`https://${h}:${adminPort}`);
    }
  }
  return allowed;
}
const ALLOWED_ORIGINS = buildAllowedOrigins();

function isOriginAllowed(origin: string | undefined): boolean {
  // Only real http(s) origins on the allow-list. `null` (sandboxed iframes,
  // file pages) is refused: a sandboxed frame on another local app would
  // otherwise carry the cookie. The desktop app's chat loads over
  // http://127.0.0.1:PORT, which is on the list.
  if (!origin) return false;
  return ALLOWED_ORIGINS.has(origin.toLowerCase());
}

function protocolTokenOk(header: string | string[] | undefined, apiToken: string): boolean {
  const raw = Array.isArray(header) ? header.join(",") : header || "";
  for (const p of raw.split(",").map(s => s.trim())) {
    if (!p.startsWith("wardyn-token.")) continue;
    const hex = p.slice("wardyn-token.".length);
    if (!/^[0-9a-f]+$/i.test(hex) || hex.length % 2) return false;
    return safeEq(Buffer.from(hex, "hex").toString("utf8"), apiToken);
  }
  return false;
}

function validateCookieSession(cookieHeader: string | undefined): boolean {
  const secret = process.env.COOKIE_SECRET || process.env.API_TOKEN;
  if (!secret) return false;
  const cookies = parseCookies(cookieHeader);
  const token = cookies["wardyn_auth"];
  if (!token) return false;
  const parts = token.split(".");
  if (parts.length !== 3) return false;
  const [expStr, nonce, sig] = parts;
  const exp = Number(expStr);
  if (!Number.isFinite(exp) || exp < Date.now()) return false;
  const expected = createHmac("sha256", secret).update(`${expStr}.${nonce}`).digest("hex");
  return safeEq(expected, sig);
}

/* ───────── Incoming frames ───────── */

const FRAME_SHAPE = "expected { type: 'message', text: '...' }";

/**
 * Check one incoming frame before anything acts on it. Whatever a client
 * sends (not JSON, `null`, a list, wrong field types), the answer is either a
 * well-formed frame or an error to send back; it never throws.
 */
export function readFrame(raw: string): { frame?: WsIncoming; error?: string } {
  let data: any;
  try {
    data = JSON.parse(raw);
  } catch {
    return { error: "invalid JSON" };
  }
  if (!data || typeof data !== "object" || Array.isArray(data)) return { error: FRAME_SHAPE };
  if (data.type === "new_session") return { frame: { type: "new_session" } };
  if (data.type !== "message" || typeof data.text !== "string" || !data.text) return { error: FRAME_SHAPE };
  if (data.sessionId !== undefined && data.sessionId !== null && typeof data.sessionId !== "string") {
    return { error: "sessionId must be a string" };
  }
  if (data.userId !== undefined && data.userId !== null && typeof data.userId !== "string") {
    return { error: "userId must be a string" };
  }
  if (data.attachmentIds !== undefined && data.attachmentIds !== null) {
    if (!Array.isArray(data.attachmentIds) || data.attachmentIds.some((id: unknown) => typeof id !== "string")) {
      return { error: "attachmentIds must be a list of upload ids" };
    }
  }
  return {
    frame: {
      type: "message",
      text: data.text,
      ...(data.userId ? { userId: data.userId } : {}),
      ...(data.sessionId ? { sessionId: data.sessionId } : {}),
      ...(data.attachmentIds?.length ? { attachmentIds: data.attachmentIds } : {}),
    },
  };
}

/* ───────── WebSocket server ───────── */

export function attachWebSocket(
  server: Server,
  skills: SkillMeta[],
  getApiKey: () => string,
  apiToken?: string
) {
  // Browsers cannot set headers on a WebSocket, so the chat page offers the
  // token as a subprotocol, hex-encoded: ["wardyn", "wardyn-token.<hex>"].
  // Unlike a ?token= query string, it does not end up in proxy access logs.
  const wss = new WebSocketServer({
    server,
    path: "/ws",
    handleProtocols: (protocols: Set<string>) => (protocols.has("wardyn") ? "wardyn" : false),
  });

  wss.on("connection", (ws, req) => {
    // Nothing a client sends while connecting may take the server down.
    try {
      onConnection(ws, req);
    } catch (err: any) {
      console.error("[ws] connection refused after an error:", err?.message ?? err);
      try { ws.close(1011, "server error"); } catch {}
    }
  });

  function onConnection(ws: WebSocket, req: IncomingMessage) {
    // A socket error (for example an oversized or broken frame) closes this
    // connection only; without a listener it would be an uncaught exception.
    ws.on("error", (err) => {
      console.warn("[ws] socket error:", (err as any)?.message ?? err);
    });

    if (!isHostAllowed(req.headers.host)) {
      ws.close(4003, "host not allowed");
      return;
    }
    const connUrl = new URL(req.url ?? "/", `http://${req.headers.host}`);

    if (apiToken) {
      const headerToken = (req.headers["x-api-token"] as string | undefined) || "";
      const cookieOk = validateCookieSession(req.headers.cookie);
      const headerOk = (!!headerToken && safeEq(headerToken, apiToken)) || protocolTokenOk(req.headers["sec-websocket-protocol"], apiToken);
      if (!cookieOk && !headerOk) {
        ws.close(4001, "unauthorized");
        return;
      }
      // Cookie-only auth must come from an allowlisted origin to defeat
      // cross-site WebSocket hijacking (CSWSH). Header/subprotocol token auth
      // is exempt because the caller already proved knowledge of a secret.
      if (cookieOk && !headerOk) {
        const origin = req.headers.origin as string | undefined;
        if (!isOriginAllowed(origin)) {
          ws.close(4003, "origin not allowed");
          return;
        }
      }
    } else {
      // No token configured: refuse (startup also refuses this).
      ws.close(4001, "unauthorized");
      return;
    }

    // Web chats share the "default" session unless the page names another one
    let sessionId = connUrl.searchParams.get("sessionId") || "default";
    const userId = "default";

    // Shared/durable rate limiter (SQLite-backed, per-IP key)
    // Rate-limit per client address. X-Forwarded-For is trusted only from a
    // loopback peer (a local reverse proxy, matching TRUST_PROXY's default);
    // otherwise a client could send a new value each time for a fresh bucket.
    const peer = req.socket.remoteAddress || "unknown";
    const isLoopbackPeer = peer === "127.0.0.1" || peer === "::1" || peer === "::ffff:127.0.0.1";
    const forwarded = String(req.headers["x-forwarded-for"] || "").split(",").map(s => s.trim()).filter(Boolean);
    const rateKey = isLoopbackPeer && forwarded.length ? forwarded[forwarded.length - 1] : peer;
    const rateState: RateState = { warned: false };

    // Per-connection abort controller — fires on socket close so any
    // in-flight agent loop spawned by this client stops promptly.
    const connAbort = new AbortController();
    ws.on("close", () => connAbort.abort(new Error("websocket closed")));

    ws.on("message", (raw) => {
      // A frame that cannot be handled gets an error frame back; it must not
      // become an unhandled rejection, which would stop the whole server.
      handleMessage(raw).catch((err: any) => {
        console.error("[ws] message handler error:", err?.message ?? err);
        try { sendJson(ws, { type: "error", error: "That message could not be handled." }); } catch {}
      });
    });

    async function handleMessage(raw: RawData) {
      // Rate limit check
      if (!checkWsRate(rateKey)) {
        if (!rateState.warned) {
          sendJson(ws, { type: "error", error: "Rate limit exceeded. Max " + WS_RATE_MAX + " messages/minute." });
          rateState.warned = true;
          // Reset warning flag after window passes
          setTimeout(() => { rateState.warned = false; }, WS_RATE_WINDOW_MS);
        }
        return;
      }

      const parsed = readFrame(raw.toString());
      if (!parsed.frame) {
        sendJson(ws, { type: "error", error: parsed.error });
        return;
      }
      const data: WsIncoming = parsed.frame;

      // Allow client to start a fresh session (clears shared history)
      if (data.type === "new_session") {
        sessionId = randomUUID();
        sendJson(ws, { type: "session", sessionId });
        return;
      }

      // Allow client to specify or resume a session
      if (data.sessionId) {
        sessionId = data.sessionId;
      }

      // Resolve attachment references from prior upload
      let attachments: Attachment[] | undefined;
      if (data.attachmentIds?.length) {
        attachments = data.attachmentIds
          .map(id => getAttachmentById(id))
          .filter((a): a is Attachment => a !== null);
      }

      const msg: Message = {
        id: randomUUID(),
        channel: "websocket",
        userId: data.userId ?? userId,
        text: data.text ?? "",
        ts: Date.now(),
        ...(attachments?.length ? { attachments } : {}),
      };

      const onStream: OnStream = (event) => {
        if (ws.readyState === WebSocket.OPEN) {
          sendJson(ws, event);
        }
      };

      try {
        const result = await runAgentLoop(msg, skills, getApiKey(), {
          sessionId,
          onStream,
          signal: connAbort.signal,
        });
        sendJson(ws, { type: "final", text: result.final, sessionId: result.sessionId });
      } catch (err: any) {
        sendJson(ws, { type: "error", error: err.message });
      }
    }

    sendJson(ws, { type: "connected", id: randomUUID(), sessionId });
  }

  return wss;
}

function sendJson(ws: WebSocket, data: any) {
  if (ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(data));
  }
}
