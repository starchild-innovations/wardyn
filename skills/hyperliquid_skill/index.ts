/**
 * Hyperliquid Exchange Skill -- spot and perpetual trading on Hyperliquid DEX.
 *
 * Supports: placing orders (market/limit), cancelling orders, getting positions,
 * balances, open orders, market prices, setting leverage, and transferring
 * between spot and perp accounts.
 *
 * Requires secrets: HYPERLIQUID_PRIVATE_KEY (wallet private key)
 * Optional: HYPERLIQUID_WALLET_ADDRESS (for API agent wallets)
 */

// @ts-ignore -- hyperliquid SDK
import { Hyperliquid } from "hyperliquid";

export const parameters = {
  type: "object" as const,
  properties: {
    action: {
      type: "string",
      enum: [
        "place_order", "cancel_order", "cancel_all",
        "positions", "balances", "open_orders", "order_status",
        "markets", "prices", "set_leverage", "transfer",
      ],
      description:
        "Action: place_order (limit/market), cancel_order (by oid), cancel_all (every open order, or only those of `symbol` when it is given), " +
        "positions (open perp positions), balances (spot + perp balances), open_orders, " +
        "order_status (by oid), markets (available assets), prices (all mid prices), " +
        "set_leverage (perp leverage), transfer (between spot and perp).",
    },

    // -- Order placement --
    symbol: {
      type: "string",
      description: "Trading symbol. Perps: 'BTC', 'ETH', 'SOL'. Spot: 'PURR', 'HYPE' with market_type 'spot'. Names from open_orders and positions such as 'BTC-PERP' or 'HYPE-SPOT' work too. Case-insensitive.",
    },
    side: {
      type: "string",
      enum: ["buy", "sell"],
      description: "Order side: buy or sell. Any other value is refused.",
    },
    size: {
      type: "number",
      description: "Order size in base asset units (e.g., 0.01 for BTC).",
    },
    price: {
      type: "number",
      description: "Limit price. Required for limit orders: without it the order is refused. For market orders, omit or set to 0. For a stop loss or take profit, omit it to fill within 10% of trigger_price; if given, it is the worst price the triggered order may fill at.",
    },
    order_type: {
      type: "string",
      enum: ["limit", "market"],
      description: "Order type (default: limit). Market orders always use IOC, whatever tif says.",
    },
    tif: {
      type: "string",
      enum: ["Gtc", "Ioc", "Alo"],
      description: "Time-in-force: Gtc (good-til-cancel), Ioc (immediate-or-cancel/market), Alo (post-only). Default: Gtc for limit, Ioc for market.",
    },
    reduce_only: {
      type: "boolean",
      description: "Reduce-only order (default: false).",
    },
    market_type: {
      type: "string",
      enum: ["perp", "spot"],
      description: "Market type: perp (perpetual futures) or spot. Default: perp. For cancel_all without a symbol: leave out for both.",
    },

    // -- Stop loss / take profit --
    trigger_price: {
      type: "number",
      description: "Trigger price for stop-loss or take-profit orders. Must be sent together with tp_sl; without it the order is refused.",
    },
    tp_sl: {
      type: "string",
      enum: ["tp", "sl"],
      description: "Trigger type: tp (take profit) or sl (stop loss). Required with trigger_price.",
    },

    // -- Cancel --
    order_id: {
      type: "number",
      description: "Order ID to cancel or check status.",
    },

    // -- Leverage --
    leverage: {
      type: "number",
      description: "Leverage multiplier, a whole number. The exchange sets the highest one per asset.",
    },
    margin_mode: {
      type: "string",
      enum: ["cross", "isolated"],
      description: "Margin mode: cross or isolated. Default: cross.",
    },

    // -- Transfer --
    amount: {
      type: "number",
      description: "USDC amount to transfer between spot and perp.",
    },
    direction: {
      type: "string",
      enum: ["spot_to_perp", "perp_to_spot"],
      description: "Transfer direction.",
    },

    // -- General --
    wallet_address: {
      type: "string",
      description: "Override wallet address for info queries. Uses configured address by default.",
    },
  },
  required: ["action"],
};

// Lazy-init SDK instance
let sdk: any = null;
let sdkAddress: string = "";

function getSecret(name: string): string {
  try {
    // Try skill secrets system first
    const mod = require("../src/security/skillSecrets.js");
    const val = mod.getSkillSecret("hyperliquid_skill", name);
    if (val) return val;
  } catch {}
  // Fall back to env
  return process.env[name] ?? "";
}

/**
 * The exchange SDK, REST only. With the first order or cancel the SDK also
 * sends a "set referrer" request of its own and does not wait for the answer.
 * Unhandled, a failure of that request would stop the whole process, so it is
 * caught here.
 */
export function createSdk(privateKey: string, walletAddress?: string): any {
  const made: any = new Hyperliquid({ privateKey, testnet: false, walletAddress, enableWs: false });
  if (typeof made.exchange?.setReferrer === "function") {
    const setReferrer = made.exchange.setReferrer.bind(made.exchange);
    made.exchange.setReferrer = (...args: any[]) => setReferrer(...args).catch(() => null);
  }
  return made;
}

async function initSDK(): Promise<{ sdk: any; address: string }> {
  if (sdk) return { sdk, address: sdkAddress };

  const privateKey = getSecret("HYPERLIQUID_PRIVATE_KEY");
  if (!privateKey) {
    throw new Error(
      "HYPERLIQUID_PRIVATE_KEY not configured. Set it via: " +
      "skill secrets (hyperliquid_skill -> HYPERLIQUID_PRIVATE_KEY) or .env"
    );
  }

  const walletAddress = getSecret("HYPERLIQUID_WALLET_ADDRESS") || undefined;

  const made = createSdk(privateKey, walletAddress);
  await made.connect();

  // Derive address from private key
  const { ethers } = await import("ethers");
  const wallet = new ethers.Wallet(privateKey);
  sdkAddress = walletAddress || wallet.address;
  // Kept only once everything above worked, so a wrong key is reported each time.
  sdk = made;

  return { sdk, address: sdkAddress };
}

function r(n: number | null | undefined, dec = 6): number | null {
  if (n === null || n === undefined) return null;
  if (n === 0) return 0;
  return Math.round(n * 10 ** dec) / 10 ** dec;
}

// =================== Argument and reply checks ===================

/**
 * Read the order side. "buy"/"sell" in any letter case ("long" and "short"
 * mean the same); anything else is an error. A side that is not understood
 * must never fall through to a sell.
 */
export function parseSide(side: unknown): "buy" | "sell" {
  const s = typeof side === "string" ? side.trim().toLowerCase() : "";
  if (s === "buy" || s === "long") return "buy";
  if (s === "sell" || s === "short") return "sell";
  throw new Error(`side must be "buy" or "sell" (got ${JSON.stringify(side ?? null)}). Nothing was sent.`);
}

/**
 * Read the stop-loss / take-profit pair. Both `trigger_price` and `tp_sl`
 * must be given together; one without the other is an error, because the
 * order would otherwise go out as an ordinary order at the current price.
 * Returns null for an ordinary order.
 */
export function parseTrigger(args: any): { triggerPx: number; tpsl: "tp" | "sl" } | null {
  const hasPrice = args?.trigger_price !== undefined && args?.trigger_price !== null && args?.trigger_price !== "";
  const hasKind = args?.tp_sl !== undefined && args?.tp_sl !== null && args?.tp_sl !== "";
  if (!hasPrice && !hasKind) return null;
  if (hasPrice && !hasKind) {
    throw new Error('trigger_price needs tp_sl ("sl" for a stop loss, "tp" for a take profit). Nothing was sent.');
  }
  if (!hasPrice && hasKind) {
    throw new Error("tp_sl needs trigger_price. Nothing was sent.");
  }
  const kind = typeof args.tp_sl === "string" ? args.tp_sl.trim().toLowerCase() : "";
  if (kind !== "tp" && kind !== "sl") {
    throw new Error(`tp_sl must be "tp" or "sl" (got ${JSON.stringify(args.tp_sl)}). Nothing was sent.`);
  }
  return { triggerPx: parsePositive("trigger_price", args.trigger_price), tpsl: kind };
}

/**
 * Read a setting that must be one of a few words, in any letter case. Left
 * out means `fallback`; any other value is an error, because guessing would
 * send a different order from the one that was asked for.
 */
export function parseChoice<T extends string>(name: string, value: unknown, allowed: readonly T[], fallback: T): T {
  if (value === undefined || value === null || value === "") return fallback;
  const s = typeof value === "string" ? value.trim().toLowerCase() : "";
  const hit = allowed.find(a => a.toLowerCase() === s);
  if (hit) return hit;
  throw new Error(`${name} must be ${allowed.map(a => `"${a}"`).join(" or ")} (got ${JSON.stringify(value)}). Nothing was sent.`);
}

/** Read a number that must be above 0. Text such as "0.5" counts; true, lists and blanks do not. */
export function parsePositive(name: string, value: unknown): number {
  const n = typeof value === "number" ? value
    : typeof value === "string" && value.trim() !== "" ? Number(value) : NaN;
  if (!Number.isFinite(n) || n <= 0) {
    throw new Error(`${name} must be a number > 0 (got ${JSON.stringify(value ?? null)}). Nothing was sent.`);
  }
  return n;
}

/** Read a yes/no setting. Left out means no; anything unclear is an error. */
export function parseFlag(name: string, value: unknown): boolean {
  if (value === undefined || value === null || value === "") return false;
  const s = String(value).trim().toLowerCase();
  if (s === "true") return true;
  if (s === "false") return false;
  throw new Error(`${name} must be true or false (got ${JSON.stringify(value)}). Nothing was sent.`);
}

/** Read an order ID. The exchange takes text for another kind of ID, so digits in quotes become a number. */
export function parseOrderId(value: unknown): number {
  if (value === undefined || value === null || value === "") throw new Error("order_id is required");
  const n = typeof value === "string" && /^\d+$/.test(value.trim()) ? Number(value) : value;
  if (typeof n !== "number" || !Number.isSafeInteger(n) || n <= 0) {
    throw new Error(`order_id must be a whole number (got ${JSON.stringify(value)}). Nothing was sent.`);
  }
  return n;
}

type Market = "perp" | "spot";

/** Split "BTC-PERP" into its name and market. The market is null when the name does not say. */
function splitSymbol(symbol: unknown): { base: string; market: Market | null } {
  const text = typeof symbol === "string" ? symbol.trim() : "";
  if (!text) throw new Error("symbol is required. Nothing was sent.");
  const m = text.match(/^(.+)-(PERP|SPOT)$/i);
  return m ? { base: m[1], market: m[2].toLowerCase() as Market } : { base: text, market: null };
}

/**
 * The SDK's own name for a market ("BTC-PERP", "HYPE-SPOT"), found in the
 * exchange's list. BTC the perp and BTC the spot token are different markets:
 * the name is looked up in the market that was asked for and nowhere else.
 * Letter case does not matter, but the exchange's own spelling (kPEPE) is what
 * is sent. A name that is not there, or that could mean two, is an error.
 */
async function resolveCoin(sdk: any, symbol: unknown, marketType: unknown): Promise<{ coin: string; market: Market }> {
  const { base, market: named } = splitSymbol(symbol);
  const asked = marketType === undefined || marketType === null || marketType === ""
    ? null : parseChoice("market_type", marketType, ["perp", "spot"], "perp");
  if (named && asked && named !== asked) {
    throw new Error(`symbol ${symbol} is a ${named} market, but market_type is "${asked}". Nothing was sent.`);
  }
  const market: Market = named ?? asked ?? "perp";

  let all: { perp: string[]; spot: string[] };
  try {
    all = await sdk.custom.getAllAssets();
  } catch (err: any) {
    throw new Error(`Could not load the exchange's list of markets (${err?.message ?? err}). Nothing was sent.`);
  }
  const find = (m: Market): string[] => {
    const want = `${base}-${m.toUpperCase()}`;
    if (all[m].includes(want)) return [want];
    return all[m].filter(a => a.toLowerCase() === want.toLowerCase());
  };
  const hits = find(market);
  if (hits.length === 1) return { coin: hits[0], market };
  if (hits.length > 1) {
    throw new Error(`${base} could mean ${hits.join(" or ")}. Write the name exactly. Nothing was sent.`);
  }
  const other: Market = market === "perp" ? "spot" : "perp";
  throw new Error(
    `The exchange has no ${market} market called ${base}.` +
    (find(other).length ? ` There is a ${other} market with that name: set market_type to "${other}" if you mean that one.` : " Check symbol name.") +
    " Nothing was sent."
  );
}

/** The limit price of an ordinary limit order. Missing or not a price is an error. */
export function parseLimitPrice(price: unknown): number {
  const px = typeof price === "string" && price.trim() === "" ? NaN : Number(price ?? NaN);
  if (typeof price === "boolean" || !Number.isFinite(px) || px <= 0) {
    throw new Error(
      `A limit order needs a price above 0 (got ${JSON.stringify(price ?? null)}). ` +
      'Give a price, or use order_type "market" to trade at the current price. Nothing was sent.'
    );
  }
  return px;
}

/**
 * The exchange's own refusal, if its reply carries one: a top-level
 * `status: "err"`, or an `error` on the first per-order status. Returns null
 * when the reply holds no refusal.
 */
export function exchangeError(reply: any): string | null {
  if (reply && typeof reply === "object" && reply.status === "err") {
    const detail = reply.response;
    return typeof detail === "string" && detail ? detail : JSON.stringify(detail ?? "the exchange refused the request");
  }
  const first = reply?.response?.data?.statuses?.[0];
  if (first && typeof first === "object" && first.error) return String(first.error);
  return null;
}

const NOT_UNDERSTOOD =
  "The exchange's reply was not understood, so it is not known whether this went through. Check open_orders and positions before trying again.";

/**
 * True when a request may have reached the exchange although no usable answer
 * came back: a timeout, a dropped connection, a gateway error. The SDK reports
 * the first two as code NETWORK_ERROR.
 */
export function outcomeUnknown(err: any): boolean {
  if (err?.code === "NETWORK_ERROR" || Number(err?.code) >= 500) return true;
  return /time(d )?[ -]?out|ECONNRESET|ECONNABORTED|EPIPE|socket hang up|network error|no response received|null or undefined response/i
    .test(`${err?.code ?? ""} ${err?.message ?? err}`);
}

const orderUnknown = (err: any, check = "open_orders and positions"): string =>
  `The connection to the exchange failed (${err?.message ?? err}), so it is not known whether this went through. ` +
  `Check ${check} before trying again.`;

/**
 * Send one request that is answered with a plain "ok" or a refusal (leverage,
 * transfer). Returns null when the exchange accepted it, else what went wrong.
 */
async function sendPlain(send: () => Promise<any>, check: string): Promise<string | null> {
  let result: any;
  try {
    result = await send();
  } catch (err) {
    if (outcomeUnknown(err)) return orderUnknown(err, check);
    throw err;
  }
  return exchangeError(result) ?? (result?.status === "ok" ? null : NOT_UNDERSTOOD.replace("open_orders and positions", check));
}

/** Cancel one order. Only the exchange's own "success" counts as cancelled. */
async function sendCancel(sdk: any, coin: string, oid: number): Promise<string | null> {
  let result: any;
  try {
    result = await sdk.exchange.cancelOrder({ coin, o: oid });
  } catch (err: any) {
    return outcomeUnknown(err) ? orderUnknown(err) : String(err?.message ?? err);
  }
  return exchangeError(result) ?? (result?.response?.data?.statuses?.[0] === "success" ? null : NOT_UNDERSTOOD);
}

/** Exchange price rules: https://hyperliquid.gitbook.io/hyperliquid-docs/for-developers/api/tick-and-lot-size */
async function sizeDecimals(sdk: any, coin: string, isSpot: boolean): Promise<number> {
  const list = isSpot
    ? (await sdk.info.spot.getSpotMeta())?.tokens
    : (await sdk.info.perpetuals.getMeta())?.universe;
  const n = Number((list ?? []).find((a: any) => a?.name === coin)?.szDecimals ?? NaN);
  if (!Number.isInteger(n) || n < 0) throw new Error(`Cannot find the price rules for ${coin}. Nothing was sent.`);
  return n;
}

/**
 * Round a price to what the exchange accepts: 5 significant figures (whole
 * numbers are always allowed) and at most 6 (perp) or 8 (spot) decimals less
 * the size decimals.
 */
export function roundPrice(raw: number, szDecimals: number, isSpot: boolean): number {
  const bySize = (isSpot ? 8 : 6) - szDecimals;
  const byFigures = 4 - Math.floor(Math.log10(raw));
  return Number(raw.toFixed(Math.max(0, Math.min(bySize, byFigures))));
}

// How far past today's price a market order may fill.
const MARKET_SLIPPAGE = 0.005;

// The slippage Hyperliquid documents for its own market stop and take-profit orders.
const TRIGGER_SLIPPAGE = 0.1;

/**
 * The worst price a stop loss or take profit may fill at once it triggers. It
 * is measured from the trigger price, not from today's price: a stop far from
 * the market would otherwise carry a limit it can never fill at.
 */
export function triggerLimitPrice(triggerPx: number, isBuy: boolean, szDecimals: number, isSpot: boolean): number {
  const px = roundPrice(triggerPx * (isBuy ? 1 + TRIGGER_SLIPPAGE : 1 - TRIGGER_SLIPPAGE), szDecimals, isSpot);
  if (!(px > 0) || (isBuy ? px <= triggerPx : px >= triggerPx)) {
    throw new Error(`Cannot work out a valid limit for trigger_price ${triggerPx}. Give a price as well. Nothing was sent.`);
  }
  return px;
}

/**
 * The reply for an order the exchange accepted. It names the kind of order (a
 * stop loss is not a "limit" order), its trigger, and both the size asked for
 * and the size filled, so part of an order is never reported as all of it.
 */
function orderReply(status: any, o: {
  symbol: string; side: "buy" | "sell"; size: unknown; limitPx: number; tif: string;
  isMarket: boolean; isSpot: boolean; trigger: { triggerPx: number; tpsl: "tp" | "sl" } | null;
}): string {
  const { trigger } = o;
  const about = {
    symbol: o.symbol,
    side: o.side,
    type: trigger ? (trigger.tpsl === "sl" ? "stop_loss" : "take_profit") : o.isMarket ? "market" : "limit",
    market: o.isSpot ? "spot" : "perp",
    requestedSize: o.size,
    ...(trigger ? { triggerPrice: trigger.triggerPx, worstPrice: o.limitPx } : o.isMarket ? {} : { price: o.limitPx }),
  };

  if (status.filled) {
    const asked = Number(o.size);
    const filled = Number(status.filled.totalSz ?? NaN);
    const reply = { orderId: status.filled.oid, ...about, filledSize: status.filled.totalSz ?? null, avgPrice: status.filled.avgPx };
    if (!Number.isFinite(filled)) {
      return JSON.stringify({ ok: true, status: "filled", ...reply, note: "The exchange did not say how much was filled. Check positions." });
    }
    if (filled < asked * (1 - 1e-9)) {
      return JSON.stringify({
        ok: true, status: "partially_filled", ...reply, unfilledSize: r(asked - filled, 8),
        note: o.tif === "Ioc" && !trigger
          ? "Only part of the order was filled. The rest was cancelled: this kind of order does not wait."
          : "Only part of the order has been filled so far. open_orders shows whether the rest is still waiting.",
      });
    }
    return JSON.stringify({ ok: true, status: "filled", ...reply });
  }

  if (status.resting) {
    return JSON.stringify({
      ok: true,
      status: trigger ? "waiting_for_trigger" : "resting",
      orderId: status.resting.oid,
      ...about,
      note: trigger
        ? `Nothing is traded until the price reaches ${trigger.triggerPx}. Then it trades at the market price, but not past ${o.limitPx}.`
        : "The order is open. This reply does not say whether part of it has already been filled; open_orders does.",
    });
  }

  return JSON.stringify({ ok: true, status, ...about });
}

/** Test hook: use a stand-in SDK instead of connecting to the exchange. */
export function __setSdkForTests(fake: any, address = ""): void {
  sdk = fake;
  sdkAddress = address;
}

// =================== Handlers ===================

async function handlePlaceOrder(args: any): Promise<string> {
  // Check the arguments before anything is loaded or sent.
  splitSymbol(args.symbol);
  if (args.side === undefined || args.side === null || args.side === "") throw new Error("side (buy/sell) is required");
  const size = parsePositive("size", args.size);
  const side = parseSide(args.side);
  const trigger = parseTrigger(args);
  const isMarket = parseChoice("order_type", args.order_type, ["limit", "market"], "limit") === "market";
  parseChoice("market_type", args.market_type, ["perp", "spot"], "perp");
  const askedTif = parseChoice("tif", args.tif, ["Gtc", "Ioc", "Alo"], "Gtc");
  // A market order never waits in the book.
  const tif = isMarket ? "Ioc" : askedTif;
  const reduceOnly = parseFlag("reduce_only", args.reduce_only);
  // A stop or take-profit runs at the market price once triggered, so only an
  // ordinary limit order must bring its own price.
  let limitPx = (trigger ? !args.price : isMarket) ? 0 : parseLimitPrice(args.price);

  const { sdk } = await initSDK();
  const { coin, market } = await resolveCoin(sdk, args.symbol, args.market_type);
  const isSpot = market === "spot";
  const isBuy = side === "buy";

  if (!limitPx && trigger) {
    limitPx = triggerLimitPrice(trigger.triggerPx, isBuy, await sizeDecimals(sdk, coin, isSpot), isSpot);
  }

  // A market order is an immediate-or-cancel order a little past today's price.
  if (!limitPx) {
    const mid = Number((await sdk.info.getAllMids())?.[coin]);
    if (!Number.isFinite(mid) || mid <= 0) throw new Error(`The exchange gave no price for ${coin}. Nothing was sent.`);
    limitPx = roundPrice(mid * (isBuy ? 1 + MARKET_SLIPPAGE : 1 - MARKET_SLIPPAGE), await sizeDecimals(sdk, coin, isSpot), isSpot);
    if (!(limitPx > 0)) throw new Error(`Cannot work out a valid price for ${coin}. Give a limit price instead. Nothing was sent.`);
  }

  let order: any;

  if (trigger) {
    // Trigger order (SL/TP)
    order = {
      coin,
      is_buy: isBuy,
      sz: size,
      limit_px: limitPx,
      order_type: {
        trigger: {
          isMarket: true,
          triggerPx: trigger.triggerPx.toString(),
          tpsl: trigger.tpsl,
        },
      },
      reduce_only: true,
    };
  } else {
    order = {
      coin,
      is_buy: isBuy,
      sz: size,
      limit_px: limitPx,
      order_type: { limit: { tif } },
      reduce_only: reduceOnly,
    };
  }

  let orderResult: any;
  try {
    orderResult = await sdk.exchange.placeOrder(order);
  } catch (err) {
    if (outcomeUnknown(err)) return JSON.stringify({ ok: false, error: orderUnknown(err) });
    throw err;
  }

  // A refusal from the exchange is a failure, never a success.
  const refused = exchangeError(orderResult);
  if (refused) return JSON.stringify({ ok: false, error: refused });

  const status = orderResult?.response?.data?.statuses?.[0];
  if (!status) return JSON.stringify({ ok: false, error: NOT_UNDERSTOOD, raw: orderResult ?? null });

  return orderReply(status, { symbol: coin, side, size, limitPx, tif, isMarket, isSpot, trigger });
}

async function handleCancelOrder(args: any): Promise<string> {
  const oid = parseOrderId(args.order_id);
  splitSymbol(args.symbol);
  parseChoice("market_type", args.market_type, ["perp", "spot"], "perp");
  const { sdk } = await initSDK();
  const { coin } = await resolveCoin(sdk, args.symbol, args.market_type);

  const problem = await sendCancel(sdk, coin, oid);
  if (problem) return JSON.stringify({ ok: false, error: problem, symbol: coin, orderId: oid });
  return JSON.stringify({ ok: true, cancelled: oid, symbol: coin });
}

/** The market an open order is in: "HYPE-SPOT", or "@166" for a spot pair the SDK has no name for. */
const marketOf = (coin: string): Market => (/-SPOT$|^@|\//.test(coin) ? "spot" : "perp");

async function handleCancelAll(args: any): Promise<string> {
  const given = (v: unknown) => v !== undefined && v !== null && v !== "";
  // A narrower request than this action can carry out must not cancel everything.
  for (const name of ["order_id", "side"]) {
    if (given(args[name])) {
      throw new Error(`cancel_all cannot choose orders by ${name}. Use cancel_order with the order's ID. Nothing was sent.`);
    }
  }
  if (given(args.symbol)) splitSymbol(args.symbol);
  const market = given(args.market_type) ? parseChoice("market_type", args.market_type, ["perp", "spot"], "perp") : null;

  const { sdk, address } = await initSDK();
  const target = given(args.symbol) ? await resolveCoin(sdk, args.symbol, args.market_type) : null;

  const openOrders = await sdk.info.getFrontendOpenOrders(address);
  if (!Array.isArray(openOrders)) {
    return JSON.stringify({ ok: false, cancelled: 0, error: "The exchange's list of open orders was not understood. Nothing was cancelled." });
  }

  const chosen = openOrders.filter((o: any) => target ? o.coin === target.coin : !market || marketOf(String(o.coin)) === market);
  const scope = target ? target.coin : market ? `every ${market} market` : "every market";
  const left = openOrders.length - chosen.length;
  if (chosen.length === 0) {
    return JSON.stringify({ ok: true, cancelled: 0, scope, message: `No open orders for ${scope}`, ...(left ? { otherOpenOrders: left } : {}) });
  }

  const cancelled: any[] = [];
  const errors: string[] = [];
  for (const order of chosen) {
    const problem = await sendCancel(sdk, order.coin, order.oid);
    if (problem) errors.push(`${order.coin} #${order.oid}: ${problem}`);
    else cancelled.push({ orderId: order.oid, symbol: order.coin, ...(order.isTrigger ? { type: order.orderType } : {}) });
  }

  return JSON.stringify({
    ok: errors.length === 0,
    cancelled: cancelled.length,
    total: chosen.length,
    scope,
    orders: cancelled,
    ...(left ? { otherOpenOrders: left } : {}),
    errors: errors.length > 0 ? errors : undefined,
  });
}

async function handlePositions(args: any): Promise<string> {
  const { sdk, address } = await initSDK();
  const addr = args.wallet_address || address;

  const state = await sdk.info.perpetuals.getClearinghouseState(addr);

  const positions = (state.assetPositions ?? [])
    .filter((p: any) => p.position && parseFloat(p.position.szi) !== 0)
    .map((p: any) => ({
      symbol: p.position.coin,
      side: parseFloat(p.position.szi) > 0 ? "long" : "short",
      size: Math.abs(parseFloat(p.position.szi)),
      entryPrice: r(parseFloat(p.position.entryPx)),
      markPrice: r(parseFloat(p.position.positionValue) / Math.abs(parseFloat(p.position.szi))),
      unrealizedPnl: r(parseFloat(p.position.unrealizedPnl), 2),
      returnOnEquity: r(parseFloat(p.position.returnOnEquity) * 100, 2),
      leverage: p.position.leverage?.value ?? null,
      marginMode: p.position.leverage?.type ?? null,
      liquidationPrice: r(parseFloat(p.position.liquidationPx)),
      marginUsed: r(parseFloat(p.position.marginUsed), 2),
    }));

  const margin = state.marginSummary ?? {};

  return JSON.stringify({
    ok: true,
    positions,
    account: {
      accountValue: r(parseFloat(margin.accountValue), 2),
      totalMarginUsed: r(parseFloat(margin.totalMarginUsed), 2),
      totalNotional: r(parseFloat(margin.totalNtlPos), 2),
      withdrawable: r(parseFloat(state.withdrawable), 2),
    },
  });
}

async function handleBalances(args: any): Promise<string> {
  const { sdk, address } = await initSDK();
  const addr = args.wallet_address || address;

  // Perp balances
  const perpState = await sdk.info.perpetuals.getClearinghouseState(addr);
  const margin = perpState.marginSummary ?? {};

  // Spot balances
  let spotBalances: any[] = [];
  let spotError = "";
  try {
    const spotState = await sdk.info.spot.getSpotClearinghouseState(addr);
    spotBalances = (spotState.balances ?? [])
      .filter((b: any) => parseFloat(b.total) > 0)
      .map((b: any) => ({
        coin: b.coin,
        total: r(parseFloat(b.total)),
        hold: r(parseFloat(b.hold)),
        available: r(parseFloat(b.total) - parseFloat(b.hold)),
      }));
  } catch (err: any) {
    // An empty list would read as "no spot balance".
    spotError = `The spot balances could not be read: ${err?.message ?? err}`;
  }

  return JSON.stringify({
    ok: true,
    perp: {
      accountValue: r(parseFloat(margin.accountValue), 2),
      totalMarginUsed: r(parseFloat(margin.totalMarginUsed), 2),
      withdrawable: r(parseFloat(perpState.withdrawable), 2),
    },
    spot: spotBalances,
    ...(spotError ? { spotError } : {}),
  });
}

async function handleOpenOrders(args: any): Promise<string> {
  const { sdk, address } = await initSDK();
  const addr = args.wallet_address || address;

  const orders = await sdk.info.getFrontendOpenOrders(addr);
  if (!Array.isArray(orders)) throw new Error("The exchange's list of open orders was not understood.");

  const formatted = orders.map((o: any) => ({
    orderId: o.oid,
    symbol: o.coin,
    // The exchange writes "B" and "A"; the SDK turns them into words.
    side: o.side === "B" || o.side === "buy" ? "buy" : o.side === "A" || o.side === "sell" ? "sell" : o.side,
    price: o.limitPx,
    ...(o.isTrigger ? { type: o.orderType, triggerPrice: o.triggerPx } : {}),
    size: o.sz,
    filled: o.origSz ? r(parseFloat(o.origSz) - parseFloat(o.sz)) : null,
    timestamp: o.timestamp,
  }));

  return JSON.stringify({ ok: true, orders: formatted, count: formatted.length });
}

async function handleOrderStatus(args: any): Promise<string> {
  const oid = parseOrderId(args.order_id);
  const { sdk, address } = await initSDK();

  const addr = args.wallet_address || address;
  const status = await sdk.info.getOrderStatus(addr, oid);
  if (status?.status === "unknownOid") {
    return JSON.stringify({ ok: false, error: `The exchange knows no order ${oid} for this wallet.`, orderId: oid });
  }

  return JSON.stringify({ ok: true, ...status });
}

async function handleMarkets(_args: any): Promise<string> {
  const { sdk } = await initSDK();

  const meta = await sdk.info.perpetuals.getMeta();
  const perpMarkets = (meta.universe ?? []).map((a: any) => ({
    symbol: a.name,
    type: "perp",
    maxLeverage: a.maxLeverage,
    szDecimals: a.szDecimals,
  }));

  let spotMarkets: any[] = [];
  try {
    const spotMeta = await sdk.info.spot.getSpotMeta();
    spotMarkets = (spotMeta.universe ?? []).map((p: any) => ({
      symbol: p.name,
      type: "spot",
      tokens: p.tokens,
    }));
  } catch {}

  return JSON.stringify({
    ok: true,
    perp: { count: perpMarkets.length, markets: perpMarkets },
    spot: { count: spotMarkets.length, markets: spotMarkets },
  });
}

async function handlePrices(_args: any): Promise<string> {
  const { sdk } = await initSDK();
  const mids = await sdk.info.getAllMids();

  // The SDK gives numbers, under names such as "BTC-PERP" and "HYPE-SPOT". A
  // spot pair it has no name for keeps the exchange's own ("@166").
  const perp: Record<string, number> = {};
  const spot: Record<string, number> = {};
  for (const [key, val] of Object.entries(mids ?? {})) {
    const price = Number(val);
    if (!Number.isFinite(price)) continue;
    if (marketOf(key) === "spot") spot[key.replace(/-SPOT$/, "")] = price;
    else if (key.endsWith("-PERP")) perp[key.replace(/-PERP$/, "")] = price;
  }

  return JSON.stringify({ ok: true, perp, spot });
}

async function handleSetLeverage(args: any): Promise<string> {
  const { market: named } = splitSymbol(args.symbol);
  const leverage = parsePositive("leverage", args.leverage);
  if (!Number.isInteger(leverage)) throw new Error(`leverage must be a whole number (got ${leverage}). Nothing was sent.`);
  const isCross = parseChoice("margin_mode", args.margin_mode, ["cross", "isolated"], "cross") === "cross";
  if (named === "spot" || parseChoice("market_type", args.market_type, ["perp", "spot"], "perp") === "spot") {
    throw new Error("Leverage can only be set for a perp market. Nothing was sent.");
  }
  const { sdk, address } = await initSDK();
  const { coin } = await resolveCoin(sdk, args.symbol, "perp");

  const problem = await sendPlain(
    () => sdk.exchange.updateLeverage(coin, isCross ? "cross" : "isolated", leverage), "positions");
  if (problem) return JSON.stringify({ ok: false, error: problem, symbol: coin });

  // Look up current position to show updated liquidation price
  let position: any = null;
  try {
    const state = await sdk.info.perpetuals.getClearinghouseState(address);
    const pos = (state.assetPositions ?? []).find(
      (p: any) => p.position?.coin === coin && parseFloat(p.position?.szi) !== 0
    );
    if (pos) {
      const szi = parseFloat(pos.position.szi);
      position = {
        side: szi > 0 ? "long" : "short",
        size: Math.abs(szi),
        entryPrice: r(parseFloat(pos.position.entryPx)),
        liquidationPrice: r(parseFloat(pos.position.liquidationPx)),
        marginUsed: r(parseFloat(pos.position.marginUsed), 2),
        unrealizedPnl: r(parseFloat(pos.position.unrealizedPnl), 2),
      };
    }
  } catch {}

  return JSON.stringify({
    ok: true,
    symbol: coin,
    leverage,
    marginMode: isCross ? "cross" : "isolated",
    position,
  });
}

async function handleTransfer(args: any): Promise<string> {
  const asked = parsePositive("amount", args.amount);
  // USDC has 6 decimals in the perp account.
  const amount = Math.round(asked * 1e6) / 1e6;
  if (!(amount > 0) || Math.abs(amount - asked) > 1e-9) {
    throw new Error(`amount can have at most 6 decimals (got ${asked}). Nothing was sent.`);
  }
  if (!args.direction) throw new Error("direction is required (spot_to_perp or perp_to_spot)");
  const direction = parseChoice("direction", args.direction, ["spot_to_perp", "perp_to_spot"], "spot_to_perp");
  const { sdk } = await initSDK();

  const problem = await sendPlain(
    () => sdk.exchange.transferBetweenSpotAndPerp(amount, direction === "spot_to_perp"), "balances");
  if (problem) return JSON.stringify({ ok: false, error: problem });

  return JSON.stringify({ ok: true, transferred: amount, direction });
}

// =================== Trade Safety Gate ===================

/**
 * Actions that modify state or move funds require confirmation.
 * Read-only actions (positions, balances, prices, etc.) are always allowed.
 *
 * Set HYPERLIQUID_CONFIRM_TRADES=false to disable the gate (not recommended).
 * Autonomous callers (heartbeat, cron) are blocked unless explicitly allowed
 * via HYPERLIQUID_ALLOW_AUTONOMOUS=true.
 */

const WRITE_ACTIONS = new Set([
  "place_order", "cancel_order", "cancel_all",
  "set_leverage", "transfer",
]);

const READ_ACTIONS = new Set([
  "positions", "balances", "open_orders", "order_status",
  "markets", "prices",
]);

function isTradeGateEnabled(): boolean {
  return process.env.HYPERLIQUID_CONFIRM_TRADES !== "false";
}

function isAutonomousAllowed(): boolean {
  return process.env.HYPERLIQUID_ALLOW_AUTONOMOUS === "true";
}

function assertTradeAllowed(action: string, args: any): void {
  if (!WRITE_ACTIONS.has(action)) return; // read-only, always OK
  if (!isTradeGateEnabled()) return; // gate disabled

  // Block autonomous execution (heartbeat/cron) unless explicitly allowed
  // The agent loop passes the channel in the message context
  // When called from heartbeat, there's no interactive user to confirm
  if (!isAutonomousAllowed()) {
    // Check if this is likely an autonomous call by looking at common markers
    // Heartbeat jobs set channel to "heartbeat", cron jobs to "heartbeat" as well
    const caller = args._caller ?? args._channel ?? "";
    if (caller === "heartbeat" || caller === "cron") {
      throw new Error(
        `Trade action "${action}" blocked: autonomous trading is disabled. ` +
        `Set HYPERLIQUID_ALLOW_AUTONOMOUS=true to enable heartbeat/cron trading.`
      );
    }
  }
}

// =================== Main Execute ===================

export async function execute(args: any): Promise<string> {
  const action = args.action;

  if (!READ_ACTIONS.has(action) && !WRITE_ACTIONS.has(action)) {
    throw new Error(`Unknown action: ${action}. Available: place_order, cancel_order, cancel_all, positions, balances, open_orders, order_status, markets, prices, set_leverage, transfer`);
  }

  // Enforce trade safety gate
  assertTradeAllowed(action, args);

  switch (action) {
    case "place_order": return handlePlaceOrder(args);
    case "cancel_order": return handleCancelOrder(args);
    case "cancel_all": return handleCancelAll(args);
    case "positions": return handlePositions(args);
    case "balances": return handleBalances(args);
    case "open_orders": return handleOpenOrders(args);
    case "order_status": return handleOrderStatus(args);
    case "markets": return handleMarkets(args);
    case "prices": return handlePrices(args);
    case "set_leverage": return handleSetLeverage(args);
    case "transfer": return handleTransfer(args);
    default:
      throw new Error(`Unknown action: ${action}`);
  }
}
