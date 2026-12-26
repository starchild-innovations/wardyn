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
        "Action: place_order (limit/market), cancel_order (by oid), cancel_all (all open), " +
        "positions (open perp positions), balances (spot + perp balances), open_orders, " +
        "order_status (by oid), markets (available assets), prices (all mid prices), " +
        "set_leverage (perp leverage), transfer (between spot and perp).",
    },

    // -- Order placement --
    symbol: {
      type: "string",
      description: "Trading symbol. Perps: 'BTC', 'ETH', 'SOL'. Spot: 'PURR', 'HYPE'. Case-insensitive.",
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
      description: "Order type (default: limit). Market orders use IOC.",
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
      description: "Market type: perp (perpetual futures) or spot. Default: perp.",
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
      description: "Leverage multiplier (1-200 depending on asset).",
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

  sdk = new Hyperliquid({
    privateKey,
    testnet: false,
    walletAddress,
    enableWs: false, // REST only for skill calls
  });

  // Connect to load asset maps
  await sdk.connect();

  // Derive address from private key
  const { ethers } = await import("ethers");
  const wallet = new ethers.Wallet(privateKey);
  sdkAddress = walletAddress || wallet.address;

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
  const px = Number(args.trigger_price);
  if (!Number.isFinite(px) || px <= 0) {
    throw new Error(`trigger_price must be a number above 0 (got ${JSON.stringify(args.trigger_price)}). Nothing was sent.`);
  }
  return { triggerPx: px, tpsl: kind };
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

const orderUnknown = (err: any): string =>
  `The connection to the exchange failed (${err?.message ?? err}), so it is not known whether this went through. ` +
  "Check open_orders and positions before trying again.";

/** Exchange price rules: https://hyperliquid.gitbook.io/hyperliquid-docs/for-developers/api/tick-and-lot-size */
async function sizeDecimals(sdk: any, symbol: string, isSpot: boolean): Promise<number> {
  const list = isSpot
    ? (await sdk.info.spot.getSpotMeta())?.tokens
    : (await sdk.info.perpetuals.getMeta())?.universe;
  const names = [symbol, `${symbol}-${isSpot ? "SPOT" : "PERP"}`];
  const n = Number((list ?? []).find((a: any) => names.includes(String(a?.name).toUpperCase()))?.szDecimals ?? NaN);
  if (!Number.isInteger(n) || n < 0) throw new Error(`Cannot find the price rules for ${symbol}. Check symbol name. Nothing was sent.`);
  return n;
}

// The slippage Hyperliquid documents for its own market stop and take-profit orders.
const TRIGGER_SLIPPAGE = 0.1;

/**
 * The worst price a stop loss or take profit may fill at once it triggers. It
 * is measured from the trigger price, not from today's price: a stop far from
 * the market would otherwise carry a limit it can never fill at. Rounded to
 * what the exchange accepts: 5 significant figures (whole numbers are always
 * allowed) and at most 6 (perp) or 8 (spot) decimals less the size decimals.
 */
export function triggerLimitPrice(triggerPx: number, isBuy: boolean, szDecimals: number, isSpot: boolean): number {
  const raw = triggerPx * (isBuy ? 1 + TRIGGER_SLIPPAGE : 1 - TRIGGER_SLIPPAGE);
  const bySize = (isSpot ? 8 : 6) - szDecimals;
  const byFigures = 4 - Math.floor(Math.log10(raw));
  const px = Number(raw.toFixed(Math.max(0, Math.min(bySize, byFigures))));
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
  const symbol = (args.symbol ?? "").toUpperCase();
  if (!symbol) throw new Error("symbol is required for place_order");
  if (args.side === undefined || args.side === null || args.side === "") throw new Error("side (buy/sell) is required");
  if (!(Number(args.size) > 0) || !Number.isFinite(Number(args.size))) throw new Error("size must be a number > 0. Nothing was sent.");
  const side = parseSide(args.side);
  const trigger = parseTrigger(args);
  const isMarket = parseChoice("order_type", args.order_type, ["limit", "market"], "limit") === "market";
  const isSpot = parseChoice("market_type", args.market_type, ["perp", "spot"], "perp") === "spot";
  const tif = parseChoice("tif", args.tif, ["Gtc", "Ioc", "Alo"], isMarket ? "Ioc" : "Gtc");
  // A stop or take-profit runs at the market price once triggered, so only an
  // ordinary limit order must bring its own price.
  let limitPx = isMarket || (trigger && !args.price) ? 0 : parseLimitPrice(args.price);

  const { sdk, address } = await initSDK();

  const isBuy = side === "buy";
  const reduceOnly = args.reduce_only ?? false;

  if (!limitPx && trigger) {
    limitPx = triggerLimitPrice(trigger.triggerPx, isBuy, await sizeDecimals(sdk, symbol, isSpot), isSpot);
  }

  // For market orders we need to get current price and add slippage
  if (!limitPx) {
    const mids = await sdk.info.getAllMids();
    const coin = isSpot ? `${symbol}-SPOT` : symbol;
    const mid = parseFloat(mids[coin] || mids[symbol] || "0");
    if (!mid) throw new Error(`Cannot find price for ${symbol}. Check symbol name.`);
    // 0.5% slippage for market orders
    limitPx = isBuy ? mid * 1.005 : mid * 0.995;
    // Round to reasonable precision
    limitPx = parseFloat(limitPx.toPrecision(6));
  }

  // Build order params
  const coin = isSpot ? `${symbol}-SPOT` : `${symbol}-PERP`;

  let order: any;

  if (trigger) {
    // Trigger order (SL/TP)
    order = {
      coin,
      is_buy: isBuy,
      sz: args.size,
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
      sz: args.size,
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

  return orderReply(status, { symbol, side, size: args.size, limitPx, tif, isMarket, isSpot, trigger });
}

async function handleCancelOrder(args: any): Promise<string> {
  if (!args.order_id) throw new Error("order_id is required");
  if (!args.symbol) throw new Error("symbol is required");
  const market = parseChoice("market_type", args.market_type, ["perp", "spot"], "perp");
  const { sdk } = await initSDK();

  const coin = market === "spot"
    ? `${args.symbol.toUpperCase()}-SPOT`
    : `${args.symbol.toUpperCase()}-PERP`;

  let result: any;
  try {
    result = await sdk.exchange.cancelOrder({ coin, o: args.order_id });
  } catch (err) {
    if (outcomeUnknown(err)) return JSON.stringify({ ok: false, error: orderUnknown(err), orderId: args.order_id });
    throw err;
  }
  const refused = exchangeError(result);
  if (refused) return JSON.stringify({ ok: false, error: refused, orderId: args.order_id });
  if (!result?.response?.data?.statuses?.length) {
    return JSON.stringify({ ok: false, error: NOT_UNDERSTOOD, orderId: args.order_id, raw: result ?? null });
  }
  return JSON.stringify({ ok: true, cancelled: args.order_id, result });
}

async function handleCancelAll(args: any): Promise<string> {
  const { sdk, address } = await initSDK();

  const openOrders = await sdk.info.getUserOpenOrders(address);
  if (!openOrders || openOrders.length === 0) {
    return JSON.stringify({ ok: true, cancelled: 0, message: "No open orders" });
  }

  let cancelled = 0;
  const errors: string[] = [];

  for (const order of openOrders) {
    try {
      const result = await sdk.exchange.cancelOrder({ coin: order.coin, o: order.oid });
      const refused = exchangeError(result);
      if (refused) errors.push(`${order.coin} #${order.oid}: ${refused}`);
      else cancelled++;
    } catch (err: any) {
      errors.push(`${order.coin} #${order.oid}: ${outcomeUnknown(err) ? orderUnknown(err) : err.message}`);
    }
  }

  return JSON.stringify({
    ok: errors.length === 0,
    cancelled,
    total: openOrders.length,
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
      withdrawable: r(parseFloat(margin.withdrawable), 2),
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
  } catch {}

  return JSON.stringify({
    ok: true,
    perp: {
      accountValue: r(parseFloat(margin.accountValue), 2),
      totalMarginUsed: r(parseFloat(margin.totalMarginUsed), 2),
      withdrawable: r(parseFloat(margin.withdrawable), 2),
    },
    spot: spotBalances,
  });
}

async function handleOpenOrders(args: any): Promise<string> {
  const { sdk, address } = await initSDK();
  const addr = args.wallet_address || address;

  const orders = await sdk.info.getUserOpenOrders(addr);

  const formatted = (orders ?? []).map((o: any) => ({
    orderId: o.oid,
    symbol: o.coin,
    side: o.side === "B" ? "buy" : "sell",
    price: o.limitPx,
    size: o.sz,
    filled: o.origSz ? r(parseFloat(o.origSz) - parseFloat(o.sz)) : null,
    timestamp: o.timestamp,
  }));

  return JSON.stringify({ ok: true, orders: formatted, count: formatted.length });
}

async function handleOrderStatus(args: any): Promise<string> {
  const { sdk, address } = await initSDK();
  if (!args.order_id) throw new Error("order_id is required");

  const addr = args.wallet_address || address;
  const status = await sdk.info.getOrderStatus(addr, args.order_id);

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

  // Separate perp and spot
  const perp: Record<string, string> = {};
  const spot: Record<string, string> = {};

  for (const [key, val] of Object.entries(mids)) {
    if (typeof val === "string") {
      if (key.includes("-SPOT") || key.includes("/")) {
        spot[key] = val;
      } else {
        perp[key] = val;
      }
    }
  }

  return JSON.stringify({ ok: true, perp, spot });
}

async function handleSetLeverage(args: any): Promise<string> {
  if (!args.symbol) throw new Error("symbol is required");
  if (!args.leverage || args.leverage < 1) throw new Error("leverage must be >= 1");
  const isCross = parseChoice("margin_mode", args.margin_mode, ["cross", "isolated"], "cross") === "cross";
  const { sdk, address } = await initSDK();

  const symbol = args.symbol.toUpperCase();
  const coin = `${symbol}-PERP`;

  const result = await sdk.exchange.updateLeverage({
    asset: coin,
    isCross,
    leverage: args.leverage,
  });
  const refused = exchangeError(result);
  if (refused) return JSON.stringify({ ok: false, error: refused, symbol });

  // Look up current position to show updated liquidation price
  let position: any = null;
  try {
    const state = await sdk.info.perpetuals.getClearinghouseState(address);
    const pos = (state.assetPositions ?? []).find(
      (p: any) => p.position?.coin === symbol && parseFloat(p.position?.szi) !== 0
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
    symbol,
    leverage: args.leverage,
    marginMode: isCross ? "cross" : "isolated",
    position,
    result,
  });
}

async function handleTransfer(args: any): Promise<string> {
  if (!args.amount || args.amount <= 0) throw new Error("amount must be > 0");
  if (!args.direction) throw new Error("direction is required (spot_to_perp or perp_to_spot)");
  const direction = parseChoice("direction", args.direction, ["spot_to_perp", "perp_to_spot"], "spot_to_perp");
  const toPerp = direction === "spot_to_perp";
  const { sdk } = await initSDK();

  const result = await sdk.exchange.transferBetweenSpotAndPerp({
    amount: args.amount.toString(),
    toPerp,
  });
  const refused = exchangeError(result);
  if (refused) return JSON.stringify({ ok: false, error: refused });

  return JSON.stringify({
    ok: true,
    transferred: args.amount,
    direction,
    result,
  });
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
