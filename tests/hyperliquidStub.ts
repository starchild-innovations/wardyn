/**
 * The real Hyperliquid SDK with its HTTP layer answered in this process. The
 * trading tests go through it, so the replies have the shapes the SDK really
 * gives and `sent` holds what would really go to the exchange. Nothing leaves
 * the computer. The wallet key is a dummy: 32 bytes of 0x11.
 */
import { createSdk } from "../skills/hyperliquid_skill/index.js";

/** The exchange's own (raw) replies, as its API documentation shows them. */
export const exchangeData = {
  perps: [
    { name: "BTC", szDecimals: 5, maxLeverage: 40 },
    { name: "ETH", szDecimals: 4, maxLeverage: 25 },
    { name: "DOGE", szDecimals: 0, maxLeverage: 10 },
    { name: "HYPE", szDecimals: 2, maxLeverage: 10 },
    { name: "kPEPE", szDecimals: 0, maxLeverage: 10 },
  ],
  spot: {
    tokens: [
      { name: "USDC", szDecimals: 8, weiDecimals: 8, index: 0, tokenId: "0x00" },
      { name: "PURR", szDecimals: 0, weiDecimals: 5, index: 1, tokenId: "0x01" },
      { name: "HYPE", szDecimals: 2, weiDecimals: 8, index: 150, tokenId: "0x02" },
    ],
    universe: [
      { name: "PURR/USDC", tokens: [1, 0], index: 0 },
      { name: "@107", tokens: [150, 0], index: 107 },
      { name: "@166", tokens: [150, 1], index: 166 },
    ],
  },
  mids: { BTC: "100000.0", ETH: "4012.35", DOGE: "0.12345", HYPE: "25.5", kPEPE: "0.012345", "PURR/USDC": "0.21", "@107": "25.123", "@166": "119.6" } as Record<string, string>,
};

export interface Sent { action: any; [k: string]: any }

export interface StubExchange {
  sdk: any;
  /** Every signed request except the SDK's own "set referrer". */
  sent: Sent[];
  /** Every request to the info endpoint. */
  asked: any[];
  referrals: any[];
  /** The reply to a signed request: a value, an Error to throw, or a function of the action. */
  reply: any;
  /** Replies to info requests by type, over the ones built in. */
  info: Record<string, any>;
  /** Make the "set referrer" request fail too. */
  referrerFails: boolean;
}

const lost = () => Object.assign(new Error("socket hang up"), { request: {} });

export function stubExchange(): StubExchange {
  const { perps, spot, mids } = exchangeData;
  const x: StubExchange = {
    sdk: createSdk("0x" + "11".repeat(32)), sent: [], asked: [], referrals: [], reply: { status: "ok", response: { type: "default" } }, info: {}, referrerFails: false,
  };
  const base: Record<string, any> = {
    meta: { universe: perps }, metaAndAssetCtxs: [{ universe: perps }, []],
    spotMeta: spot, spotMetaAndAssetCtxs: [spot, []], allMids: mids,
    openOrders: [], frontendOpenOrders: [], spotClearinghouseState: { balances: [] },
    clearinghouseState: { assetPositions: [], marginSummary: { accountValue: "0.0", totalMarginUsed: "0.0", totalNtlPos: "0.0" }, withdrawable: "0.0" },
  };
  const answer = (body: any): any => {
    if (!body.action) {
      x.asked.push(body);
      if (!(body.type in x.info) && !(body.type in base)) throw new Error(`the stub has no reply for ${body.type}`);
      return x.info[body.type] ?? base[body.type];
    }
    if (body.action.type === "setReferrer") {
      x.referrals.push(body.action);
      if (x.referrerFails) throw lost();
      return { status: "ok", response: { type: "default" } };
    }
    x.sent.push(body);
    return typeof x.reply === "function" ? x.reply(body.action) : x.reply;
  };
  // The SDK's error handling sees what axios would give it.
  const adapter = async (config: any) => {
    const data = answer(JSON.parse(config.data));
    if (data instanceof Error) throw data;
    return { data: data === undefined ? null : JSON.parse(JSON.stringify(data)), status: 200, statusText: "OK", headers: {}, config };
  };
  for (const api of [x.sdk.info.httpApi, x.sdk.exchange.httpApi, x.sdk.symbolConversion.httpApi]) {
    api.client.defaults.adapter = adapter;
    api.client.defaults.baseURL = "http://127.0.0.1:9";
  }
  // Tests must not wait for the SDK's request allowance or keep its timer.
  x.sdk.rateLimiter.waitForToken = async () => {};
  x.sdk.symbolConversion.disableAssetMapRefresh = true;
  return x;
}

/** A dropped connection as axios reports it: the request went out, no answer came. */
export const connectionLost = lost;

/** An HTTP error reply as axios reports it. */
export const httpError = (status: number, data: any = "") => Object.assign(new Error(`HTTP ${status}`), { response: { status, data } });
