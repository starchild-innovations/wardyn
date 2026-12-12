import { URL } from "url";
import dns from "dns/promises";
import net from "net";
import http from "http";
import https from "https";
import type { LookupFunction } from "net";

/**
 * SSRF Guard — blocks outbound requests to private IPs, cloud metadata,
 * and DNS rebinding attacks.
 */

// Private / reserved IPv4 ranges (CIDR)
const PRIVATE_RANGES_V4: [number, number, number][] = [
  // [network as 32-bit int, mask bits, ...]
  // We'll use start/end for clarity
];

function ipToInt(ip: string): number {
  const parts = ip.split(".").map(Number);
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

const BLOCKED_V4_RANGES: { start: number; end: number; label: string }[] = [
  { start: ipToInt("0.0.0.0"), end: ipToInt("0.255.255.255"), label: "this-network" },
  { start: ipToInt("10.0.0.0"), end: ipToInt("10.255.255.255"), label: "private-10" },
  { start: ipToInt("100.64.0.0"), end: ipToInt("100.127.255.255"), label: "shared-address" },
  { start: ipToInt("127.0.0.0"), end: ipToInt("127.255.255.255"), label: "loopback" },
  { start: ipToInt("169.254.0.0"), end: ipToInt("169.254.255.255"), label: "link-local" },
  { start: ipToInt("172.16.0.0"), end: ipToInt("172.31.255.255"), label: "private-172" },
  { start: ipToInt("192.0.0.0"), end: ipToInt("192.0.0.255"), label: "ietf-protocol" },
  { start: ipToInt("192.168.0.0"), end: ipToInt("192.168.255.255"), label: "private-192" },
  { start: ipToInt("198.18.0.0"), end: ipToInt("198.19.255.255"), label: "benchmark" },
  { start: ipToInt("224.0.0.0"), end: ipToInt("239.255.255.255"), label: "multicast" },
  { start: ipToInt("240.0.0.0"), end: ipToInt("255.255.255.255"), label: "reserved" },
];

function isPrivateIPv4(ip: string): string | null {
  const n = ipToInt(ip);
  for (const range of BLOCKED_V4_RANGES) {
    if (n >= range.start && n <= range.end) return range.label;
  }
  return null;
}

// Reserved IPv6 ranges, and the ones that carry an IPv4 address inside them.
const RESERVED_V6 = new net.BlockList();
RESERVED_V6.addSubnet("::", 96, "ipv6");            // unspecified, loopback, IPv4-compatible
RESERVED_V6.addSubnet("64:ff9b::", 96, "ipv6");     // NAT64
RESERVED_V6.addSubnet("64:ff9b:1::", 48, "ipv6");   // local-use NAT64
RESERVED_V6.addSubnet("100::", 64, "ipv6");         // discard
RESERVED_V6.addSubnet("2001::", 32, "ipv6");        // Teredo
RESERVED_V6.addSubnet("2002::", 16, "ipv6");        // 6to4
RESERVED_V6.addSubnet("fc00::", 7, "ipv6");         // unique local
RESERVED_V6.addSubnet("fe80::", 10, "ipv6");        // link-local
RESERVED_V6.addSubnet("fec0::", 10, "ipv6");        // site-local
RESERVED_V6.addSubnet("ff00::", 8, "ipv6");         // multicast

function isPrivateIPv6(ip: string): string | null {
  const lower = ip.toLowerCase();
  if (lower === "::1" || lower === "::") return "loopback-v6";
  if (lower.startsWith("fe80:")) return "link-local-v6";
  if (lower.startsWith("fc") || lower.startsWith("fd")) return "unique-local-v6";
  // IPv4-mapped IPv6 — ::ffff:x.x.x.x
  if (lower.startsWith("::ffff:")) {
    const v4 = lower.slice(7);
    if (net.isIPv4(v4)) return isPrivateIPv4(v4);
    return "ipv4-mapped-v6";
  }
  return RESERVED_V6.check(ip, "ipv6") ? "reserved-v6" : null;
}

function isPrivateIP(ip: string): string | null {
  if (net.isIPv4(ip)) return isPrivateIPv4(ip);
  if (net.isIPv6(ip)) return isPrivateIPv6(ip);
  return null;
}

// Cloud metadata endpoints (hostname patterns)
const CLOUD_METADATA_HOSTS = [
  "169.254.169.254",       // AWS, GCP, Azure IMDS
  "metadata.google.internal",
  "metadata.goog",
  "100.100.100.200",       // Alibaba Cloud
  "169.254.170.2",         // AWS ECS task metadata
];

// Blocked URL schemes
const BLOCKED_SCHEMES = new Set(["file:", "ftp:", "gopher:", "data:", "dict:", "ldap:", "tftp:"]);

export interface SSRFCheckResult {
  allowed: boolean;
  reason?: string;
}

/**
 * Validate a URL before making an outbound request.
 * Checks: scheme, hostname, DNS resolution to private IP, cloud metadata endpoints.
 */
export async function checkSSRF(rawUrl: string): Promise<SSRFCheckResult> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { allowed: false, reason: "Invalid URL" };
  }

  // Block dangerous schemes
  if (BLOCKED_SCHEMES.has(parsed.protocol)) {
    return { allowed: false, reason: `Blocked scheme: ${parsed.protocol}` };
  }

  // Only allow http/https
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { allowed: false, reason: `Unsupported scheme: ${parsed.protocol}` };
  }

  const hostname = parsed.hostname.toLowerCase();

  // Block cloud metadata hostnames
  if (CLOUD_METADATA_HOSTS.includes(hostname)) {
    return { allowed: false, reason: `Blocked cloud metadata endpoint: ${hostname}` };
  }

  // If hostname is already an IP, check directly
  if (net.isIP(hostname)) {
    const label = isPrivateIP(hostname);
    if (label) return { allowed: false, reason: `Blocked private IP (${label}): ${hostname}` };
    return { allowed: true };
  }

  // DNS resolution check (anti-rebinding: resolve before request)
  try {
    const addresses = await dns.resolve4(hostname).catch(() => [] as string[]);
    const addresses6 = await dns.resolve6(hostname).catch(() => [] as string[]);
    const all = [...addresses, ...addresses6];

    if (all.length === 0) {
      return { allowed: false, reason: `DNS resolution failed for: ${hostname}` };
    }

    for (const ip of all) {
      const label = isPrivateIP(ip);
      if (label) {
        return { allowed: false, reason: `DNS rebinding blocked: ${hostname} resolves to private IP ${ip} (${label})` };
      }
    }
  } catch (err: any) {
    return { allowed: false, reason: `DNS check failed for ${hostname}: ${err.message}` };
  }

  return { allowed: true };
}

/**
 * Synchronous fast-path check (no DNS resolution, just scheme + hostname).
 * Use for quick filtering; use checkSSRF() for full validation.
 */
export function quickSSRFCheck(rawUrl: string): SSRFCheckResult {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { allowed: false, reason: "Invalid URL" };
  }

  if (BLOCKED_SCHEMES.has(parsed.protocol)) {
    return { allowed: false, reason: `Blocked scheme: ${parsed.protocol}` };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { allowed: false, reason: `Unsupported scheme: ${parsed.protocol}` };
  }

  const hostname = parsed.hostname.toLowerCase();
  if (CLOUD_METADATA_HOSTS.includes(hostname)) {
    return { allowed: false, reason: `Blocked cloud metadata endpoint: ${hostname}` };
  }

  if (net.isIP(hostname)) {
    const label = isPrivateIP(hostname);
    if (label) return { allowed: false, reason: `Blocked private IP (${label}): ${hostname}` };
  }

  return { allowed: true };
}

/**
 * Build a `lookup`-compatible function that validates every address returned
 * by the resolver and refuses private ranges. Use this when handing the URL
 * to `http.request`/`https.request`/`fetch` so the same address checked by
 * `checkSSRF` is the one the socket actually connects to.
 *
 * This closes the TOCTOU window between DNS pre-flight and connect.
 */
export interface Resolver {
  resolve4(host: string): Promise<string[]>;
  resolve6(host: string): Promise<string[]>;
}

export function safeLookup(resolver: Resolver = dns): LookupFunction {
  return ((hostname, options, cb) => {
    const callback = typeof options === "function" ? options : cb;
    const opts = typeof options === "function" ? {} : (options ?? {});
    // Resolve both families, then filter private before handing one back.
    Promise.all([
      resolver.resolve4(hostname).catch(() => [] as string[]),
      resolver.resolve6(hostname).catch(() => [] as string[]),
    ]).then(([v4, v6]) => {
      const candidates: { address: string; family: number }[] = [
        ...v4.map(a => ({ address: a, family: 4 })),
        ...v6.map(a => ({ address: a, family: 6 })),
      ];
      const safe = candidates.filter(c => !isPrivateIP(c.address));
      if (safe.length === 0) {
        (callback as any)(new Error(`SSRF block: ${hostname} has no public addresses`));
        return;
      }
      const all = (opts as any).all;
      if (all) (callback as any)(null, safe);
      else (callback as any)(null, safe[0].address, safe[0].family);
    }).catch((err) => {
      (callback as any)(err);
    });
  }) as LookupFunction;
}

export interface GuardedGetOptions {
  maxBytes?: number;
  timeoutMs?: number;
  maxRedirects?: number;
  /** Replaced in tests only. */
  check?: (url: string) => Promise<SSRFCheckResult>;
  lookup?: LookupFunction;
}

/**
 * GET a URL without ever connecting to a private address. Every address in a
 * redirect chain goes through checkSSRF, and the connection itself uses
 * safeLookup, so a name that changes its address after the check is refused
 * too. (fetch() cannot do this: it ignores a Node `agent` and its lookup.)
 */
export async function guardedGet(
  rawUrl: string,
  opts: GuardedGetOptions = {}
): Promise<{ status: number; statusText: string; body: string }> {
  const { maxBytes = 5 * 1024 * 1024, timeoutMs = 30_000, maxRedirects = 5 } = opts;
  const check = opts.check ?? checkSSRF;
  const lookup = opts.lookup ?? safeLookup();
  const signal = AbortSignal.timeout(timeoutMs);

  let url = rawUrl;
  for (let hop = 0; ; hop++) {
    const allowed = await check(url);
    if (!allowed.allowed) throw new Error(`SSRF blocked: ${allowed.reason}`);

    const res = await getOnce(url, lookup, signal, maxBytes);
    if (![301, 302, 303, 307, 308].includes(res.status) || !res.location) return res;
    if (hop >= maxRedirects) throw new Error(`Too many redirects (more than ${maxRedirects})`);
    url = new URL(res.location, url).toString();
  }
}

function getOnce(
  url: string, lookup: LookupFunction, signal: AbortSignal, maxBytes: number
): Promise<{ status: number; statusText: string; location?: string; body: string }> {
  return new Promise((resolve, reject) => {
    const fail = (err: Error) =>
      reject(signal.aborted ? new Error("The download took too long") : err);
    const client = url.startsWith("https:") ? https : http;
    // agent: false opens a new connection, so none is reused that was opened
    // without this lookup.
    const req = client.request(url, { agent: false, lookup, signal, headers: { accept: "application/json" } }, (res) => {
      const chunks: Buffer[] = [];
      let size = 0;
      res.on("data", (chunk: Buffer) => {
        size += chunk.length;
        if (size > maxBytes) {
          // Settle first: the end of a short reply may already be on its way.
          reject(new Error(`The download is larger than ${maxBytes} bytes`));
          req.destroy();
          return;
        }
        chunks.push(chunk);
      });
      res.on("error", fail);
      res.on("end", () => resolve({
        status: res.statusCode ?? 0,
        statusText: res.statusMessage ?? "",
        location: res.headers.location,
        body: Buffer.concat(chunks).toString("utf8"),
      }));
    });
    req.on("error", fail);
    req.end();
  });
}
