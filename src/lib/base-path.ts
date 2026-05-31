import type { NextRequest } from "next/server";

function normalizePrefix(value: string): string {
  const trimmed = value.endsWith("/") ? value.slice(0, -1) : value;
  if (trimmed !== "" && !trimmed.startsWith("/")) return "";
  return trimmed;
}

function ipToInt32(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let result = 0;
  for (const part of parts) {
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    result = (result << 8) | n;
  }
  return result >>> 0;
}

function normalizeIp(ip: string): string {
  const mapped = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
  if (mapped) return mapped[1];
  return ip;
}

function isIpInCidr(ip: string, cidr: string): boolean {
  const [cidrIp, prefixStr] = cidr.split("/");
  if (!cidrIp || prefixStr === undefined) return false;
  const prefix = Number(prefixStr);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;

  const ipInt = ipToInt32(ip);
  const cidrInt = ipToInt32(cidrIp);
  if (ipInt === null || cidrInt === null) return false;

  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  return (ipInt & mask) === (cidrInt & mask);
}

function parseTrustedProxies(raw: string): string[] {
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter((s) => {
      if (s === "*") return true;
      const [ip, prefix] = s.split("/");
      if (!ip || prefix === undefined) {
        console.warn(`[base-path] Ignoring malformed TRUSTED_PROXIES entry: "${s}"`);
        return false;
      }
      const n = Number(prefix);
      if (!Number.isInteger(n) || n < 0 || n > 32) {
        console.warn(`[base-path] Ignoring malformed TRUSTED_PROXIES entry: "${s}"`);
        return false;
      }
      return true;
    });
}

function isTrustedIp(ip: string, cidrs: string[]): boolean {
  const normalized = normalizeIp(ip);
  return cidrs.some((cidr) => cidr === "*" || isIpInCidr(normalized, cidr));
}

function resolveFromHeaders(req: NextRequest): string | null {
  const forwarded = req.headers.get("x-forwarded-prefix");
  if (forwarded !== null) {
    if (forwarded.trim() !== "" && !forwarded.startsWith("/")) return null;
    return normalizePrefix(forwarded);
  }
  const ingress = req.headers.get("x-ingress-path");
  if (ingress !== null) {
    if (ingress.trim() !== "" && !ingress.startsWith("/")) return null;
    return normalizePrefix(ingress);
  }
  return null;
}

export function resolveBasePath(req: NextRequest): string {
  const staticFallback = normalizePrefix(process.env.BASE_PATH ?? "");
  const raw = process.env.TRUSTED_PROXIES?.trim();

  if (!raw) return staticFallback;

  const cidrs = parseTrustedProxies(raw);
  if (cidrs.length === 0) return staticFallback;

  const sourceIp = req.headers.get("x-forwarded-for")?.split(",")[0].trim() ?? req.headers.get("x-real-ip");
  const trusted = raw === "*" || (sourceIp !== null && isTrustedIp(sourceIp, cidrs));

  if (!trusted) return staticFallback;

  const fromHeader = resolveFromHeaders(req);
  if (fromHeader !== null) return fromHeader;

  return staticFallback;
}
