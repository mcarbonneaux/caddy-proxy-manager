import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import type { NextRequest } from 'next/server';

function makeReq(opts: {
  ip?: string;
  headers?: Record<string, string>;
}): NextRequest {
  const url = 'http://localhost/dashboard';
  const allHeaders: Record<string, string> = { ...opts.headers };
  if (opts.ip) allHeaders['x-forwarded-for'] = opts.ip;
  const headersInit = new Headers(allHeaders);
  const req = {
    headers: headersInit,
    url,
    nextUrl: new URL(url),
  } as unknown as NextRequest;
  return req;
}

let resolveBasePath: typeof import('@/src/lib/base-path').resolveBasePath;

beforeEach(async () => {
  vi.resetModules();
  vi.unstubAllEnvs();
  const mod = await import('@/src/lib/base-path');
  resolveBasePath = mod.resolveBasePath;
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('resolveBasePath', () => {
  describe('no TRUSTED_PROXIES configured', () => {
    it('returns "" when no BASE_PATH set', () => {
      const req = makeReq({});
      expect(resolveBasePath(req)).toBe('');
    });

    it('returns BASE_PATH when set', () => {
      vi.stubEnv('BASE_PATH', '/app/myslug');
      const req = makeReq({});
      expect(resolveBasePath(req)).toBe('/app/myslug');
    });

    it('ignores X-Forwarded-Prefix header when no TRUSTED_PROXIES', () => {
      vi.stubEnv('BASE_PATH', '/static');
      const req = makeReq({ headers: { 'x-forwarded-prefix': '/injected' } });
      expect(resolveBasePath(req)).toBe('/static');
    });
  });

  describe('TRUSTED_PROXIES=* (trust all)', () => {
    beforeEach(() => {
      vi.stubEnv('TRUSTED_PROXIES', '*');
    });

    it('returns X-Forwarded-Prefix when present', () => {
      const req = makeReq({ headers: { 'x-forwarded-prefix': '/app/slug' } });
      expect(resolveBasePath(req)).toBe('/app/slug');
    });

    it('falls back to X-Ingress-Path when X-Forwarded-Prefix absent', () => {
      const req = makeReq({ headers: { 'x-ingress-path': '/ingress/slug' } });
      expect(resolveBasePath(req)).toBe('/ingress/slug');
    });

    it('falls back to BASE_PATH when neither header present', () => {
      vi.stubEnv('BASE_PATH', '/fallback');
      const req = makeReq({});
      expect(resolveBasePath(req)).toBe('/fallback');
    });

    it('returns "" when no header and no BASE_PATH', () => {
      const req = makeReq({});
      expect(resolveBasePath(req)).toBe('');
    });
  });

  describe('TRUSTED_PROXIES with specific CIDRs', () => {
    beforeEach(() => {
      vi.stubEnv('TRUSTED_PROXIES', '192.168.1.0/24,10.0.0.1/32');
      vi.stubEnv('BASE_PATH', '/fallback');
    });

    it('reads header when IP is in CIDR', () => {
      const req = makeReq({
        ip: '192.168.1.42',
        headers: { 'x-forwarded-prefix': '/app/test' },
      });
      expect(resolveBasePath(req)).toBe('/app/test');
    });

    it('returns BASE_PATH when IP is outside CIDR', () => {
      const req = makeReq({
        ip: '203.0.113.1',
        headers: { 'x-forwarded-prefix': '/app/test' },
      });
      expect(resolveBasePath(req)).toBe('/fallback');
    });

    it('returns BASE_PATH when IP is null', () => {
      const req = makeReq({
        ip: undefined,
        headers: { 'x-forwarded-prefix': '/app/test' },
      });
      expect(resolveBasePath(req)).toBe('/fallback');
    });

    it('prefers X-Forwarded-Prefix over X-Ingress-Path', () => {
      const req = makeReq({
        ip: '10.0.0.1',
        headers: {
          'x-forwarded-prefix': '/prefix',
          'x-ingress-path': '/ingress',
        },
      });
      expect(resolveBasePath(req)).toBe('/prefix');
    });

    it('falls back to X-Ingress-Path when X-Forwarded-Prefix absent', () => {
      const req = makeReq({
        ip: '10.0.0.1',
        headers: { 'x-ingress-path': '/ingress' },
      });
      expect(resolveBasePath(req)).toBe('/ingress');
    });
  });

  describe('normalization', () => {
    beforeEach(() => {
      vi.stubEnv('TRUSTED_PROXIES', '*');
    });

    it('strips trailing slash from header value', () => {
      const req = makeReq({ headers: { 'x-forwarded-prefix': '/app/slug/' } });
      expect(resolveBasePath(req)).toBe('/app/slug');
    });

    it('discards header value without leading slash and uses BASE_PATH', () => {
      vi.stubEnv('BASE_PATH', '/safe');
      const req = makeReq({ headers: { 'x-forwarded-prefix': 'noslash' } });
      expect(resolveBasePath(req)).toBe('/safe');
    });

    it('strips trailing slash from BASE_PATH fallback', () => {
      vi.stubEnv('BASE_PATH', '/app/slug/');
      const req = makeReq({});
      expect(resolveBasePath(req)).toBe('/app/slug');
    });
  });

  describe('IPv4-mapped IPv6', () => {
    beforeEach(() => {
      vi.stubEnv('TRUSTED_PROXIES', '192.168.1.0/24');
      vi.stubEnv('BASE_PATH', '/fallback');
    });

    it('matches IPv4-mapped IPv6 address against IPv4 CIDR', () => {
      const req = makeReq({
        ip: '::ffff:192.168.1.50',
        headers: { 'x-forwarded-prefix': '/app/ha' },
      });
      expect(resolveBasePath(req)).toBe('/app/ha');
    });
  });

  describe('malformed CIDR entries', () => {
    it('skips malformed entries and uses remaining valid CIDRs', () => {
      vi.stubEnv('TRUSTED_PROXIES', 'not-a-cidr,192.168.1.0/24');
      vi.stubEnv('BASE_PATH', '/fallback');
      const req = makeReq({
        ip: '192.168.1.5',
        headers: { 'x-forwarded-prefix': '/app/ok' },
      });
      expect(resolveBasePath(req)).toBe('/app/ok');
    });

    it('treats all-malformed TRUSTED_PROXIES as unset', () => {
      vi.stubEnv('TRUSTED_PROXIES', 'garbage,also-garbage');
      vi.stubEnv('BASE_PATH', '/fallback');
      const req = makeReq({
        ip: '192.168.1.5',
        headers: { 'x-forwarded-prefix': '/app/test' },
      });
      expect(resolveBasePath(req)).toBe('/fallback');
    });
  });
});
