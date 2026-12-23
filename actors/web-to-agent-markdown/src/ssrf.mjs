import { lookup } from 'node:dns/promises';
import net from 'node:net';

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
]);

/**
 * Determine whether an IPv4 address string falls into any private, loopback,
 * link-local, CGNAT, cloud metadata, multicast, or reserved range.
 */
export function isPrivateIPv4(ip) {
  const parts = String(ip || '').split('.');
  if (parts.length !== 4) return true;
  const nums = parts.map((p) => Number(p));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b, c] = nums;

  if (a === 0) return true; // 0.0.0.0/8 ("this" network)
  if (a === 10) return true; // 10.0.0.0/8 (RFC 1918)
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT / Tailscale)
  if (a === 127) return true; // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local / cloud metadata)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 (RFC 1918)
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 (IETF protocol)
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 (TEST-NET-1)
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 (RFC 1918)
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 (benchmarking)
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 (TEST-NET-2)
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 (TEST-NET-3)
  if (a >= 224) return true; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved/broadcast

  return false;
}

/**
 * Determine whether an IPv6 address string is private, loopback, link-local,
 * ULA, multicast, or an IPv4-mapped private IP.
 */
export function isPrivateIPv6(ip) {
  const clean = String(ip || '').toLowerCase().replace(/^\[|\]$/g, '').split('%')[0];
  if (!clean) return true;
  if (clean === '::' || clean === '::1') return true;

  // Handle IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1 or ::ffff:7f00:1)
  if (clean.startsWith('::ffff:')) {
    const tail = clean.slice('::ffff:'.length);
    if (net.isIPv4(tail)) {
      return isPrivateIPv4(tail);
    }
    const hexMatch = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(tail);
    if (hexMatch) {
      const hi = parseInt(hexMatch[1], 16);
      const lo = parseInt(hexMatch[2], 16);
      const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
      return isPrivateIPv4(ipv4);
    }
  }

  // Extract first 16-bit group
  const firstGroupHex = clean.split(':')[0] || '0';
  const firstGroup = parseInt(firstGroupHex, 16);
  if (Number.isNaN(firstGroup)) return true;

  // fc00::/7 (Unique Local Addresses: fc00..fdff)
  if ((firstGroup & 0xfe00) === 0xfc00) return true;
  // fe80::/10 (Link-local: fe80..febf)
  if ((firstGroup & 0xffc0) === 0xfe80) return true;
  // fec0::/10 (Deprecated site-local)
  if ((firstGroup & 0xffc0) === 0xfec0) return true;
  // ff00::/8 (Multicast)
  if ((firstGroup & 0xff00) === 0xff00) return true;
  // 0000::/16 (Unspecified / loopback / IPv4-compatible)
  if (firstGroup === 0) return true;
  // 2001:db8::/32 (Documentation)
  if (clean.startsWith('2001:db8:') || clean.startsWith('2001:0db8:')) return true;

  return false;
}

export function isPrivateIpAddress(ip) {
  const clean = String(ip || '').replace(/^\[|\]$/g, '');
  const version = net.isIP(clean);
  if (version === 4) return isPrivateIPv4(clean);
  if (version === 6) return isPrivateIPv6(clean);
  return true;
}

/**
 * Synchronous strict public HTTP(S) URL validator (blocks private IPs,
 * localhost, internal suffixes, credentialed URLs, and non-HTTP schemes).
 */
export function validatePublicUrlSyntax(raw, { allowLoopback = false } = {}) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) {
    return { ok: false, reason: 'URL is empty' };
  }
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) && !/^https?:\/\//i.test(trimmed)) {
    return { ok: false, reason: 'Only http:// and https:// URLs are permitted' };
  }
  const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;

  let parsed;
  try {
    parsed = new URL(withScheme);
  } catch {
    return { ok: false, reason: 'Malformed URL' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, reason: `Unsupported protocol: ${parsed.protocol}` };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, reason: 'Embedded URL credentials are not allowed' };
  }

  const hostRaw = parsed.hostname.toLowerCase();
  const host = hostRaw.replace(/^\[|\]$/g, '');
  if (!host) {
    return { ok: false, reason: 'URL hostname is missing' };
  }

  if (!allowLoopback) {
    if (BLOCKED_HOSTNAMES.has(host)) {
      return { ok: false, reason: `Blocked internal hostname: ${host}` };
    }
    if (
      host.endsWith('.localhost') ||
      host.endsWith('.local') ||
      host.endsWith('.internal') ||
      host.endsWith('.home.arpa') ||
      host.endsWith('.lan')
    ) {
      return { ok: false, reason: `Blocked internal domain suffix: ${host}` };
    }

    // Reject single-label hostnames (e.g. "http://redis:6379" or "http://intranet")
    const ipVer = net.isIP(host);
    if (ipVer === 0 && !host.includes('.')) {
      return { ok: false, reason: `Blocked single-label non-public hostname: ${host}` };
    }

    // Block octal/decimal/hex IP tricks if URL parser produced an IP literal
    if (ipVer === 4 && isPrivateIPv4(host)) {
      return { ok: false, reason: `Blocked private/reserved IPv4 address: ${host}` };
    }
    if (ipVer === 6 && isPrivateIPv6(host)) {
      return { ok: false, reason: `Blocked private/reserved IPv6 address: ${host}` };
    }
  }

  return { ok: true, url: parsed.href, parsed };
}

/**
 * Full async SSRF validation including DNS resolution check to prevent
 * DNS-rebinding or custom domains resolving to private/loopback/metadata IPs.
 */
export async function assertSafePublicUrl(raw, { allowLoopback = false } = {}) {
  const syntax = validatePublicUrlSyntax(raw, { allowLoopback });
  if (!syntax.ok) {
    throw new Error(`SSRF blocked: ${syntax.reason}`);
  }
  if (allowLoopback) {
    return syntax.parsed;
  }

  const host = syntax.parsed.hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(host)) {
    if (isPrivateIpAddress(host)) {
      throw new Error(`SSRF blocked: private IP literal ${host}`);
    }
    return syntax.parsed;
  }

  let records;
  try {
    records = await lookup(host, { all: true, verbatim: true });
  } catch (err) {
    throw new Error(`DNS resolution failed for ${host}: ${err?.message || err}`);
  }

  if (!Array.isArray(records) || records.length === 0) {
    throw new Error(`DNS returned no addresses for ${host}`);
  }

  for (const rec of records) {
    if (isPrivateIpAddress(rec.address)) {
      throw new Error(`SSRF blocked: ${host} resolves to private/reserved IP ${rec.address}`);
    }
  }

  return syntax.parsed;
}

export function isSafePublicUrl(raw, opts = {}) {
  return validatePublicUrlSyntax(raw, opts).ok;
}
