import { abortable, Budget } from './budget.ts';
import { isPublicAddress } from './safety.ts';
import { normalizeTarget } from './target.ts';
import type { Check } from './types.ts';

export interface Head { status: number; headers: Map<string, string> }
const HEADER_CAP = 32768;
const POSTURE_HEADERS = new Set([
  'location', 'strict-transport-security', 'content-security-policy', 'x-content-type-options',
  'referrer-policy', 'permissions-policy', 'access-control-allow-origin', 'access-control-allow-credentials',
  'access-control-allow-methods', 'vary', 'x-frame-options', 'cross-origin-opener-policy', 'cross-origin-resource-policy'
]);
const DUPLICATE_FORBIDDEN = new Set([
  'location', 'strict-transport-security', 'content-security-policy', 'x-content-type-options',
  'referrer-policy', 'permissions-policy', 'access-control-allow-origin', 'access-control-allow-credentials'
]);
class ProbeError extends Error {
  constructor(readonly stage: string) { super('Probe unavailable'); }
}
export function parseHead(text: string): Head {
  if (text.length > HEADER_CAP || /[^\x09\x0a\x0d\x20-\x7e]/.test(text)) throw new Error('Invalid headers');
  const lines = text.split('\r\n');
  const match = /^HTTP\/1\.[01] ([2-5][0-9]{2})(?: [\x20-\x7e]*)?$/.exec(lines.shift() ?? '');
  if (!match || lines.length > 150) throw new Error('Invalid status');
  const headers = new Map<string, string>();
  for (const line of lines) {
    if (!line) continue;
    const field = /^([!#$%&'*+.^_`|~0-9a-zA-Z-]+):[ \t]*([^\r\n]*)$/.exec(line);
    if (!field) throw new Error('Invalid header');
    const key = field[1]!.toLowerCase();
    // Large sites (e.g. github.com) send multi-kilobyte CSPs or non-posture headers. Allow up to
    // 16 KiB for Content-Security-Policy, 4 KiB for other posture headers, and skip oversized
    // non-posture headers instead of failing the check.
    const maxLen = key === 'content-security-policy' ? 16384 : 4096;
    if (field[2]!.length > maxLen) {
      if (POSTURE_HEADERS.has(key)) throw new Error('Invalid header');
      continue;
    }
    if (headers.has(key)) {
      if (DUPLICATE_FORBIDDEN.has(key)) throw new Error('Duplicate posture header');
      continue;
    }
    headers.set(key, field[2]!.trim());
  }
  return { status: Number(match[1]), headers };
}
export function redirectKind(location: string | undefined, host: string, https: boolean): string {
  if (!location) return 'missing';
  if (location.length > 2048 || /[\x00-\x20\x7f\\]/.test(location)) return 'refused';
  try {
    const url = new URL(location, `${https ? 'https' : 'http'}://${host}/`);
    // Even explicit default ports are refused: URL.port alone erases them. URL.port still
    // catches the authorities this pattern misses: 'http:host:8443' from an HTTPS page and
    // '///host:8443' both name port 8443 and were classified as same-host.
    const authority = /^(?:[a-z]+:)?\/\/([^/]+)/i.exec(location)?.[1];
    if (authority?.includes(':') || url.port || url.username || url.password || !['http:', 'https:'].includes(url.protocol) || (/^[\d.]+$|:/.test(host) ? url.hostname !== host : normalizeTarget(url.hostname) !== host)) return 'refused';
    return url.protocol === 'https:' ? 'same_host_https' : 'same_host_http';
  } catch { return 'refused'; }
}

