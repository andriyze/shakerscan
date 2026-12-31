import http from 'node:http';
import https from 'node:https';
import tls, { checkServerIdentity, createSecureContext, type TLSSocket } from 'node:tls';
import { X509Certificate, type KeyObject } from 'node:crypto';
import { isIP } from 'node:net';
import { Budget } from '../budget.ts';
import { isPublicAddress } from '../safety.ts';
import { normalizeTarget } from '../target.ts';
import { parseHead, redirectKind, type Head } from '../http.ts';
import type { Check } from '../types.ts';
import { CORS_PROBE_ORIGIN, corsCheck, headerCheck } from './policy.ts';
import { HYBRID_GROUPS, certificateConcerns, groupKind, type CertificateKey } from './transition.ts';

export interface CertificateFact extends CertificateKey {
  ip_address_match?: boolean; valid_from?: string; valid_to?: string; issuer?: string; subject?: string;
  san_names?: string[]; fingerprint256?: string; alpn?: string;
  chain?: Array<CertificateKey & { subject?: string; issuer?: string; valid_to?: string; fingerprint256?: string }>;
}
export interface TLSInfo {
  protocol?: string; cipher?: string; keyExchangeGroup?: string; certificateDaysRemaining?: number;
  certificateVerified?: boolean; authorizationError?: string; certificate?: CertificateFact;
}
export interface TLSHead extends Head, TLSInfo {}
export interface WebFact {
  ip: string; status_code?: number; tls_protocol?: string; cipher?: string; key_exchange_group?: string;
  certificate_verified?: boolean; certificate_error?: string; certificate?: CertificateFact;
}
export function selectAddressSamples(addresses: string[]): [string | undefined, string | undefined] {
  // This Lambda has IPv4 egress only. Never open an IPv6 socket that the
  // runtime cannot route; preserve the AAAA evidence as untested instead.
  const ipv4 = [...new Set(addresses.filter(ip => isIP(ip) === 4))];
  return [ipv4[0], ipv4[1]];
}
export function httpsResponseStatus(statuses: number[]): Check['status'] {
  return statuses.some(status => status >= 500) ? 'warn' : statuses.length ? 'pass' : 'unknown';
}
// No resolver is consulted by the socket. The hostname remains the authority for
// HTTP Host, TLS SNI and Node's default certificate/hostname verification.
type Probe = 'default' | 'tls12' | 'tls13' | 'hybrid' | 'cors' | 'preflight' | 'file';
export type TlsProbeMode = 'default' | 'tls12' | 'tls13' | 'hybrid' | 'tls10' | 'tls11' | 'unverified';
// The key-exchange group is negotiated separately from the cipher suite, so a hybrid
// post-quantum handshake still reports an ordinary TLS 1.3 cipher name. Every HTTPS/TLS probe
// states its group list, because a TLS library's own default differs between runtimes and
// some never offer a hybrid group. Include supported RFC 10024 groups and
// classical fallbacks. Key shares ('*') for the first hybrid and X25519
// let the server choose either without a HelloRetryRequest.
export const HYBRID_GROUP = 'X25519MLKEM768';
export { HYBRID_GROUPS };
export const OFFERED_GROUPS = `*${HYBRID_GROUP}:*X25519:P-256:P-384:P-521`;
export const isHybridGroup = (group: string | undefined): boolean => groupKind(group ?? '') === 'rfc10024_hybrid';

let cachedHybridGroups: string[] | undefined;
let cachedOfferedGroups: string | null | undefined;
let cachedHybridOnlyGroups: string | null | undefined;
/** Hybrid post-quantum groups this runtime's OpenSSL supports (OpenSSL 3.5+). */
export function supportedHybridGroups(): string[] {
  if (cachedHybridGroups === undefined) {
    cachedHybridGroups = HYBRID_GROUPS.filter(group => {
      try { createSecureContext({ ecdhCurve: group }); return true; }
      catch { return false; }
    });
  }
  return cachedHybridGroups;
}
/** Whether this runtime's TLS library can offer at least one hybrid group (OpenSSL 3.5 or later). */
export function runtimeOffersHybrid(): boolean {
  return supportedHybridGroups().length > 0;
}
export function offeredGroupsList(): string | undefined {
  if (cachedOfferedGroups === undefined) {
    const hybrids = supportedHybridGroups();
    if (!hybrids.length) cachedOfferedGroups = null;
    else {
      const [first, ...rest] = hybrids;
      const list = `*${first}:*X25519:${[...rest, 'P-256', 'P-384', 'P-521'].join(':')}`;
      try { createSecureContext({ ecdhCurve: list }); cachedOfferedGroups = list; }
      catch {
        try { createSecureContext({ ecdhCurve: OFFERED_GROUPS }); cachedOfferedGroups = OFFERED_GROUPS; }
        catch { cachedOfferedGroups = null; }
      }
    }
  }
  return cachedOfferedGroups ?? undefined;
}
export function hybridOnlyGroupsList(): string | undefined {
  if (cachedHybridOnlyGroups === undefined) {
    const hybrids = supportedHybridGroups();
    if (!hybrids.length) cachedHybridOnlyGroups = null;
    else {
      const list = hybrids.join(':');
      try { createSecureContext({ ecdhCurve: list }); cachedHybridOnlyGroups = list; }
      catch { cachedHybridOnlyGroups = hybrids[0] ?? null; }
    }
  }
  return cachedHybridOnlyGroups ?? undefined;
}

let legacyTlsSupported: boolean | undefined;
/** Whether this runtime's OpenSSL allows lowering the floor to TLS 1.0/1.1 for legacy detection. */
export function runtimeOffersLegacyTls(): boolean {
  if (legacyTlsSupported === undefined) {
    try {
      createSecureContext({ minVersion: 'TLSv1', maxVersion: 'TLSv1.1', ciphers: 'DEFAULT@SECLEVEL=0' });
      legacyTlsSupported = true;
    } catch { legacyTlsSupported = false; }
  }
  return legacyTlsSupported;
}

let secLevel0Supported: boolean | undefined;
/** Whether this runtime's OpenSSL allows SECLEVEL=0 for inspecting weak certificates (RSA-1024, SHA-1). */
export function runtimeAllowsSecLevel0(): boolean {
  if (secLevel0Supported === undefined) {
    try {
      createSecureContext({ ciphers: 'DEFAULT@SECLEVEL=0' });
      secLevel0Supported = true;
    } catch { secLevel0Supported = false; }
  }
  return secLevel0Supported;
}

/** A server that shares no group or protocol version answers with a fatal alert:
 *  handshake_failure (40), illegal_parameter (47), protocol_version (70) or
 *  insufficient_security (71). Timeouts, resets and other alerts establish nothing. */
export function refusedByAlert(error: unknown): boolean {
  const { code, message } = (error ?? {}) as { code?: unknown; message?: unknown };
  return /^ERR_SSL_.*ALERT_(?:HANDSHAKE_FAILURE|ILLEGAL_PARAMETER|PROTOCOL_VERSION|INSUFFICIENT_SECURITY)$/.test(String(code)) ||
    /\bSSL alert number (?:40|47|70|71)\b/.test(String(message));
}
export type PostQuantumKeyExchange = 'negotiated' | 'mixed' | 'supported_not_preferred' | 'not_supported' | 'inconclusive' | 'not_measured';
/** Reads the default-handshake groups, and the hybrid-only probe when one was needed.
 *  `hybridOnly` is the group that probe negotiated, 'refused' for a TLS alert, or 'failed'. */
export function postQuantumKeyExchange(groups: string[], offered: boolean, hybridOnly?: string): PostQuantumKeyExchange {
  if (!groups.length || !offered) return 'not_measured';
  const hybrid = groups.filter(isHybridGroup).length;
  if (hybrid === groups.length) return 'negotiated';
  if (hybrid) return 'mixed';
  if (hybridOnly === 'refused') return 'not_supported';
  return isHybridGroup(hybridOnly) ? 'supported_not_preferred' : 'inconclusive';
}

const EC_CURVE_BITS: Record<string, number> = {
  secp112r1: 112, secp112r2: 112, secp128r1: 128, secp128r2: 128,
  secp160k1: 160, secp160r1: 160, secp160r2: 160, sect163k1: 163, sect163r1: 163, sect163r2: 163,
  prime192v1: 192, secp192r1: 192, secp192k1: 192, sect193r1: 193, sect193r2: 193,
  secp224k1: 224, secp224r1: 224, sect233k1: 233, sect233r1: 233, sect239k1: 239,
  prime256v1: 256, secp256r1: 256, secp256k1: 256, sect283k1: 283, sect283r1: 283,
  secp384r1: 384, sect409k1: 409, sect409r1: 409, secp521r1: 521, sect571k1: 571, sect571r1: 571,
  brainpoolP160r1: 160, brainpoolP192r1: 192, brainpoolP224r1: 224, brainpoolP256r1: 256,
  brainpoolP320r1: 320, brainpoolP384r1: 384, brainpoolP512r1: 512
};
/** Determines elliptic-curve key size in bits for both standard and weak/legacy named curves. */
export function ecKeyBits(curve: string | undefined, key?: KeyObject): number | undefined {
  if (curve && EC_CURVE_BITS[curve] !== undefined) return EC_CURVE_BITS[curve];
  if (key) {
    try {
      const jwk = key.export({ format: 'jwk' }) as { x?: unknown };
      if (typeof jwk.x === 'string' && jwk.x.length) {
        const bytes = Buffer.from(jwk.x, 'base64url').byteLength;
        if (bytes > 0) return bytes === 66 ? 521 : bytes * 8;
      }
    } catch { /* Non-JWK curve; fall back to curve-name parsing below. */ }
  }
  const match = curve ? /(?:^|[^0-9])(112|128|160|163|192|193|224|233|239|256|283|320|384|409|512|521|571)(?:[^0-9]|$)/.exec(curve) : null;
  return match ? Number(match[1]) : undefined;
}

const printable = (value: unknown, max = 250): string | undefined =>
  typeof value === 'string' && value.length <= max && /^[\x20-\x7e]+$/.test(value) ? value : undefined;

const ALLOWED_PROTOCOLS = new Set(['TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3']);

export const MAX_CERT_DAYS = 36500;
export const clampCertificateDays = (days: number): number =>
  Math.max(-MAX_CERT_DAYS, Math.min(MAX_CERT_DAYS, days));

function certificateKey(x509: X509Certificate): CertificateKey {
  const facts: CertificateKey = { signature_algorithm: printable(x509.signatureAlgorithm, 100) };
  try {
    const key = x509.publicKey;
    facts.public_key_type = printable(key.asymmetricKeyType, 32);
    const details = key.asymmetricKeyDetails;
    if (details && 'modulusLength' in details && Number.isSafeInteger(details.modulusLength)) {
      facts.public_key_bits = details.modulusLength;
    }
    if (details && 'namedCurve' in details) facts.public_key_curve = printable(details.namedCurve, 64);
    if (facts.public_key_type === 'ec' || facts.public_key_curve) {
      facts.public_key_bits = ecKeyBits(facts.public_key_curve, key) ?? facts.public_key_bits;
    }
    if (facts.public_key_type === 'ed25519') facts.public_key_bits = 256;
    if (facts.public_key_type === 'ed448') facts.public_key_bits = 456;
  } catch { /* An unreadable key is reported as unknown without losing other chain facts. */ }
  return facts;
}

function extractTlsInfo(socket: TLSSocket, identityMatched?: boolean): TLSInfo {
  const info: TLSInfo = { certificateVerified: socket.authorized };
  if (!socket.authorized && socket.authorizationError) {
    const err = printable(String(socket.authorizationError), 120);
    if (err) info.authorizationError = err;
  }
  const protocol = socket.getProtocol();
  if (protocol && ALLOWED_PROTOCOLS.has(protocol)) info.protocol = protocol;
  const cipherObj = socket.getCipher();
  const cipher = cipherObj?.standardName ?? cipherObj?.name;
  if (cipher && /^[A-Za-z0-9_-]{1,100}$/.test(cipher)) info.cipher = cipher;
  // 'ECDH' and 'DH' name a classical exchange; 'TLSGroup' names any other negotiated
  // group, which is how a hybrid post-quantum exchange is reported. Static RSA has none.
  const group = (socket.getEphemeralKeyInfo() as { name?: unknown } | null)?.name;
  if (typeof group === 'string' && /^[A-Za-z0-9_-]{1,40}$/.test(group)) info.keyExchangeGroup = group;
  const cert = socket.getPeerCertificate();
  if (cert && Object.keys(cert).length > 0) {
    const validTo = Date.parse(cert.valid_to ?? '');
    if (Number.isFinite(validTo)) {
      info.certificateDaysRemaining = clampCertificateDays(Math.floor((validTo - Date.now()) / 86400000));
    }
    const san = (cert.subjectaltname ?? '').split(', ').filter(value => value.startsWith('DNS:'))
      .map(value => value.slice(4)).filter(value => printable(value, 253)).slice(0, 12);
    let leaf: CertificateKey = {};
    let chain: CertificateFact['chain'];
    try {
      leaf = certificateKey(new X509Certificate(cert.raw));
      chain = [];
      let current = socket.getPeerCertificate(true);
      const seen = new Set<string>();
      for (let depth = 0; depth < 4 && current?.raw; depth++) {
        const x509 = new X509Certificate(current.raw);
        if (seen.has(x509.fingerprint256)) break;
        seen.add(x509.fingerprint256);
        chain.push({ ...(depth ? certificateKey(x509) : leaf),
          subject: printable(current.subject?.CN), issuer: printable(current.issuer?.CN),
          valid_to: printable(current.valid_to, 64), fingerprint256: printable(x509.fingerprint256, 95) });
        if (!current.issuerCertificate || current.issuerCertificate === current) break;
        current = current.issuerCertificate;
      }
    } catch { /* Certificate metadata may be unavailable on malformed certificates. */ }
    info.certificate = {
      ...(identityMatched === undefined ? {} : { ip_address_match: identityMatched }),
      valid_from: printable(cert.valid_from, 64), valid_to: printable(cert.valid_to, 64),
      issuer: printable(cert.issuer?.O ?? cert.issuer?.CN), subject: printable(cert.subject?.CN),
      san_names: san, fingerprint256: printable(cert.fingerprint256, 95),
      alpn: printable(socket.alpnProtocol, 32), ...leaf, chain
    };
  }
  return info;
}

function validateDestination(host: string, ip: string): boolean {
  const ipTarget = isIP(host) !== 0;
  if ((ipTarget ? host !== ip : normalizeTarget(host) !== host) || !isPublicAddress(ip)) throw new Error('Unsafe destination');
  return ipTarget;
}

/** Raw TLS-only handshake probe (no HTTP request sent). Used for protocol version probes,
 *  hybrid-only fallback, and unverified/weak-certificate inspection. */
export async function pinnedTls(host: string, ip: string, budget: Budget, mode: TlsProbeMode = 'default'): Promise<TLSInfo> {
  const ipTarget = validateDestination(host, ip);
  const legacy = mode === 'tls10' || mode === 'tls11';
  const unverified = mode === 'unverified';
  const verify = !legacy && !unverified;
  if (legacy && !runtimeOffersLegacyTls()) throw new Error('Legacy TLS unavailable');
  const groups = mode === 'hybrid' ? hybridOnlyGroupsList() : offeredGroupsList();
  let identityMatched: boolean | undefined;
  const options: tls.ConnectionOptions = {
    host: ip, port: 443, ...(ipTarget ? {} : { servername: host }),
    rejectUnauthorized: verify,
    ALPNProtocols: ['http/1.1'],
    minVersion: mode === 'tls10' ? 'TLSv1' : mode === 'tls11' ? 'TLSv1.1' : (mode === 'tls13' || mode === 'hybrid') ? 'TLSv1.3' : (unverified && runtimeOffersLegacyTls()) ? 'TLSv1' : 'TLSv1.2',
    ...(mode === 'tls10' ? { maxVersion: 'TLSv1' as const } : {}),
    ...(mode === 'tls11' ? { maxVersion: 'TLSv1.1' as const } : {}),
    ...(mode === 'tls12' ? { maxVersion: 'TLSv1.2' as const } : {}),
    ...(mode === 'tls13' || mode === 'hybrid' ? { maxVersion: 'TLSv1.3' as const } : {}),
    ...(legacy || (unverified && runtimeAllowsSecLevel0()) ? { ciphers: 'DEFAULT@SECLEVEL=0' } : {}),
    ...(!legacy && groups ? { ecdhCurve: groups } : {}),
    ...(verify && ipTarget ? { checkServerIdentity: (name: string, cert: tls.PeerCertificate) => { identityMatched = !checkServerIdentity(name, cert); return undefined; } } : {})
  };
  budget.reserve();
  return new Promise((resolve, reject) => {
    const signal = budget.operationSignal(2000);
    let settled = false;
    const socket = tls.connect(options);
    const finish = (error?: unknown, info?: TLSInfo) => {
      if (settled) return;
      settled = true;
      signal.removeEventListener('abort', onAbort);
      socket.destroy();
      error ? reject(error) : resolve(info!);
    };
    const onAbort = () => finish(new Error('tls_timeout'));
    if (signal.aborted) { onAbort(); return; }
    signal.addEventListener('abort', onAbort, { once: true });
    socket.once('secureConnect', () => {
      try {
        if (verify && !socket.authorized) throw new Error('Unverified TLS');
        finish(undefined, extractTlsInfo(socket, identityMatched));
      } catch (error) { finish(error); }
    });
    socket.once('error', error => finish(error));
    socket.once('close', () => finish(new Error('tls_closed')));
  });
}

// An IP-address target is its own pinned address: no SNI is sent (TLS forbids IP SNI), and
// the chain is still verified while the IP identity result is recorded, not enforced.
export function pinnedOptions(host: string, ip: string, secure: boolean, probe: Probe = 'default', path = '/'): https.RequestOptions {
  const ipTarget = validateDestination(host, ip);
  if (path.length > 512 || !path.startsWith('/') || path.startsWith('//') || /[\x00-\x20\x7f#\\]/.test(path)) throw new Error('Unsafe path');
  const groups = !secure ? undefined : probe === 'hybrid' ? hybridOnlyGroupsList() : offeredGroupsList();
  return { hostname: host, port: secure ? 443 : 80, method: probe === 'cors' || probe === 'file' ? 'GET' : probe === 'preflight' ? 'OPTIONS' : 'HEAD', path,
    agent: false, ...(ipTarget ? {} : { servername: host }), rejectUnauthorized: true, minVersion: 'TLSv1.2',
    ...(secure ? { ALPNProtocols: ['http/1.1'] } : {}),
    ...(probe === 'tls12' ? { maxVersion: 'TLSv1.2' as const } : {}),
    ...(probe === 'tls13' || probe === 'hybrid' ? { minVersion: 'TLSv1.3' as const, maxVersion: 'TLSv1.3' as const } : {}),
    ...(groups ? { ecdhCurve: groups } : {}),
    family: isIP(ip),
    lookup: (_name, _options, callback) => callback(null, ip, isIP(ip)),
    maxHeaderSize: 32768, headers: { Host: isIP(host) === 6 ? `[${host}]` : host, 'User-Agent': 'ShakerScan-Public/0.4', Accept: '*/*', Connection: 'close',
      ...(['cors', 'preflight'].includes(probe) ? { Origin: CORS_PROBE_ORIGIN } : {}),
      ...(probe === 'preflight' ? { 'Access-Control-Request-Method': 'GET' } : {}) } };
}
export async function pinnedHead(host: string, ip: string, secure: boolean, budget: Budget, probe: Probe = 'default', path = '/'): Promise<TLSHead> {
  const options = pinnedOptions(host, ip, secure, probe, path);
  let identityMatched: boolean | undefined;
  if (secure && isIP(host)) options.checkServerIdentity = (name, cert) => { identityMatched = !checkServerIdentity(name, cert); return undefined; };
  budget.reserve();
  return new Promise((resolve, reject) => {
    const signal = budget.operationSignal(3000);
    const req = (secure ? https : http).request({ ...options, signal }, res => {
      try {
        let tlsInfo: TLSInfo = {};
        if (secure) {
          const socket = res.socket as TLSSocket;
          if (!socket.authorized) throw new Error('Unverified TLS');
          tlsInfo = extractTlsInfo(socket, identityMatched);
        }
        const raw = [`HTTP/1.1 ${res.statusCode}`];
        for (let i = 0; i < res.rawHeaders.length; i += 2) raw.push(`${res.rawHeaders[i]}: ${res.rawHeaders[i + 1]}`);
        const head: TLSHead = { ...parseHead(raw.join('\r\n')), ...tlsInfo };
        resolve(head);
      } catch (error) { reject(error); }
      finally { res.destroy(); req.destroy(); }
    });
    req.maxHeadersCount = 150;
    req.once('error', reject);
    req.end();
  });
}
export async function pinnedText(host: string, ip: string, path: string, budget: Budget): Promise<{ status: number; body: string; content_type?: string }> {
  const options = pinnedOptions(host, ip, true, 'file', path);
  if (isIP(host)) options.checkServerIdentity = () => undefined;
  budget.reserve();
  return new Promise((resolve, reject) => {
    const signal = budget.operationSignal(1500);
    const req = https.request({ ...options, signal }, res => {
      const chunks: Buffer[] = []; let size = 0;
      res.on('data', (chunk: Buffer) => {
        size += chunk.length;
        if (size > 32768) { req.destroy(new Error('body_too_large')); return; }
        chunks.push(chunk);
      });
      res.once('end', () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8'),
        content_type: typeof res.headers['content-type'] === 'string' ? res.headers['content-type'].slice(0, 128) : undefined }));
      res.once('error', reject);
    });
    req.once('error', reject);
    req.end();
  });
}
export async function redirectChain(host: string, ip: string, first: TLSHead, budget: Budget,
  probe: typeof pinnedHead = pinnedHead): Promise<{ chain: string[]; finalStatus: number; complete: boolean }> {
  const chain: string[] = [];
  let current = first, secure = false, currentUrl = new URL(`http://${host}/`);
  for (let hop = 0; hop < 4; hop++) {
    const location = current.headers.get('location');
    const redirect: string = [301, 302, 303, 307, 308].includes(current.status) ? redirectKind(location, host, secure) : 'none';
    chain.push(`${current.status} ${redirect}`);
    if (redirect === 'none') return { chain, finalStatus: current.status, complete: true };
    if (!['same_host_http', 'same_host_https'].includes(redirect) || !location || hop === 3) return { chain, finalStatus: current.status, complete: false };
    try {
      const url = new URL(location, currentUrl);
      const path = url.pathname + url.search;
      secure = redirect === 'same_host_https';
      current = await probe(host, ip, secure, budget, 'default', path);
      currentUrl = url;
    } catch { return { chain, finalStatus: current.status, complete: false }; }
  }
  return { chain, finalStatus: current.status, complete: false };
}
export async function webChecks(host: string, addresses: string[], budget: Budget, corsPath = '/', onFacts?: (facts: WebFact[]) => void,
  probe: typeof pinnedHead = pinnedHead, tlsProbe?: typeof pinnedTls): Promise<Check[]> {
  const checks: Check[] = [
    { id: 'http.response', name: 'HTTPS response', group: 'http', status: 'unknown', detail: 'HTTPS evidence was unavailable; this is not proof of a target defect.' },
    { id: 'tls.handshake', name: 'TLS handshake', group: 'tls', status: 'unknown', detail: 'A trusted hostname-verified TLS connection was not established.' },
    { id: 'tls.ciphers', name: 'TLS protocol and cipher samples', group: 'tls', status: 'unknown', detail: 'Negotiated TLS protocol versions and ciphers were not observed; this is not a full support inventory.' },
    { id: 'http.headers', name: 'HTTPS security headers', group: 'http', status: 'unknown', detail: 'HTTPS headers were not observed.' },
    { id: 'http.cors', name: 'CORS on HTTPS path', group: 'http', status: 'unknown', detail: 'A fixed foreign Origin was not tested on the requested HTTPS path.', evidence: { path: corsPath } },
    { id: 'http.redirect', name: 'HTTP redirect', group: 'http', status: 'unknown', detail: 'A same-host HTTP-to-HTTPS redirect was not established.' }
  ];
  if (!addresses.length || addresses.some(ip => !isPublicAddress(ip))) return checks;
  const [primary, alternate] = selectAddressSamples(addresses);
  if (!primary) {
    checks[0] = { ...checks[0]!, detail: 'Only IPv6 addresses were observed; this Lambda has no IPv6 egress, so HTTPS was not probed.' };
    checks[1] = { ...checks[1]!, detail: 'Only IPv6 addresses were observed; this Lambda has no IPv6 egress, so TLS was not probed.' };
    return checks;
  }
  // When running with the real probe (or an explicit tlsProbe), protocol/hybrid/legacy probes
  // use raw TLS handshakes without HTTP overhead so oversized headers never blank TLS facts.
  const useRawTls = tlsProbe !== undefined || probe === pinnedHead;
  const runTls: typeof pinnedTls = tlsProbe ?? pinnedTls;
  const runVersionProbe = (ip: string, mode: 'tls12' | 'tls13' | 'hybrid'): Promise<TLSInfo> =>
    useRawTls ? runTls(host, ip, budget, mode) : probe(host, ip, true, budget, mode);
  const legacyProbed = useRawTls && (tlsProbe !== undefined || runtimeOffersLegacyTls());

  const [tlsRes, clear, tls12, tls13, cors, preflight, other, other12, other13, tls10, tls11] = await Promise.allSettled([
    probe(host, primary, true, budget), probe(host, primary, false, budget),
    runVersionProbe(primary, 'tls12'), runVersionProbe(primary, 'tls13'),
    probe(host, primary, true, budget, 'cors', corsPath),
    probe(host, primary, true, budget, 'preflight', corsPath),
    alternate ? probe(host, alternate, true, budget) : Promise.resolve(undefined),
    alternate ? runVersionProbe(alternate, 'tls12') : Promise.resolve(undefined),
    alternate ? runVersionProbe(alternate, 'tls13') : Promise.resolve(undefined),
    legacyProbed ? runTls(host, primary, budget, 'tls10') : Promise.resolve(undefined),
    legacyProbed ? runTls(host, primary, budget, 'tls11') : Promise.resolve(undefined)
  ]);

  const firstHead = tlsRes.status === 'fulfilled' ? tlsRes.value : undefined;
  const otherHead = other.status === 'fulfilled' ? other.value : undefined;

  // If the HTTP HEAD / failed on primary (e.g., malformed/oversized HTTP response OR a broken
  // certificate), probe raw TLS so TLS/certificate facts are still captured.
  let firstTls: TLSInfo | undefined = firstHead;
  let otherTls: TLSInfo | undefined = otherHead;
  let unverifiedPrimary: TLSInfo | undefined;
  if (!firstTls && useRawTls) {
    try { firstTls = await runTls(host, primary, budget, 'default'); }
    catch {
      try { unverifiedPrimary = await runTls(host, primary, budget, 'unverified'); }
      catch { /* Host unreachable or refused even an unverified TLS handshake. */ }
    }
  }
  if (!otherTls && alternate && useRawTls) {
    try { otherTls = await runTls(host, alternate, budget, 'default'); }
    catch { /* Alternate address TLS unavailable. */ }
  }

  const facts: WebFact[] = [];
  if (firstTls) {
    facts.push({ ip: primary, ...(firstHead ? { status_code: firstHead.status } : {}), tls_protocol: firstTls.protocol,
      cipher: firstTls.cipher, key_exchange_group: firstTls.keyExchangeGroup, certificate_verified: true, certificate: firstTls.certificate });
  } else if (unverifiedPrimary?.certificate) {
    facts.push({ ip: primary, tls_protocol: unverifiedPrimary.protocol, cipher: unverifiedPrimary.cipher,
      key_exchange_group: unverifiedPrimary.keyExchangeGroup, certificate_verified: false,
      ...(unverifiedPrimary.authorizationError ? { certificate_error: unverifiedPrimary.authorizationError } : {}),
      certificate: unverifiedPrimary.certificate });
  }
  if (alternate && otherTls) {
    facts.push({ ip: alternate, ...(otherHead ? { status_code: otherHead.status } : {}), tls_protocol: otherTls.protocol,
      cipher: otherTls.cipher, key_exchange_group: otherTls.keyExchangeGroup, certificate_verified: true, certificate: otherTls.certificate });
  }
  onFacts?.(facts);

  if (firstHead || otherHead) {
    const head = firstHead ?? otherHead!;
    const headAddress = firstHead ? primary : alternate!;
    const statuses = [head.status, ...(firstHead && otherHead ? [otherHead.status] : [])];
    checks[0] = { ...checks[0]!, status: httpsResponseStatus(statuses),
      detail: `HTTPS root returned status ${head.status}${firstHead && otherHead ? `; the second sampled address returned ${otherHead.status}` : !firstHead ? '; the primary sampled address could not be determined' : alternate ? '; the second sampled address could not be determined' : ''}. Redirects were not followed.`,
      evidence: { status_code: head.status, validated_address_count: addresses.length, sampled_address_count: statuses.length,
        sampled_families: [isIP(headAddress) === 4 ? 'IPv4' : 'IPv6', ...(firstHead && otherHead ? [isIP(alternate!) === 4 ? 'IPv4' : 'IPv6'] : [])] } };
    checks[3] = headerCheck(head);
  }

  const legacySamples: Array<readonly [string, 'TLSv1' | 'TLSv1.1', PromiseSettledResult<TLSInfo | undefined>]> = legacyProbed
    ? [[primary, 'TLSv1', tls10], [primary, 'TLSv1.1', tls11]] : [];
  const legacyProtocols = legacySamples
    .filter(([, version, result]) => result.status === 'fulfilled' && result.value?.protocol === version)
    .map(([, version]) => version);
  const keyReview = [...new Set(facts.flatMap(sample => certificateConcerns(sample.certificate)))];
  const weakKeyReview = keyReview.some(item => /:(?:DSA|small-RSA)$/.test(item));
  const keyDetail = keyReview.length ? ` Review certificate keys and signatures (${keyReview.join(', ')}).` : '';

  if (firstTls || otherTls) {
    const primaryInfo = firstTls ?? otherTls!;
    const headAddress = firstTls ? primary : alternate!;
    const verified = [firstTls ? primary : undefined, otherTls ? alternate : undefined].filter((x): x is string => Boolean(x));
    const expiry = [firstTls?.certificateDaysRemaining !== undefined ? `${primary} ${firstTls.certificateDaysRemaining}` : undefined,
      otherTls?.certificateDaysRemaining !== undefined ? `${alternate} ${otherTls.certificateDaysRemaining}` : undefined].filter((x): x is string => Boolean(x));
    const ipMismatch = isIP(host) !== 0 && primaryInfo.certificate?.ip_address_match === false;
    checks[1] = { ...checks[1]!, status: ipMismatch || weakKeyReview || (primaryInfo.certificateDaysRemaining !== undefined && primaryInfo.certificateDaysRemaining < 30) ? 'warn' : 'pass',
      detail: `${isIP(host) ? ipMismatch ? 'Certificate chain trust and validity passed; the certificate does not list this IP address.' : 'Certificate trust, validity and IP address identity passed.' : 'Certificate trust, validity and hostname verification passed.'}${primaryInfo.certificateDaysRemaining !== undefined ? ` Certificate expires in ${primaryInfo.certificateDaysRemaining} days.` : ''}${keyDetail}`,
      evidence: { ...(primaryInfo.certificateDaysRemaining === undefined ? {} : { certificate_days_remaining: primaryInfo.certificateDaysRemaining }),
        verified_addresses: verified, certificate_expiry_by_address: expiry, certificate_key_review: keyReview } };

    const samples = [[primary, firstTls], [primary, tls12.status === 'fulfilled' ? tls12.value : undefined],
      [primary, tls13.status === 'fulfilled' ? tls13.value : undefined], [alternate, otherTls],
      [alternate, other12.status === 'fulfilled' ? other12.value : undefined],
      [alternate, other13.status === 'fulfilled' ? other13.value : undefined]] as const;
    const addressCiphers = [...new Set(samples.filter((item): item is readonly [string, TLSInfo] => Boolean(item[0] && item[1]?.protocol && item[1]?.cipher))
      .map(([ip, sample]) => `${ip} ${sample.protocol}/${sample.cipher}`))];
    const ciphers = [...new Set(addressCiphers.map(value => value.slice(value.indexOf(' ') + 1)))];
    const protocolResults: Array<readonly [string, 'TLSv1' | 'TLSv1.1' | 'TLSv1.2' | 'TLSv1.3', PromiseSettledResult<TLSInfo | undefined>]> =
      [[primary, 'TLSv1.2', tls12], [primary, 'TLSv1.3', tls13],
        ...(alternate ? [[alternate, 'TLSv1.2', other12], [alternate, 'TLSv1.3', other13]] as const : []),
        ...legacySamples];
    const addressProtocols = protocolResults.map(([ip, version, result]) =>
      `${ip} ${version} ${result.status === 'fulfilled' && result.value?.protocol === version ? 'negotiated' : 'not_observed'}`);
    const negotiatedProtocols = [...new Set([
      ...samples.map(([, sample]) => sample?.protocol).filter((value): value is string => Boolean(value)),
      ...legacyProtocols
    ])];
    const weak = ciphers.some(cipher => /(?:RC4|3DES|NULL|CBC|TLS_RSA_)/i.test(cipher)) || legacyProtocols.length > 0;
    // Key exchange is read from the default handshakes only: they offer the hybrid groups ahead
    // of classical ones, so the group is the server's choice. A classical choice is followed by one
    // handshake offering hybrid groups alone, unless TLS 1.3 was already refused by a TLS alert.
    const addressGroups = ([[primary, firstTls], [alternate, otherTls]] as const)
      .filter((item): item is readonly [string, TLSInfo] => Boolean(item[0] && item[1]?.keyExchangeGroup))
      .map(([ip, sample]) => `${ip} ${sample.keyExchangeGroup}`);
    const groups = [...new Set(addressGroups.map(value => value.slice(value.indexOf(' ') + 1)))];
    const offered = runtimeOffersHybrid();
    const headTls13 = firstTls ? tls13 : other13;
    const tls13Refused = !negotiatedProtocols.includes('TLSv1.3') &&
      headTls13.status === 'rejected' && refusedByAlert(headTls13.reason);
    let hybridOnly: string | undefined;
    if (offered && groups.length && !groups.some(isHybridGroup)) {
      if (tls13Refused) hybridOnly = 'refused';
      else {
        try { hybridOnly = (await runVersionProbe(headAddress, 'hybrid')).keyExchangeGroup ?? 'failed'; }
        catch (error) { hybridOnly = refusedByAlert(error) ? 'refused' : 'failed'; }
      }
    }
    const postQuantum = postQuantumKeyExchange(groups, offered, hybridOnly);
    const kinds = groups.map(groupKind);
    const draftGroup = kinds.includes('draft_kyber');
    const needsReview = kinds.some(kind => kind !== 'rfc10024_hybrid' && kind !== 'unknown') ||
      postQuantum === 'not_supported' || postQuantum === 'supported_not_preferred';
    const hybridNames = supportedHybridGroups().join(' or ') || HYBRID_GROUP;
    const keyExchange = !groups.length ? '' : ` Key exchange used ${groups.join(' and ')}${postQuantum === 'negotiated' ? ', a hybrid post-quantum group' :
      postQuantum === 'mixed' ? '; only some sampled addresses chose a hybrid post-quantum group' :
      postQuantum === 'supported_not_preferred' ? `; ${hybridOnly} was accepted in the hybrid-only probe` :
      postQuantum === 'not_supported' ? `; a handshake offering only ${hybridNames} was refused` :
      postQuantum === 'inconclusive' ? '; hybrid post-quantum support could not be determined' : '; hybrid post-quantum support was not measured'}.`;
    const legacyDetail = legacyProtocols.length ? ` Legacy protocol ${legacyProtocols.join(' and ')} was accepted.` : '';
    const transitionDetail = needsReview ? ' Review the sampled key exchange for migration to RFC 10024 hybrids.' : '';
    checks[2] = { ...checks[2]!, status: weak || draftGroup ? 'warn' : ciphers.length ? 'pass' : 'unknown',
      detail: `${ciphers.length ? weak ? 'A legacy protocol or cipher was negotiated.' : 'Modern ciphers were negotiated in bounded TLS handshakes.' : 'Cipher details were unavailable.'}${keyExchange}${legacyDetail}${transitionDetail}`,
      evidence: { negotiated_ciphers: ciphers, address_ciphers: addressCiphers,
        negotiated_protocols: negotiatedProtocols, address_protocol_probes: addressProtocols,
        negotiated_groups: groups, address_groups: addressGroups, key_exchange_kinds: kinds, post_quantum_key_exchange: postQuantum,
        ...(isHybridGroup(hybridOnly) ? { hybrid_probe_group: hybridOnly! } : {}),
        ...(legacyProbed ? { legacy_protocols: legacyProtocols, legacy_protocols_probed: true } : {}) } };
  } else if (unverifiedPrimary) {
    // Certificate verification failed, but an unverified TLS-only handshake exposed the certificate
    // so broken keys, weak signatures, expiry or trust errors can be described explicitly.
    const errText = unverifiedPrimary.authorizationError;
    checks[1] = { ...checks[1]!, status: 'fail',
      detail: `TLS certificate verification failed${errText ? ` (${errText})` : ''}. No HTTP request was sent over the unverified connection.${keyDetail}`,
      evidence: {
        ...(unverifiedPrimary.certificateDaysRemaining === undefined ? {} : { certificate_days_remaining: unverifiedPrimary.certificateDaysRemaining }),
        verified_addresses: [], certificate_key_review: keyReview,
        certificate_expiry_by_address: unverifiedPrimary.certificateDaysRemaining !== undefined ? [`${primary} ${unverifiedPrimary.certificateDaysRemaining}`] : [],
        ...(errText ? { certificate_error: errText } : {})
      } };
    if (unverifiedPrimary.protocol && unverifiedPrimary.cipher) {
      const cipherEntry = `${unverifiedPrimary.protocol}/${unverifiedPrimary.cipher}`;
      const protocols = [...new Set([unverifiedPrimary.protocol, ...legacyProtocols])];
      checks[2] = { ...checks[2]!, status: 'warn',
        detail: `TLS parameters were observed only over an unverified handshake; this is not a full support inventory.${legacyProtocols.length ? ` Legacy protocol ${legacyProtocols.join(' and ')} was accepted.` : ''}`,
        evidence: {
          negotiated_ciphers: [cipherEntry],
          address_ciphers: [`${primary} ${cipherEntry}`],
          negotiated_protocols: protocols,
          address_protocol_probes: legacySamples.map(([ip, version, result]) =>
            `${ip} ${version} ${result.status === 'fulfilled' && result.value?.protocol === version ? 'negotiated' : 'not_observed'}`),
          negotiated_groups: unverifiedPrimary.keyExchangeGroup ? [unverifiedPrimary.keyExchangeGroup] : [],
          key_exchange_kinds: unverifiedPrimary.keyExchangeGroup ? [groupKind(unverifiedPrimary.keyExchangeGroup)] : [],
          address_groups: unverifiedPrimary.keyExchangeGroup ? [`${primary} ${unverifiedPrimary.keyExchangeGroup}`] : [],
          post_quantum_key_exchange: unverifiedPrimary.keyExchangeGroup && isHybridGroup(unverifiedPrimary.keyExchangeGroup) ? 'negotiated' : 'not_measured',
          ...(legacyProbed ? { legacy_protocols: legacyProtocols, legacy_protocols_probed: true } : {})
        } };
    }
  }
  if (cors.status === 'fulfilled') checks[4] = corsCheck(cors.value, corsPath, preflight.status === 'fulfilled' ? preflight.value : undefined);
  if (clear.status === 'fulfilled') {
    const head = clear.value;
    const redirect = [301, 302, 303, 307, 308].includes(head.status) ? redirectKind(head.headers.get('location'), host, false) : 'none';
    const chain = await redirectChain(host, primary, head, budget, probe);
    checks[5] = { ...checks[5]!, status: redirect === 'same_host_https' ? 'pass' : 'unknown',
      detail: `HTTP root returned ${head.status}; ${chain.chain.length} same-host redirect-chain response${chain.chain.length === 1 ? '' : 's'} observed.`,
      evidence: { status_code: head.status, redirect, redirect_chain: chain.chain, final_status_code: chain.finalStatus,
        chain_complete: chain.complete } };
  }
  return checks;
}
