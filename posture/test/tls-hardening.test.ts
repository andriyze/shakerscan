import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Budget } from '../src/budget.ts';
import { isObservation } from '../src/cache.ts';
import { parseHead } from '../src/http.ts';
import { parseCheckRequest } from '../src/request.ts';
import {
  clampCertificateDays,
  ecKeyBits,
  postQuantumKeyExchange,
  runtimeAllowsSecLevel0,
  webChecks,
  type TLSInfo,
  type TlsProbeMode,
  type WebFact
} from '../src/checks/probe.ts';
import { handle } from '../src/checks/service.ts';
import type { Store } from '../src/checks/store.ts';
import type { Observation } from '../src/types.ts';
import { mockDns } from './helpers.ts';

test('parseHead accepts large CSP headers and skips oversized non-posture headers', () => {
  const csp = "default-src 'self'; script-src 'self' " + Array.from({ length: 200 }, (_, i) => `https://cdn${i}.example.com`).join(' ');
  assert.ok(csp.length > 4096);
  const raw = [
    'HTTP/1.1 200 OK',
    'Strict-Transport-Security: max-age=31536000',
    `Content-Security-Policy: ${csp}`,
    `Set-Cookie: session=${'a'.repeat(5000)}`,
    'X-Content-Type-Options: nosniff'
  ].join('\r\n');
  const head = parseHead(raw);
  assert.equal(head.status, 200);
  assert.equal(head.headers.get('content-security-policy'), csp);
  assert.equal(head.headers.get('set-cookie'), undefined);
});

test('ecKeyBits resolves standard and weak elliptic curves', () => {
  assert.equal(ecKeyBits('prime256v1'), 256);
  assert.equal(ecKeyBits('secp384r1'), 384);
  assert.equal(ecKeyBits('secp521r1'), 521);
  assert.equal(ecKeyBits('prime192v1'), 192);
  assert.equal(ecKeyBits('secp192k1'), 192);
  assert.equal(ecKeyBits('sect163k1'), 163);
  assert.equal(ecKeyBits('brainpoolP160r1'), 160);
});

test('webChecks preserves verified TLS facts when HTTP HEAD fails, detects TLS 1.0, and skips hybrid on TLS 1.2-only hosts', async () => {
  const budget = new Budget(5000, undefined, 50);
  const tlsCalls: TlsProbeMode[] = [];
  const facts: WebFact[] = [];
  const failProbe = (async () => { throw new Error('Invalid header'); }) as unknown as typeof import('../src/checks/probe.ts').pinnedHead;
  const stubTls = async (_host: string, _ip: string, _budget: Budget, mode: TlsProbeMode = 'default'): Promise<TLSInfo> => {
    tlsCalls.push(mode);
    if (mode === 'default' || mode === 'tls12') {
      return {
        protocol: 'TLSv1.2',
        cipher: 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
        keyExchangeGroup: 'X25519',
        certificateDaysRemaining: 90,
        certificateVerified: true,
        certificate: { subject: 'example.com', public_key_type: 'rsa', public_key_bits: 2048 }
      };
    }
    if (mode === 'tls13') {
      const err = new Error('SSL alert number 70') as Error & { code?: string };
      err.code = 'ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION';
      throw err;
    }
    if (mode === 'tls10') return { protocol: 'TLSv1', cipher: 'TLS_RSA_WITH_AES_128_CBC_SHA' };
    throw new Error('refused');
  };
  try {
    const checks = await webChecks('example.com', ['93.184.216.34'], budget, '/', f => facts.push(...f), failProbe, stubTls);
    assert.equal(checks[0]!.status, 'unknown');
    assert.equal(checks[1]!.status, 'pass');
    assert.equal(checks[2]!.status, 'warn');
    assert.deepEqual(checks[2]!.evidence?.legacy_protocols, ['TLSv1']);
    assert.equal(checks[2]!.evidence?.legacy_protocols_probed, true);
    assert.equal(checks[2]!.evidence?.post_quantum_key_exchange, 'not_supported');
    assert.ok(!tlsCalls.includes('hybrid'));
    assert.equal(facts.length, 1);
    assert.equal(facts[0]!.certificate_verified, true);
  } finally { budget.close(); }
});

test('webChecks inspects unverified/weak certificates via TLS-only fallback without sending HTTP', async () => {
  const budget = new Budget(5000, undefined, 50);
  const facts: WebFact[] = [];
  const failProbe = (async () => { throw new Error('CERT_HAS_EXPIRED'); }) as unknown as typeof import('../src/checks/probe.ts').pinnedHead;
  const stubTls = async (_host: string, _ip: string, _budget: Budget, mode: TlsProbeMode = 'default'): Promise<TLSInfo> => {
    if (mode === 'unverified') {
      return {
        protocol: 'TLSv1.2',
        cipher: 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
        keyExchangeGroup: 'X25519',
        certificateDaysRemaining: -120,
        certificateVerified: false,
        authorizationError: 'CERT_HAS_EXPIRED',
        certificate: {
          subject: 'expired.example.com',
          public_key_type: 'rsa',
          public_key_bits: 1024,
          signature_algorithm: 'sha1WithRSAEncryption'
        }
      };
    }
    throw new Error('CERT_HAS_EXPIRED');
  };
  try {
    const checks = await webChecks('expired.example.com', ['93.184.216.34'], budget, '/', f => facts.push(...f), failProbe, stubTls);
    assert.equal(checks[1]!.status, 'fail');
    assert.equal(checks[1]!.evidence?.certificate_error, 'CERT_HAS_EXPIRED');
    assert.equal(checks[1]!.evidence?.certificate_days_remaining, -120);
    assert.equal(facts.length, 1);
    assert.equal(facts[0]!.certificate_verified, false);
    assert.equal(facts[0]!.certificate_error, 'CERT_HAS_EXPIRED');
    assert.equal(facts[0]!.certificate?.public_key_bits, 1024);
  } finally { budget.close(); }
});

test('FIPS SecP256r1MLKEM768 is recognized as hybrid post-quantum', () => {
  assert.equal(postQuantumKeyExchange(['SecP256r1MLKEM768'], true), 'negotiated');
  assert.equal(postQuantumKeyExchange(['X25519'], true, 'SecP256r1MLKEM768'), 'supported_not_preferred');
});

test('fresh: true honors 60s cooldown and consumes quota on bypass', async () => {
  assert.deepEqual(parseCheckRequest('{"target":"example.com","fresh":true}', true, true, true), { target: 'example.com', fresh: true });
  assert.throws(() => parseCheckRequest('{"target":"example.com","fresh":true}', true, true, false));
  assert.throws(() => parseCheckRequest('{"target":"example.com","fresh":"true"}', true, true, true));

  const makeObs = (checkedAt: string): Observation => ({
    schema_version: '1', target: 'example.com', checked_at: checkedAt, summary: 'ok', limitations: ['l'],
    checks: [
      { id: 'dns.addresses', name: 'A', group: 'dns', status: 'pass', detail: 'ok' },
      { id: 'dns.nameservers', name: 'NS', group: 'dns', status: 'pass', detail: 'ok' },
      { id: 'dns.dnssec', name: 'DNSSEC', group: 'dns', status: 'pass', detail: 'ok' },
      { id: 'dns.caa', name: 'CAA', group: 'dns', status: 'pass', detail: 'ok' },
      { id: 'mail.mx', name: 'MX', group: 'mail', status: 'pass', detail: 'ok' },
      { id: 'mail.spf', name: 'SPF', group: 'mail', status: 'pass', detail: 'ok' },
      { id: 'mail.dmarc', name: 'DMARC', group: 'mail', status: 'pass', detail: 'ok' },
      { id: 'mail.dkim', name: 'DKIM', group: 'mail', status: 'unknown', detail: 'ok' },
      { id: 'http.response', name: 'HTTP', group: 'http', status: 'unknown', detail: 'ok' },
      { id: 'tls.handshake', name: 'TLS', group: 'tls', status: 'fail', detail: 'expired',
        evidence: { certificate_days_remaining: -400, verified_addresses: [], certificate_expiry_by_address: ['93.184.216.34 -400'], certificate_error: 'CERT_HAS_EXPIRED' } },
      { id: 'tls.ciphers', name: 'Ciphers', group: 'tls', status: 'warn', detail: 'legacy',
        evidence: { negotiated_ciphers: ['TLSv1.2/TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256'], address_ciphers: ['93.184.216.34 TLSv1.2/TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256'],
          negotiated_protocols: ['TLSv1.2', 'TLSv1'], address_protocol_probes: ['93.184.216.34 TLSv1.2 negotiated', '93.184.216.34 TLSv1 negotiated'],
          negotiated_groups: ['X25519'], address_groups: ['93.184.216.34 X25519'], post_quantum_key_exchange: 'not_supported',
          legacy_protocols: ['TLSv1'], legacy_protocols_probed: true } },
      { id: 'http.headers', name: 'Headers', group: 'http', status: 'unknown', detail: 'ok' },
      { id: 'http.cors', name: 'CORS', group: 'http', status: 'unknown', detail: 'ok', evidence: { path: '/' } },
      { id: 'http.redirect', name: 'Redirect', group: 'http', status: 'unknown', detail: 'ok' }
    ]
  });
  let cached: Observation | null = makeObs(new Date(Date.now() - 10_000).toISOString());
  assert.equal(isObservation(cached, 'example.com'), true);
  const consumed: string[] = [];
  const store: Store = {
    async consume(key) { consumed.push(key); return true; },
    async get() { return cached; },
    async put(data) { cached = data; }
  };
  const reqEvent = {
    version: '2.0', rawPath: '/v1/check', rawQueryString: '',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ target: 'example.com', fresh: true }),
    requestContext: { http: { method: 'POST', sourceIp: '198.51.100.1' } }
  };
  const secret = 'test-secret-0123456789abcdef0123456789abcdef';
  const first = await handle(reqEvent, store, secret, true, async () => { throw new Error('should not query DNS'); });
  const firstBody = JSON.parse(first.body);
  assert.equal(first.statusCode, 200);
  assert.equal(firstBody.cache.hit, true);
  assert.ok(firstBody.cache.refresh_after_seconds > 0);
  assert.ok(!consumed.some(k => k.startsWith('hour:')));

  cached = makeObs(new Date(Date.now() - 90_000).toISOString());
  const second = await handle(reqEvent, store, secret, true, mockDns({ A: [], AAAA: [] }));
  const secondBody = JSON.parse(second.body);
  assert.equal(second.statusCode, 200);
  assert.equal(secondBody.cache.hit, false);
  assert.ok(consumed.some(k => k.startsWith('hour:')));
  assert.ok(consumed.some(k => k.startsWith('day:')));
});

test('clampCertificateDays keeps extreme unverified cert dates within cache bounds', () => {
  assert.equal(clampCertificateDays(2_900_000), 36500);
  assert.equal(clampCertificateDays(-500_000), -36500);
  assert.equal(clampCertificateDays(90), 90);
  assert.equal(typeof runtimeAllowsSecLevel0(), 'boolean');
});

test('webChecks evaluates tls13Refused on the fallback address when primary TLS fails', async () => {
  const budget = new Budget(5000, undefined, 50);
  const hybridCalls: string[] = [];
  const failProbe = (async () => { throw new Error('connect failed'); }) as unknown as typeof import('../src/checks/probe.ts').pinnedHead;
  const stubTls = async (_host: string, ip: string, _budget: Budget, mode: TlsProbeMode = 'default'): Promise<TLSInfo> => {
    if (mode === 'hybrid') hybridCalls.push(ip);
    if (ip === '93.184.216.34') throw new Error('timeout');
    if (mode === 'default' || mode === 'tls12') {
      return { protocol: 'TLSv1.2', cipher: 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256', keyExchangeGroup: 'X25519', certificateDaysRemaining: 60, certificateVerified: true };
    }
    if (mode === 'tls13') {
      const err = new Error('SSL alert number 70') as Error & { code?: string };
      err.code = 'ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION';
      throw err;
    }
    throw new Error('refused');
  };
  try {
    const checks = await webChecks('example.com', ['93.184.216.34', '93.184.216.35'], budget, '/', undefined, failProbe, stubTls);
    assert.equal(checks[2]!.evidence?.post_quantum_key_exchange, 'not_supported');
    assert.deepEqual(hybridCalls, []);
  } finally { budget.close(); }
});
