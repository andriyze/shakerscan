import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Budget } from '../src/budget.ts';
import { dkimCheck } from '../src/checks/dkim.ts';
import { dnssecPublishedKeys } from '../src/checks/dnssec.ts';
import { factualResponse } from '../src/checks/factual.ts';
import { isHybridGroup, postQuantumKeyExchange, webChecks } from '../src/checks/probe.ts';
import { certificateConcerns, groupKind } from '../src/checks/transition.ts';
import type { Check } from '../src/types.ts';
import { TYPES } from '../src/wire.ts';
import { cacheAccepts, mockDns, rr } from './helpers.ts';

test('only the three named RFC 10024 hybrids support a hybrid finding', () => {
  for (const name of ['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024']) {
    assert.equal(groupKind(name), 'rfc10024_hybrid');
    assert.equal(isHybridGroup(name.toLowerCase()), true);
    assert.equal(postQuantumKeyExchange([name], true), 'negotiated');
  }
  for (const [name, kind] of Object.entries({
    X25519Kyber768Draft00: 'draft_kyber', SecP256r1Kyber768Draft00: 'draft_kyber',
    MLKEM512: 'standalone_mlkem', 'ML-KEM-768': 'standalone_mlkem', MLKEM1024: 'standalone_mlkem',
    X25519: 'transition_curve', prime256v1: 'transition_curve', 'P-384': 'classical',
    X25519MLKEM768Draft: 'unknown', NOTKYBER: 'unknown', UnknownMLKEM: 'unknown'
  })) {
    assert.equal(groupKind(name), kind);
    assert.equal(isHybridGroup(name), false);
    assert.equal(postQuantumKeyExchange([name], true, name), 'inconclusive');
  }
});

test('certificate key roles and hybrid readiness remain separate from verified trust', async () => {
  const budget = new Budget(5000, undefined, 50);
  try {
    const checks = await webChecks('example.com', ['8.8.8.8'], budget, '/', undefined, async () => ({
      status: 200, headers: new Map(), protocol: 'TLSv1.3', cipher: 'TLS_AES_256_GCM_SHA384',
      keyExchangeGroup: 'MLKEM768', certificate: {
        public_key_type: 'ec', public_key_curve: 'prime256v1', signature_algorithm: 'ED25519',
        chain: [{ public_key_curve: 'prime256v1' }, { public_key_type: 'ed25519' }, {}]
      }
    }));
    const handshake = checks.find(c => c.id === 'tls.handshake')!;
    const ciphers = checks.find(c => c.id === 'tls.ciphers')!;
    assert.equal(handshake.status, 'pass');
    assert.deepEqual(handshake.evidence?.certificate_key_review,
      ['leaf:P-256', 'issuer-signature:Ed25519', 'issuer:Ed25519', 'issuer:unknown']);
    assert.equal(ciphers.status, 'pass');
    assert.deepEqual(ciphers.evidence?.key_exchange_kinds, ['standalone_mlkem']);
    assert.equal(cacheAccepts(handshake), true);
    assert.equal(cacheAccepts(ciphers), true);
    assert.equal(cacheAccepts({ ...ciphers, evidence: { ...ciphers.evidence, key_exchange_kinds: ['rfc10024_hybrid'] } }), false);
    const output = factualResponse({ schema_version: '1', target: 'example.com', checked_at: new Date().toISOString(),
      summary: 'sample', checks: [handshake], limitations: [] }, false, 'fixture');
    assert.equal(output.observations[0]?.result?.certificate_verified, true);
    assert.deepEqual(certificateConcerns({ public_key_type: 'ec', public_key_bits: 256 }), ['leaf:unknown']);
    assert.deepEqual(certificateConcerns({ public_key_type: 'ed25519' }), ['leaf:Ed25519']);
    assert.deepEqual(certificateConcerns({ public_key_type: 'ec', public_key_curve: 'secp384r1' }), []);
    assert.deepEqual(certificateConcerns({ public_key_type: 'ml-dsa-87' }), []);
    assert.deepEqual(certificateConcerns(), ['leaf:unknown']);

    const legacyChecks = await webChecks('example.com', ['8.8.8.8'], budget, '/', undefined, async () => ({
      status: 200, headers: new Map(), protocol: 'TLSv1.3', cipher: 'TLS_AES_256_GCM_SHA384',
      keyExchangeGroup: 'X25519Kyber768Draft00', certificate: { public_key_type: 'dsa' }
    }));
    assert.equal(legacyChecks.find(c => c.id === 'tls.handshake')?.status, 'warn');
    assert.equal(legacyChecks.find(c => c.id === 'tls.ciphers')?.status, 'warn');
  } finally { budget.close(); }
});

test('published DNSSEC algorithms 13 and 15 are retained separately from local validation', async () => {
  const budget = new Budget(5000, undefined, 2);
  try {
    const check: Check = { id: 'dns.dnssec', name: 'DNSSEC', group: 'dns', status: 'pass',
      detail: 'Validated.', evidence: { local_validation: 'secure' } };
    await dnssecPublishedKeys(check, 'example.com', budget, mockDns({
      DS: [rr(TYPES.DS, [1, 2, 13, 2, ...Buffer.alloc(32)])],
      DNSKEY: [rr(TYPES.DNSKEY, [1, 1, 3, 15, ...Buffer.alloc(32)]), rr(TYPES.DNSKEY, [1, 1, 3, 14, ...Buffer.alloc(96)])]
    }));
    assert.equal(check.status, 'pass');
    assert.equal(check.evidence?.local_validation, 'secure');
    assert.deepEqual(check.evidence?.transition_algorithms, ['13', '15']);
    assert.deepEqual(check.evidence?.ds_algorithms, ['13']);
    assert.deepEqual(check.evidence?.dnskey_algorithms, ['15', '14']);
    assert.match(check.detail, /13 \(ECDSA P-256\)/);
    assert.equal(cacheAccepts(check), true);
  } finally { budget.close(); }
});

test('DKIM distinguishes the Ed25519 transition from a malformed key', async () => {
  const budget = new Budget(5000, undefined, 2);
  try {
    for (const length of [32, 31]) {
      const record = Buffer.from(`v=DKIM1; k=ed25519; p=${Buffer.alloc(length, 1).toString('base64')}`);
      const check = await dkimCheck('example.com', 'mail', budget, mockDns({
        TXT: [rr(TYPES.TXT, [record.length, ...record], 'mail._domainkey.example.com')]
      }));
      assert.equal(check.status, length === 32 ? 'pass' : 'warn');
      assert.equal(check.evidence?.transition_algorithm, length === 32 ? 'Ed25519' : undefined);
      assert.match(check.detail, length === 32 ? /migration/ : /not 32 bytes/);
      assert.equal(cacheAccepts(check), true);
    }
  } finally { budget.close(); }
});
