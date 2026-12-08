import assert from 'node:assert/strict'
import test from 'node:test'

import {
  algorithmChecks,
  algorithmIssueCounts,
  bestTlsNegotiation,
  pqcStatusSummary,
  protocolSupportRows,
} from './tlsPostureModel.mjs'

test('bestTlsNegotiation prefers TLSv1.3 over TLSv1.2 even when legacy field stored TLSv1.2 first', () => {
  const best = bestTlsNegotiation({
    protocol: 'TLSv1.2',
    cipher: 'ECDHE-ECDSA-AES128-GCM-SHA256',
    cipher_bits: 128,
    alpn_protocol: 'h2',
    supported_protocols: ['TLSv1.2', 'TLSv1.3'],
    protocol_attempts: [
      { protocol: 'TLSv1.2', supported: true, cipher: 'ECDHE-ECDSA-AES128-GCM-SHA256', cipher_bits: 128, alpn_protocol: 'h2' },
      { protocol: 'TLSv1.3', supported: true, cipher: 'TLS_AES_128_GCM_SHA256', cipher_bits: 128, alpn_protocol: 'h2' },
    ],
  })
  assert.equal(best.protocol, 'TLSv1.3')
  assert.equal(best.cipher, 'TLS_AES_128_GCM_SHA256')
  assert.equal(best.cipherBits, 128)
  assert.equal(best.alpn, 'h2')
})

test('pqcStatusSummary distinguishes negotiated, supported_not_preferred, draft_only, not_supported, tls13_required, and not_measured', () => {
  assert.equal(
    pqcStatusSummary({ post_quantum: { status: 'negotiated', preferred_group: 'X25519MLKEM768', pqc_groups_supported: ['X25519MLKEM768'] } }).tone,
    'good',
  )
  assert.equal(
    pqcStatusSummary({ post_quantum: { status: 'supported_not_preferred', preferred_group: 'X25519', pqc_groups_supported: ['SecP256r1MLKEM768'] } }).tone,
    'warn',
  )
  assert.match(
    pqcStatusSummary({ post_quantum: { status: 'draft_only', draft_pqc_groups_supported: ['X25519Kyber768Draft00'] } }).label,
    /Deprecated Kyber Draft/,
  )
  assert.equal(
    pqcStatusSummary({ post_quantum: { status: 'not_supported', preferred_group: 'X25519' } }).tone,
    'warn',
  )
  assert.equal(
    pqcStatusSummary({ tls_13_supported: false }).tone,
    'bad',
  )
  assert.equal(pqcStatusSummary({}).tone, 'neutral')
})

test('protocolSupportRows lists accepted and refused protocols in ascending version order', () => {
  const rows = protocolSupportRows({
    supported_protocols: ['TLSv1.2', 'TLSv1.3'],
    legacy_protocol_probes: [
      { protocol: 'SSLv3', supported: false },
      { protocol: 'TLSv1', supported: false },
      { protocol: 'TLSv1.1', supported: false },
    ],
    protocol_attempts: [
      { protocol: 'TLSv1.2', supported: true },
      { protocol: 'TLSv1.3', supported: true },
    ],
  })
  assert.deepEqual(rows.map((r) => [r.protocol, r.supported, r.legacy]), [
    ['SSLv3', false, true],
    ['TLSv1.0', false, true],
    ['TLSv1.1', false, true],
    ['TLSv1.2', true, false],
    ['TLSv1.3', true, false],
  ])
})

test('algorithmChecks flags weak protocols, broken ciphers, static RSA, CBC, weak DH, weak cert, and missing PQC', () => {
  const weakChecks = algorithmChecks({
    protocol: 'TLSv1.2',
    tls_13_supported: false,
    legacy_protocol_negotiated: true,
    supported_protocols: ['TLSv1', 'TLSv1.2'],
    weak_cipher: true,
    weak_ciphers_supported: ['RC4-SHA'],
    no_forward_secrecy_supported: true,
    no_pfs_ciphers_supported: ['AES128-GCM-SHA256'],
    cbc_cipher_supported: true,
    cbc_ciphers_supported: ['ECDHE-RSA-AES128-SHA'],
    dh_param_bits: 1024,
    weak_dh_params: true,
    certificate: { key_algo: 'RSAPublicKey', key_size: 1024, signature_hash: 'sha1', weak_public_key: true, weak_signature: true },
  })
  const counts = algorithmIssueCounts(weakChecks)
  assert.equal(counts.fail, 5) // tls13_required, legacy protocol, broken cipher, static RSA, weak cert
  assert.equal(counts.warn, 2) // cbc, 1024-bit DH

  const strongChecks = algorithmChecks({
    protocol: 'TLSv1.3',
    tls_13_supported: true,
    supported_protocols: ['TLSv1.2', 'TLSv1.3'],
    legacy_protocol_probes: [{ protocol: 'TLSv1', supported: false }],
    weak_cipher: false,
    weak_cipher_probes: [{ group: 'rc4', supported: false }],
    cipher_posture_probes: [
      { group: 'rsa_no_pfs', supported: false },
      { group: 'cbc_sha1', supported: false },
      { group: 'dhe_params', supported: false },
    ],
    post_quantum: { status: 'negotiated', preferred_group: 'X25519MLKEM768', pqc_groups_supported: ['X25519MLKEM768'] },
    certificate: { key_algo: 'ECPublicKey', key_size: 256, signature_hash: 'sha384' },
  })
  assert.deepEqual(algorithmIssueCounts(strongChecks), { fail: 0, warn: 0, total: 0 })
})
