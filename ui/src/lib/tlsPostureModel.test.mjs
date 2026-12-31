import assert from 'node:assert/strict'
import test from 'node:test'

import {
  algorithmChecks,
  algorithmIssueCounts,
  bestTlsNegotiation,
  formatAlpnLabel,
  formatDaysRemaining,
  formatHashLabel,
  formatKeyAlgorithmLabel,
  pqcStatusSummary,
  protocolSupportRows,
} from './tlsPostureModel.mjs'

test('bestTlsNegotiation prefers TLSv1.3 even when historical tls.protocol recorded TLSv1.2', () => {
  const tls = {
    protocol: 'TLSv1.2',
    cipher: 'ECDHE-ECDSA-AES128-GCM-SHA256',
    cipher_bits: 128,
    alpn_protocol: 'h2',
    supported_protocols: ['TLSv1.2', 'TLSv1.3'],
    protocol_attempts: [
      { protocol: 'TLSv1.2', supported: true, cipher: 'ECDHE-ECDSA-AES128-GCM-SHA256', cipher_bits: 128, alpn_protocol: 'h2' },
      { protocol: 'TLSv1.3', supported: true, cipher: 'TLS_AES_128_GCM_SHA256', cipher_bits: 128, alpn_protocol: 'h2' },
    ],
  }
  const best = bestTlsNegotiation(tls)
  assert.equal(best.protocol, 'TLSv1.3')
  assert.equal(best.cipher, 'TLS_AES_128_GCM_SHA256')
  assert.equal(best.cipherBits, 128)
  assert.equal(best.alpn, 'h2')
})

test('formatters produce human-readable key, hash, ALPN, and negative days remaining labels', () => {
  assert.equal(formatKeyAlgorithmLabel('ECPublicKey', 256), 'ECDSA 256-bit')
  assert.equal(formatKeyAlgorithmLabel('RSAPublicKey', 2048), 'RSA 2048-bit')
  assert.equal(formatKeyAlgorithmLabel('rsaEncryption', 4096), 'RSA 4096-bit')
  assert.equal(formatKeyAlgorithmLabel('Ed25519PublicKey', 256), 'Ed25519 256-bit')
  assert.equal(formatHashLabel('sha384'), 'SHA-384')
  assert.equal(formatHashLabel('md5'), 'MD5')
  assert.equal(formatAlpnLabel('h2'), 'HTTP/2 (h2)')
  assert.equal(formatAlpnLabel('http/1.1'), 'HTTP/1.1')
  assert.equal(formatDaysRemaining(-4258), 'Expired 4,258 days ago')
  assert.equal(formatDaysRemaining(-1), 'Expired 1 day ago')
  assert.equal(formatDaysRemaining(0), 'Expires today')
  assert.equal(formatDaysRemaining(45), '45 days')
})

test('pqcStatusSummary classifies FIPS 203 negotiated, draft_only, not_supported, and tls13_required as advisory', () => {
  const ready = pqcStatusSummary({
    post_quantum: {
      status: 'negotiated',
      preferred_group: 'X25519MLKEM768',
      pqc_groups_supported: ['X25519MLKEM768'],
      standard: 'NIST FIPS 203 / RFC 10024',
    },
  })
  assert.equal(ready.tone, 'good')
  assert.equal(ready.headline, 'Ready')
  assert.equal(ready.groupTag, 'X25519MLKEM768')
  assert.equal(ready.action, null)

  const draft = pqcStatusSummary({
    post_quantum: {
      status: 'draft_only',
      preferred_group: 'X25519Kyber768Draft00',
      draft_pqc_groups_supported: ['X25519Kyber768Draft00'],
    },
  })
  assert.equal(draft.tone, 'warn')
  assert.match(draft.headline, /Draft/i)
  assert.ok(draft.action)

  const classical = pqcStatusSummary({
    key_exchange_group: 'X25519',
    post_quantum: { status: 'not_supported', preferred_group: 'X25519' },
  })
  assert.equal(classical.tone, 'warn')
  assert.equal(classical.headline, 'Not Quantum-Safe')
  assert.match(classical.cardSubtext, /X25519/)
  assert.ok(classical.action)

  // Missing TLS 1.3 is an advisory for PQC (not a "weak algorithm" outranking real TLS flaws).
  const noTls13 = pqcStatusSummary({ tls_13_supported: false })
  assert.equal(noTls13.status, 'tls13_required')
  assert.equal(noTls13.tone, 'warn')
})

test('algorithmChecks includes Certificate Validity & Trust, sorts weak first, and never treats no_answer as ECDHE-only', () => {
  const tls = {
    protocol: 'TLSv1.2',
    cipher: 'DHE-RSA-AES128-SHA',
    tls_13_supported: false,
    legacy_protocol_probes: [
      { protocol: 'SSLv3', supported: false, result: 'refused' },
      { protocol: 'TLSv1', supported: true, result: 'accepted', dh_param_bits: 1024 },
      { protocol: 'TLSv1.1', supported: false, result: 'no_answer' },
    ],
    supported_protocols: ['TLSv1'],
    protocol_attempts: [
      { protocol: 'TLSv1.2', supported: false, error_type: 'SSLError' },
      { protocol: 'TLSv1.3', supported: false, error_type: 'TimeoutError' },
    ],
    weak_cipher: false,
    weak_cipher_probes: [{ group: 'rc4', supported: false, result: 'refused' }],
    cipher_posture_probes: [
      { group: 'rsa_no_pfs', supported: false, result: 'refused' },
      { group: 'cbc_sha1', supported: true, result: 'accepted', cipher: 'DHE-RSA-AES128-SHA', dh_param_bits: 1024, negotiated_protocol: 'TLSv1.2' },
      { group: 'dhe_params', supported: false, result: 'no_answer' },
    ],
    no_forward_secrecy_supported: false,
    cbc_cipher_supported: true,
    cbc_ciphers_supported: ['DHE-RSA-AES128-SHA'],
    dh_param_bits: null,
    weak_dh_params: false,
    post_quantum: { status: 'tls13_required' },
    certificate: {
      expired: true,
      days_remaining: -4258,
      trust: 'untrusted',
      hostname_matches: true,
      key_algo: 'RSAPublicKey',
      key_size: 2048,
      signature_hash: 'sha256',
      weak_public_key: false,
      weak_signature: false,
    },
  }

  const checks = algorithmChecks(tls)
  const counts = algorithmIssueCounts(checks)
  assert.equal(counts.fail, 2) // cert_validity + legacy TLSv1.0
  assert.equal(counts.warn, 3) // CBC/SHA-1 + 1024-bit DHE + PQC tls13_required
  assert.equal(checks[0].id, 'cert_validity')
  assert.equal(checks[0].status, 'fail')
  assert.match(checks[0].summary, /Expired 4,258 days ago/)
  assert.match(checks[0].summary, /not trusted/)

  // Even when dhe_params probe had no_answer, 1024-bit DH observed on cbc_sha1/TLSv1 is flagged!
  const dhRow = checks.find((c) => c.id === 'dh_params')
  assert.ok(dhRow)
  assert.equal(dhRow.status, 'warn')
  assert.match(dhRow.summary, /1024-bit/)

  // Protocol Support never contradicts tls.protocol ('TLSv1.2' is Accepted, not Refused!)
  const protos = protocolSupportRows(tls)
  const tls12Row = protos.find((p) => p.protocol === 'TLSv1.2')
  assert.ok(tls12Row)
  assert.equal(tls12Row.supported, true)
  assert.equal(tls12Row.statusLabel, 'Accepted')
})

test('algorithmChecks marks no_answer posture probes inconclusive instead of falsely passing', () => {
  const tls = {
    protocol: 'TLSv1.2',
    cipher: 'DHE-RSA-AES128-SHA',
    tls_13_supported: false,
    supported_protocols: ['TLSv1.2'],
    cipher_posture_probes: [
      { group: 'rsa_no_pfs', supported: false, result: 'no_answer' },
      { group: 'cbc_sha1', supported: false, result: 'no_answer' },
      { group: 'dhe_params', supported: false, result: 'no_answer' },
    ],
  }
  const checks = algorithmChecks(tls)
  assert.equal(checks.find((c) => c.id === 'forward_secrecy')?.status, 'unknown')
  assert.equal(checks.find((c) => c.id === 'cbc_sha1')?.status, 'unknown')
  const dh = checks.find((c) => c.id === 'dh_params')
  assert.equal(dh?.status, 'unknown')
  assert.match(dh?.summary || '', /not measured/i)
})

test('a preferred group is proposal evidence only and a draft cannot turn green', () => {
  const summary = preferred_group => pqcStatusSummary({ post_quantum: {status: 'negotiated', preferred_group} })
  assert.match(summary('MLKEM768').cardSubtext, /standalone/)
  assert.doesNotMatch(summary('X25519MLKEM768').cardSubtext, /default/i)
  assert.notEqual(summary('X25519Kyber768Draft00').tone, 'good')
  assert.notEqual(summary(null).tone, 'good')
  assert.equal(formatKeyAlgorithmLabel('MLDSAPublicKey'), 'ML-DSA')
  assert.equal(formatKeyAlgorithmLabel('SLHDSAPublicKey'), 'SLH-DSA')
})

test('missing or deprecated signing identity cannot pass based on a digest or a hybrid offer', () => {
  const key = certificate => algorithmChecks({
    certificate, post_quantum: {status: 'negotiated', preferred_group: 'X25519MLKEM768'},
  }).find(row => row.id === 'cert_crypto')
  assert.equal(key({signature_hash: 'sha256'}).status, 'unknown')
  assert.equal(key({key_algo: 'ECPublicKey', key_size: 256, signature_hash: 'sha384'}).status, 'unknown')
  assert.equal(key({key_algo: 'Ed25519PublicKey'}).status, 'warn')
  assert.equal(key({public_key_curve: 'secp256r1', signature_hash: 'sha256'}).status, 'warn')
})

test('migration rows retain a secondary endpoint and public CA deadline', () => {
  const checks = algorithmChecks({
    transition_endpoints: [{}, {origin: 'https://edge.example', crypto_transition: {entries: [
      {role: 'ca', status: 'deprecated', algorithm: 'P-256', public_ca_review_by: '2027-03-15'},
    ]}}],
  })
  const check = checks.find(row => row.id === 'transition_1')
  assert.match(check.detail, /2027-03-15/)
  assert.match(check.summary, /edge.example/)
})

test('a migration deadline keeps its advisory grade and the alternate leaf stays visible', () => {
  const primary = {role: 'leaf', algorithm: 'P-256', status: 'disallowed', disallow_on: '2028-01-01'}
  const alternate = {role: 'leaf', algorithm: 'Ed25519', status: 'disallowed', protocol: 'TLSv1.2'}
  const checks = algorithmChecks({
    certificate: {key_algo: 'ECPublicKey', public_key_curve: 'secp256r1', signature_hash: 'sha384', sha256: 'a'.repeat(64)},
    crypto_transition: {entries: [primary, alternate]},
    transition_endpoints: [
      {status: 'failed'},
      {certificate_sha256: 'a'.repeat(64), crypto_transition: {entries: [primary, alternate]}},
    ],
  })
  assert.equal(checks.find(c => c.id === 'cert_crypto').status, 'warn')
  const other = checks.find(c => c.id === 'transition_1')
  assert.equal(other.status, 'warn')
  assert.match(other.summary, /Ed25519/)
  assert.doesNotMatch(other.summary, /P-256/)
  for (const algorithm of ['DSA', 'dh_2048_224']) {
    const entries = [{role: 'signature', algorithm, status: 'disallowed'}]
    const rows = algorithmChecks({crypto_transition: {entries}})
    assert.equal(rows.find(c => c.id === 'transition_0').status, 'fail')
  }
})
