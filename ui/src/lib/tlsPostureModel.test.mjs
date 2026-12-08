import assert from 'node:assert/strict'
import test from 'node:test'

import {
  algorithmChecks,
  algorithmIssueCounts,
  bestTlsNegotiation,
  formatAlpnLabel,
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

test('formatKeyAlgorithmLabel, formatHashLabel, and formatAlpnLabel produce human-readable names', () => {
  assert.equal(formatKeyAlgorithmLabel('ECPublicKey', 256), 'ECDSA 256-bit')
  assert.equal(formatKeyAlgorithmLabel('RSAPublicKey', 2048), 'RSA 2048-bit')
  assert.equal(formatKeyAlgorithmLabel('rsaEncryption', 4096), 'RSA 4096-bit')
  assert.equal(formatKeyAlgorithmLabel('Ed25519PublicKey', 256), 'Ed25519 256-bit')
  assert.equal(formatHashLabel('sha384'), 'SHA-384')
  assert.equal(formatHashLabel('md5'), 'MD5')
  assert.equal(formatAlpnLabel('h2'), 'HTTP/2 (h2)')
  assert.equal(formatAlpnLabel('http/1.1'), 'HTTP/1.1')
})

test('pqcStatusSummary classifies FIPS 203 negotiated, draft_only, not_supported, and tls13_required', () => {
  const ready = pqcStatusSummary({
    post_quantum: {
      status: 'negotiated',
      preferred_group: 'X25519MLKEM768',
      pqc_groups_supported: ['X25519MLKEM768'],
      standard: 'NIST FIPS 203 / RFC 10024',
    },
  })
  assert.equal(ready.tone, 'good')
  assert.match(ready.headline, /X25519MLKEM768/)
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

  const noTls13 = pqcStatusSummary({ tls_13_supported: false })
  assert.equal(noTls13.status, 'tls13_required')
  assert.equal(noTls13.tone, 'bad')
})

test('algorithmChecks sorts weak and advisory items first with plain action guidance', () => {
  const tls = {
    tls_13_supported: true,
    legacy_protocol_probes: [
      { protocol: 'SSLv3', supported: false },
      { protocol: 'TLSv1.0', supported: false },
      { protocol: 'TLSv1.1', supported: false },
    ],
    supported_protocols: ['TLSv1.2', 'TLSv1.3'],
    weak_cipher: false,
    weak_cipher_probes: [{ group: 'rc4', supported: false }],
    cipher_posture_probes: [
      { group: 'rsa_no_pfs', supported: true },
      { group: 'cbc_sha1', supported: true },
      { group: 'dhe_params', supported: true, dh_param_bits: 1024 },
    ],
    no_forward_secrecy_supported: true,
    no_pfs_ciphers_supported: ['TLS_RSA_WITH_AES_128_GCM_SHA256'],
    cbc_cipher_supported: true,
    cbc_ciphers_supported: ['TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA'],
    dh_param_bits: 1024,
    weak_dh_params: true,
    post_quantum: { status: 'not_supported', preferred_group: 'X25519' },
    certificate: {
      key_algo: 'ECPublicKey',
      key_size: 256,
      signature_hash: 'sha384',
      weak_public_key: false,
      weak_signature: false,
    },
  }

  const checks = algorithmChecks(tls)
  const counts = algorithmIssueCounts(checks)
  assert.equal(counts.fail, 1) // static RSA no PFS
  assert.equal(counts.warn, 3) // PQC not supported + CBC/SHA-1 + 1024-bit DHE
  assert.equal(counts.pass, 3) // protocols + broken ciphers + cert crypto
  assert.equal(checks[0].status, 'fail')
  assert.equal(checks[0].id, 'forward_secrecy')
  assert.ok(checks[0].action)
  assert.equal(checks[0].loggedInFindings, true)
  assert.equal(checks[checks.length - 1].status, 'pass')

  const certRow = checks.find((c) => c.id === 'cert_crypto')
  assert.ok(certRow)
  assert.match(certRow.summary, /ECDSA 256-bit/)
  assert.match(certRow.summary, /SHA-384/)

  const protos = protocolSupportRows(tls)
  assert.deepEqual(
    protos.map((p) => `${p.protocol}:${p.statusLabel}`),
    [
      'SSLv3:Refused',
      'TLSv1.0:Refused',
      'TLSv1.1:Refused',
      'TLSv1.2:Accepted',
      'TLSv1.3:Accepted (Best)',
    ],
  )
})
