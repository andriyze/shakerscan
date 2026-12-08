// Pure presentation model for the Posture tab's TLS/SSL Configuration panel:
// - Resolves the highest negotiated protocol (fixing historical scans that stored TLSv1.2 first)
// - Classifies NIST FIPS 203 / RFC 10024 Post-Quantum Cryptography (PQC) hybrid key exchange
// - Builds the structured weak/deprecated algorithm check matrix and headline posture alerts.

const PROTOCOL_RANK = {
  SSLv2: 0,
  SSLv3: 1,
  TLSv1: 2,
  'TLSv1.0': 2,
  'TLSv1.1': 3,
  'TLSv1.2': 4,
  'TLSv1.3': 5,
}

export function normalizeProtocolName(raw) {
  const text = String(raw || '').trim()
  if (!text) return ''
  const lower = text.toLowerCase().replaceAll('_', '.')
  if (lower.includes('ssl') && lower.includes('2')) return 'SSLv2'
  if (lower.includes('ssl') && lower.includes('3')) return 'SSLv3'
  if (lower === 'tlsv1' || lower === 'tls.1.0' || lower === 'tlsv1.0' || lower === 'tls1.0') return 'TLSv1.0'
  if (lower.includes('1.1')) return 'TLSv1.1'
  if (lower.includes('1.2')) return 'TLSv1.2'
  if (lower.includes('1.3')) return 'TLSv1.3'
  return text
}

export function isLegacyProtocol(version) {
  const norm = normalizeProtocolName(version)
  return norm === 'SSLv2' || norm === 'SSLv3' || norm === 'TLSv1.0' || norm === 'TLSv1.1'
}

/** Highest supported protocol & cipher negotiated by the server (prefers TLSv1.3 over TLSv1.2). */
export function bestTlsNegotiation(tls) {
  if (!tls || typeof tls !== 'object') {
    return { protocol: null, cipher: null, cipherBits: null, alpn: null }
  }
  let best = {
    protocol: tls.protocol ? normalizeProtocolName(tls.protocol) : null,
    cipher: tls.cipher || null,
    cipherBits: typeof tls.cipher_bits === 'number' ? tls.cipher_bits : null,
    alpn: tls.alpn_protocol || null,
  }
  let bestRank = best.protocol ? (PROTOCOL_RANK[best.protocol] ?? -1) : -1

  for (const attempt of Array.isArray(tls.protocol_attempts) ? tls.protocol_attempts : []) {
    if (!attempt || !attempt.supported) continue
    const proto = normalizeProtocolName(attempt.negotiated_protocol || attempt.protocol)
    const rank = PROTOCOL_RANK[proto] ?? -1
    if (rank > bestRank) {
      bestRank = rank
      best = {
        protocol: proto,
        cipher: attempt.cipher || best.cipher,
        cipherBits: typeof attempt.cipher_bits === 'number' ? attempt.cipher_bits : best.cipherBits,
        alpn: attempt.alpn_protocol || best.alpn,
      }
    }
  }

  for (const raw of Array.isArray(tls.supported_protocols) ? tls.supported_protocols : []) {
    const proto = normalizeProtocolName(raw)
    const rank = PROTOCOL_RANK[proto] ?? -1
    if (rank > bestRank) {
      bestRank = rank
      best = { ...best, protocol: proto }
    }
  }

  return best
}

/** Collect every protocol version observed (accepted and explicitly refused) in version order. */
export function protocolSupportRows(tls) {
  const accepted = new Set()
  const refused = new Set()
  for (const raw of Array.isArray(tls?.supported_protocols) ? tls.supported_protocols : []) {
    const norm = normalizeProtocolName(raw)
    if (norm) accepted.add(norm)
  }
  if (tls?.sslyze?.tls_versions && typeof tls.sslyze.tls_versions === 'object') {
    for (const [ver, ok] of Object.entries(tls.sslyze.tls_versions)) {
      const norm = normalizeProtocolName(ver)
      if (!norm) continue
      if (ok) accepted.add(norm)
      else refused.add(norm)
    }
  }
  for (const source of [tls?.cipher_suites, tls?.nmap?.ciphers_by_protocol]) {
    if (source && typeof source === 'object') {
      for (const [ver, list] of Object.entries(source)) {
        if (Array.isArray(list) && list.length > 0) {
          const norm = normalizeProtocolName(ver)
          if (norm) accepted.add(norm)
        }
      }
    }
  }
  for (const probe of [
    ...(Array.isArray(tls?.legacy_protocol_probes) ? tls.legacy_protocol_probes : []),
    ...(Array.isArray(tls?.protocol_attempts) ? tls.protocol_attempts : []),
  ]) {
    if (!probe || probe.protocol === 'default_negotiation') continue
    const norm = normalizeProtocolName(probe.protocol)
    if (!norm) continue
    if (probe.supported === true) accepted.add(norm)
    else if (probe.supported === false) refused.add(norm)
  }
  const all = new Set([...accepted, ...refused])
  return [...all]
    .sort((a, b) => (PROTOCOL_RANK[a] ?? 99) - (PROTOCOL_RANK[b] ?? 99) || a.localeCompare(b))
    .map((protocol) => ({
      protocol,
      supported: accepted.has(protocol),
      legacy: isLegacyProtocol(protocol),
    }))
}

/** Classify NIST FIPS 203 / RFC 10024 Post-Quantum Cryptography hybrid key-exchange posture. */
export function pqcStatusSummary(tls) {
  const pqc = tls?.post_quantum && typeof tls.post_quantum === 'object' ? tls.post_quantum : null
  const preferredGroup = pqc?.preferred_group || tls?.key_exchange_group || null
  const supportedGroups = Array.isArray(pqc?.pqc_groups_supported) ? pqc.pqc_groups_supported : []
  const draftGroups = Array.isArray(pqc?.draft_pqc_groups_supported) ? pqc.draft_pqc_groups_supported : []
  const status = String(pqc?.status || (tls?.tls_13_supported === false ? 'tls13_required' : 'not_measured'))
  const standard = pqc?.standard || 'NIST FIPS 203 / RFC 10024'

  if (status === 'negotiated') {
    const group = preferredGroup || supportedGroups[0] || 'ML-KEM hybrid'
    return {
      status,
      tone: 'good',
      label: `PQC Hybrid Negotiated (${group})`,
      shortLabel: group,
      detail: `Negotiates ${group} (${standard}) by default, protecting TLS 1.3 sessions against harvest-now, decrypt-later threats.`,
      preferredGroup,
      supportedGroups,
      draftGroups,
      standard,
    }
  }
  if (status === 'supported_not_preferred') {
    const group = supportedGroups[0] || 'ML-KEM hybrid'
    return {
      status,
      tone: 'warn',
      label: `PQC Supported, Not Preferred`,
      shortLabel: `${preferredGroup || 'Classical'} (supports ${group})`,
      detail: `Server supports ${group} (${standard}) but prefers classical ${preferredGroup || 'ECDHE'}. Reorder server TLS 1.3 groups to prefer ${group}.`,
      preferredGroup,
      supportedGroups,
      draftGroups,
      standard,
    }
  }
  if (status === 'draft_only') {
    const draft = draftGroups[0] || preferredGroup || 'X25519Kyber768Draft00'
    return {
      status,
      tone: 'warn',
      label: 'Deprecated Kyber Draft Only',
      shortLabel: draft,
      detail: `Uses deprecated pre-FIPS draft (${draft}) instead of standardized ${standard} (X25519MLKEM768). Upgrade to OpenSSL 3.5+ / RFC 10024 ML-KEM.`,
      preferredGroup,
      supportedGroups,
      draftGroups,
      standard,
    }
  }
  if (status === 'not_supported') {
    return {
      status,
      tone: 'warn',
      label: 'Classical Only — No PQC',
      shortLabel: preferredGroup ? `${preferredGroup} (no ML-KEM)` : 'Classical only',
      detail: `Negotiates classical ${preferredGroup || 'ECDHE'} without ${standard} hybrid ML-KEM. Exposed to harvest-now, decrypt-later; accelerate migration per NIST IR 8547 and Dec 2026 industry guidance.`,
      preferredGroup,
      supportedGroups,
      draftGroups,
      standard,
    }
  }
  if (status === 'tls13_required') {
    return {
      status,
      tone: 'bad',
      label: 'TLS 1.3 Required for PQC',
      shortLabel: 'TLS 1.3 missing',
      detail: `TLS 1.3 is not enabled on this endpoint. ${standard} hybrid post-quantum key exchange requires TLS 1.3.`,
      preferredGroup: null,
      supportedGroups: [],
      draftGroups: [],
      standard,
    }
  }
  return {
    status: status === 'inconclusive' ? 'inconclusive' : 'not_measured',
    tone: 'neutral',
    label: status === 'inconclusive' ? 'PQC Probe Inconclusive' : 'PQC Not Measured',
    shortLabel: preferredGroup || 'Not measured',
    detail: status === 'inconclusive'
      ? 'The TLS 1.3 key-exchange group probe did not receive a conclusive HelloRetryRequest or alert.'
      : 'This scan did not run raw TLS 1.3 post-quantum key-exchange probes (re-scan to measure FIPS 203 ML-KEM support).',
    preferredGroup,
    supportedGroups,
    draftGroups,
    standard,
  }
}

function findProbe(probes, groupName) {
  return Array.isArray(probes) ? probes.find((row) => row && row.group === groupName) || null : null
}

/** Structured cryptographic & weak-algorithm inspection rows for the TLS/SSL tab. */
export function algorithmChecks(tls) {
  if (!tls || typeof tls !== 'object') return []
  const rows = []
  const pqc = pqcStatusSummary(tls)
  const protocols = protocolSupportRows(tls)
  const acceptedLegacy = protocols.filter((row) => row.supported && row.legacy).map((row) => row.protocol)
  const tls13Row = protocols.find((row) => row.protocol === 'TLSv1.3')
  const tls13Supported = tls.tls_13_supported === true || Boolean(tls13Row?.supported)
  const tls13Refused = tls.tls_13_supported === false || (tls13Row && !tls13Row.supported)

  // 1. Post-Quantum Key Exchange (FIPS 203 / RFC 10024)
  rows.push({
    id: 'pqc_kex',
    label: 'Post-Quantum Key Exchange (FIPS 203)',
    status: pqc.tone === 'good' ? 'pass' : pqc.tone === 'bad' ? 'fail' : pqc.tone === 'warn' ? 'warn' : 'unknown',
    summary: pqc.label,
    detail: pqc.detail,
    ciphers: pqc.supportedGroups.length ? pqc.supportedGroups : pqc.draftGroups,
  })

  // 2. Protocol Versions
  if (acceptedLegacy.length > 0 || tls.legacy_protocol_negotiated === true) {
    rows.push({
      id: 'protocols',
      label: 'Protocol Versions',
      status: 'fail',
      summary: `Legacy protocol accepted (${acceptedLegacy.join(', ') || 'pre-TLS 1.2'})`,
      detail: 'Disable SSLv3, TLSv1.0, and TLSv1.1 (RFC 8996). Enable TLSv1.2 and TLSv1.3 only.',
      ciphers: acceptedLegacy,
    })
  } else if (tls13Refused) {
    rows.push({
      id: 'protocols',
      label: 'Protocol Versions',
      status: 'warn',
      summary: 'TLSv1.2 only (TLSv1.3 not supported)',
      detail: 'Legacy protocols were refused, but TLS 1.3 is missing and required for RFC 10024 post-quantum hybrid key exchange.',
      ciphers: [],
    })
  } else if (tls13Supported) {
    rows.push({
      id: 'protocols',
      label: 'Protocol Versions',
      status: 'pass',
      summary: 'Modern protocols only (TLSv1.3 enabled)',
      detail: Array.isArray(tls.legacy_protocol_probes) && tls.legacy_protocol_probes.length > 0
        ? 'SSLv3, TLSv1.0, and TLSv1.1 were explicitly probed and refused.'
        : 'TLSv1.3 negotiated cleanly.',
      ciphers: [],
    })
  }

  // 3. Broken / Legacy Ciphers (RC4, DES/3DES, NULL, EXPORT, Anonymous)
  const weakSuites = Array.isArray(tls.weak_ciphers_supported) ? tls.weak_ciphers_supported : []
  const weakProbes = Array.isArray(tls.weak_cipher_probes) ? tls.weak_cipher_probes : []
  if (tls.weak_cipher === true || weakSuites.length > 0) {
    rows.push({
      id: 'broken_ciphers',
      label: 'Broken / Legacy Ciphers (RC4, 3DES, NULL, EXPORT)',
      status: 'fail',
      summary: weakSuites.length > 0
        ? `Accepted: ${weakSuites.slice(0, 3).join(', ')}${weakSuites.length > 3 ? ` +${weakSuites.length - 3}` : ''}`
        : 'Weak cipher negotiated',
      detail: 'Remove RC4, DES/3DES, NULL, EXPORT, and anonymous suites immediately (CWE-327).',
      ciphers: weakSuites,
    })
  } else if (weakProbes.length > 0 || tls.weak_cipher === false) {
    rows.push({
      id: 'broken_ciphers',
      label: 'Broken / Legacy Ciphers (RC4, 3DES, NULL, EXPORT)',
      status: 'pass',
      summary: 'Refused (no RC4, DES/3DES, NULL, EXPORT, or anonymous suites)',
      detail: weakProbes.length > 0 ? 'All broken cipher groups were probed and rejected.' : undefined,
      ciphers: [],
    })
  }

  // 4. Forward Secrecy (Static RSA key exchange)
  const postureProbes = Array.isArray(tls.cipher_posture_probes) ? tls.cipher_posture_probes : []
  const rsaProbe = findProbe(postureProbes, 'rsa_no_pfs')
  const noPfsSuites = Array.isArray(tls.no_pfs_ciphers_supported) ? tls.no_pfs_ciphers_supported : []
  if (tls.no_forward_secrecy_supported === true || noPfsSuites.length > 0) {
    rows.push({
      id: 'forward_secrecy',
      label: 'Perfect Forward Secrecy (Static RSA)',
      status: 'fail',
      summary: `Static RSA accepted (${noPfsSuites[0] || 'no PFS'})`,
      detail: 'Without forward secrecy, future compromise or cryptanalysis of the RSA private key decrypts all recorded past traffic.',
      ciphers: noPfsSuites,
    })
  } else if (rsaProbe) {
    rows.push({
      id: 'forward_secrecy',
      label: 'Perfect Forward Secrecy (Static RSA)',
      status: 'pass',
      summary: 'Enforced (static RSA suites refused)',
      detail: 'All accepted suites use ephemeral key exchange.',
      ciphers: [],
    })
  }

  // 5. AEAD vs Deprecated CBC / SHA-1 MAC Suites
  const cbcProbe = findProbe(postureProbes, 'cbc_sha1')
  const cbcSuites = Array.isArray(tls.cbc_ciphers_supported) ? tls.cbc_ciphers_supported : []
  if (tls.cbc_cipher_supported === true || cbcSuites.length > 0) {
    rows.push({
      id: 'cbc_sha1',
      label: 'AEAD vs Deprecated CBC / SHA-1 Ciphers',
      status: 'warn',
      summary: `CBC/SHA-1 accepted (${cbcSuites[0] || 'CBC suite'})`,
      detail: 'Prefer AEAD-only suites (AES-GCM, ChaCha20-Poly1305) to eliminate CBC padding-oracle exposure and SHA-1 MACs.',
      ciphers: cbcSuites,
    })
  } else if (cbcProbe) {
    rows.push({
      id: 'cbc_sha1',
      label: 'AEAD vs Deprecated CBC / SHA-1 Ciphers',
      status: 'pass',
      summary: 'AEAD-only (CBC & SHA-1 suites refused)',
      detail: undefined,
      ciphers: [],
    })
  }

  // 6. Ephemeral DH Parameters (Logjam)
  const dheProbe = findProbe(postureProbes, 'dhe_params')
  const dhBits = typeof tls.dh_param_bits === 'number' ? tls.dh_param_bits : null
  if (tls.weak_dh_params === true || (dhBits !== null && dhBits < 2048)) {
    rows.push({
      id: 'dh_params',
      label: 'Diffie-Hellman Parameters (Logjam)',
      status: dhBits !== null && dhBits < 1024 ? 'fail' : 'warn',
      summary: `Weak DHE group (${dhBits ? `${dhBits}-bit` : '<2048-bit'})`,
      detail: 'Use ECDHE-only suites or RFC 7919 2048-bit+ DH parameters.',
      ciphers: [],
    })
  } else if (dheProbe) {
    rows.push({
      id: 'dh_params',
      label: 'Diffie-Hellman Parameters (Logjam)',
      status: 'pass',
      summary: dheProbe.supported
        ? (dhBits ? `Strong DHE (${dhBits}-bit)` : 'DHE accepted (size not exposed)')
        : 'ECDHE-only (DHE refused)',
      detail: undefined,
      ciphers: [],
    })
  }

  // 7. Certificate Key & Signature Algorithm
  const cert = tls.certificate && typeof tls.certificate === 'object' ? tls.certificate : null
  if (cert) {
    const weakSig = cert.weak_signature === true
    const weakKey = cert.weak_public_key === true
    const keyDesc = [
      cert.key_algo ? String(cert.key_algo).replace('PublicKey', '').replace('Encryption', '') : '',
      cert.key_size ? `${cert.key_size}-bit` : '',
    ].filter(Boolean).join(' ')
    const sigDesc = cert.signature_hash ? String(cert.signature_hash).toUpperCase() : (cert.sig_algo || '')
    if (weakSig || weakKey) {
      rows.push({
        id: 'cert_crypto',
        label: 'Certificate Key & Signature',
        status: 'fail',
        summary: [weakKey ? `Weak key (${keyDesc || 'small'})` : '', weakSig ? `Weak signature (${sigDesc || 'MD5/SHA-1'})` : ''].filter(Boolean).join(' · '),
        detail: 'Reissue with RSA 2048+ or ECDSA P-256+ and SHA-256 or stronger signature.',
        ciphers: [],
      })
    } else if (keyDesc || sigDesc) {
      rows.push({
        id: 'cert_crypto',
        label: 'Certificate Key & Signature',
        status: 'pass',
        summary: [keyDesc, sigDesc].filter(Boolean).join(' · '),
        detail: 'Strong classical certificate (public CA transition to NIST FIPS 204 ML-DSA certificates is tracked separately from key exchange).',
        ciphers: [],
      })
    }
  }

  return rows
}

/** Count active cryptographic issues (fail = high/medium weakness, warn = deprecated/PQC gap). */
export function algorithmIssueCounts(checks) {
  let fail = 0
  let warn = 0
  for (const row of checks || []) {
    if (row.status === 'fail') fail += 1
    else if (row.status === 'warn') warn += 1
  }
  return { fail, warn, total: fail + warn }
}
