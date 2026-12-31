// Pure presentation model for the Posture tab's TLS/SSL Configuration panel:
// - Resolves the highest negotiated protocol (fixing historical scans that stored TLSv1.2 first)
// - Classifies NIST FIPS 203 / RFC 10024 Post-Quantum Cryptography (PQC) hybrid key exchange
// - Formats raw cryptographic names and expiration counts into plain, self-explanatory copy
// - Builds an action-first weak/deprecated algorithm check matrix with risk & remediation guidance.

const PROTOCOL_RANK = {
  SSLv2: 0,
  SSLv3: 1,
  TLSv1: 2,
  'TLSv1.0': 2,
  'TLSv1.1': 3,
  'TLSv1.2': 4,
  'TLSv1.3': 5,
}

// A migration deadline affects policy enforcement. The weak-algorithm
// indicator is reserved for legacy algorithms and actual weak keys.
const legacyDisallowed = new Set(['DSA', 'dh_1024_160', 'dh_2048_224', 'dh_2048_256'])
const isLegacyFailure = entry => entry?.status === 'disallowed' && legacyDisallowed.has(entry.algorithm)

const CHECK_STATUS_ORDER = {
  fail: 0,
  warn: 1,
  pass: 2,
  unknown: 3,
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

/** Turn raw OpenSSL / Python cryptography key names (e.g. ECPublicKey) into readable labels. */
export function formatKeyAlgorithmLabel(keyAlgo, keySize) {
  const raw = String(keyAlgo || '').trim()
  const lower = raw.toLowerCase()
  let label = raw
  if (/ml-?dsa/.test(lower)) label = 'ML-DSA'
  else if (/slh-?dsa/.test(lower)) label = 'SLH-DSA'
  else if (lower.includes('ed25519')) label = 'Ed25519'
  else if (lower.includes('ed448')) label = 'Ed448'
  else if (lower.includes('ecdsa') || lower.includes('elliptic') || lower.startsWith('ecpublic') || lower === 'ec') label = 'ECDSA'
  else if (lower.includes('rsa')) label = 'RSA'
  else if (lower.includes('dsa')) label = 'DSA'
  else label = raw.replace(/PublicKey$/i, '').replace(/Encryption$/i, '').trim()

  const bits = typeof keySize === 'number' && keySize > 0 ? `${keySize}-bit` : ''
  return [label, bits].filter(Boolean).join(' ') || '—'
}

/** Turn raw hash names (sha384, sha256) into readable labels (SHA-384, SHA-256). */
export function formatHashLabel(raw) {
  const text = String(raw || '').trim()
  if (!text) return ''
  const match = text.match(/^sha[-_]?(\d+)$/i)
  if (match) return `SHA-${match[1]}`
  if (/^md5$/i.test(text)) return 'MD5'
  return text.toUpperCase()
}

/** Human-readable ALPN protocol label (e.g. h2 -> HTTP/2 (h2)). */
export function formatAlpnLabel(alpn) {
  const raw = String(alpn || '').trim()
  if (!raw) return ''
  const lower = raw.toLowerCase()
  if (lower === 'h2') return 'HTTP/2 (h2)'
  if (lower === 'h3') return 'HTTP/3 (h3)'
  if (lower === 'http/1.1') return 'HTTP/1.1'
  return raw
}

/** Format certificate days remaining cleanly, avoiding raw negative numbers like "-4258 days". */
export function formatDaysRemaining(daysRemaining) {
  if (typeof daysRemaining !== 'number' || Number.isNaN(daysRemaining)) return '—'
  if (daysRemaining < 0) {
    const abs = Math.abs(Math.trunc(daysRemaining))
    return `Expired ${abs.toLocaleString('en-US')} day${abs === 1 ? '' : 's'} ago`
  }
  if (daysRemaining === 0) return 'Expires today'
  const whole = Math.trunc(daysRemaining)
  return `${whole.toLocaleString('en-US')} day${whole === 1 ? '' : 's'}`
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
  if (tls?.protocol) {
    const norm = normalizeProtocolName(tls.protocol)
    if (norm) accepted.add(norm)
  }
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
    const norm = normalizeProtocolName(probe.negotiated_protocol || probe.protocol)
    if (!norm) continue
    if (probe.supported === true) accepted.add(norm)
    else if (probe.supported === false) refused.add(norm)
  }
  for (const probe of Array.isArray(tls?.cipher_posture_probes) ? tls.cipher_posture_probes : []) {
    if (probe?.supported === true && probe.negotiated_protocol) {
      const norm = normalizeProtocolName(probe.negotiated_protocol)
      if (norm) accepted.add(norm)
    }
  }
  const all = new Set([...accepted, ...refused])
  return [...all]
    .sort((a, b) => (PROTOCOL_RANK[a] ?? 99) - (PROTOCOL_RANK[b] ?? 99) || a.localeCompare(b))
    .map((protocol) => {
      const supported = accepted.has(protocol)
      const legacy = isLegacyProtocol(protocol)
      let statusLabel = supported ? 'Accepted' : 'Refused'
      if (legacy && supported) statusLabel = 'Accepted (Weak)'
      else if (legacy && !supported) statusLabel = 'Refused'
      else if (protocol === 'TLSv1.3' && supported) statusLabel = 'Accepted (Best)'
      else if (protocol === 'TLSv1.3' && !supported) statusLabel = 'Not Supported'
      return {
        protocol,
        supported,
        legacy,
        statusLabel,
      }
    })
}

/** Classify NIST FIPS 203 / RFC 10024 Post-Quantum Cryptography hybrid key-exchange posture. */
export function pqcStatusSummary(tls) {
  const pqc = tls?.post_quantum && typeof tls.post_quantum === 'object' ? tls.post_quantum : null
  const preferredGroup = pqc?.preferred_group || tls?.key_exchange_group || null
  const supportedGroups = Array.isArray(pqc?.pqc_groups_supported) ? pqc.pqc_groups_supported : []
  const draftGroups = Array.isArray(pqc?.draft_pqc_groups_supported) ? pqc.draft_pqc_groups_supported : []
  const selected = preferredGroup || supportedGroups[0]
  const hybrid = ['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024'].includes(selected)
  const standalone = /^MLKEM(512|768|1024)$/.test(selected)
  const status = pqc?.status === 'negotiated' && !hybrid && !standalone
    ? 'inconclusive' : String(pqc?.status || (tls?.tls_13_supported === false ? 'tls13_required' : 'not_measured'))
  const standard = pqc?.standard || 'NIST FIPS 203 / RFC 10024'

  if (status === 'negotiated') {
    const group = preferredGroup || supportedGroups[0] || 'ML-KEM hybrid'
    return {
      status,
      tone: 'good',
      label: `${hybrid ? "Hybrid" : "Standalone"} selected (${group})`,
      headline: 'Ready',
      groupTag: group,
      shortLabel: group,
      cardSubtext: `Probe selected ${hybrid ? 'hybrid' : 'standalone'} ${group}.`,
      detail: 'The server selected this group in a test offer. See completed handshakes and certificate authentication separately.',
      action: null,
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
      label: 'Quantum-Safe Supported, Not Default',
      headline: 'Supported, Not Default',
      groupTag: group,
      shortLabel: `${preferredGroup || 'Classical'} (supports ${group})`,
      cardSubtext: `Supports ${group}. Initial probe selected ${preferredGroup || 'ECDHE'}.`,
      detail: `Server supports ${group} (${standard}) on a separate offer. The initial probe selected ${preferredGroup || 'ECDHE'}.`,
      action: `Move ${group} ahead of classical groups in your TLS 1.3 key-exchange order (e.g., ssl_ecdh_curve / Groups).`,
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
      label: 'Outdated Kyber Draft Only',
      headline: 'Outdated Draft Only',
      groupTag: draft,
      shortLabel: draft,
      cardSubtext: `Uses deprecated ${draft}; modern browsers expect FIPS 203 ML-KEM.`,
      detail: `Server only accepts pre-standard draft ${draft} and does not accept finalized ${standard} (X25519MLKEM768). Modern clients have deprecated Kyber drafts.`,
      action: 'Upgrade TLS stack to OpenSSL 3.5+ / BoringSSL / Go 1.24+ and enable X25519MLKEM768.',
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
      label: 'Not Quantum-Safe (Classical Only)',
      headline: 'Not Quantum-Safe',
      groupTag: preferredGroup || 'Classical only',
      shortLabel: preferredGroup ? `${preferredGroup} (no ML-KEM)` : 'Classical only',
      cardSubtext: `Classical ${preferredGroup || 'ECDHE'} only — no NIST FIPS 203 ML-KEM.`,
      detail: `Server uses classical ${preferredGroup || 'ECDHE'} key exchange only. Recorded traffic can be stored today and decrypted once quantum computers mature ("harvest now, decrypt later").`,
      action: 'Enable X25519MLKEM768 in TLS 1.3 (OpenSSL 3.5+, nginx 1.27.5+, Cloudflare, or Go 1.24+) per NIST IR 8547 and Dec 2026 industry guidance.',
      preferredGroup,
      supportedGroups,
      draftGroups,
      standard,
    }
  }
  if (status === 'tls13_required') {
    return {
      status,
      tone: 'warn',
      label: 'Needs TLS 1.3 First',
      headline: 'Needs TLS 1.3 First',
      groupTag: null,
      shortLabel: 'TLS 1.3 missing',
      cardSubtext: 'Post-quantum hybrid key exchange requires TLS 1.3.',
      detail: `TLS 1.3 is disabled on this endpoint. ${standard} hybrid post-quantum key exchange cannot be negotiated over TLS 1.2.`,
      action: 'Enable TLS 1.3 on your server or load balancer first, then enable X25519MLKEM768.',
      preferredGroup: null,
      supportedGroups: [],
      draftGroups: [],
      standard,
    }
  }
  return {
    status: status === 'inconclusive' ? 'inconclusive' : 'not_measured',
    tone: 'neutral',
    label: status === 'inconclusive' ? 'Quantum-Safe Probe Inconclusive' : 'Quantum-Safe Not Measured',
    headline: status === 'inconclusive' ? 'Probe Inconclusive' : 'Not Measured Yet',
    groupTag: preferredGroup || null,
    shortLabel: preferredGroup || 'Not measured',
    cardSubtext: status === 'inconclusive'
      ? 'Server did not return a clear TLS 1.3 group selection.'
      : 'Run a new scan to test NIST FIPS 203 ML-KEM readiness.',
    detail: status === 'inconclusive'
      ? 'The TLS 1.3 key-exchange probe did not receive a conclusive HelloRetryRequest or alert from the server.'
      : 'This scan predates raw TLS 1.3 post-quantum key-exchange probing. Re-scan this target to measure FIPS 203 ML-KEM support.',
    action: null,
    preferredGroup,
    supportedGroups,
    draftGroups,
    standard,
  }
}

function findProbe(probes, groupName) {
  return Array.isArray(probes) ? probes.find((row) => row && row.group === groupName) || null : null
}

function isConclusiveRefusal(probe) {
  return Boolean(probe && probe.supported === false && probe.result !== 'no_answer')
}

/** Structured, self-explanatory cryptographic & weak-algorithm inspection rows (issues first). */
export function algorithmChecks(tls) {
  if (!tls || typeof tls !== 'object') return []
  const rows = []
  const pqc = pqcStatusSummary(tls)
  const protocols = protocolSupportRows(tls)
  const acceptedLegacy = protocols.filter((row) => row.supported && row.legacy).map((row) => row.protocol)
  const tls12Accepted = protocols.some((row) => row.protocol === 'TLSv1.2' && row.supported)
  const tls13Row = protocols.find((row) => row.protocol === 'TLSv1.3')
  const tls13Supported = tls.tls_13_supported === true || Boolean(tls13Row?.supported)
  const tls13Refused = tls.tls_13_supported === false || (tls13Row && !tls13Row.supported)
  const cert = tls.certificate && typeof tls.certificate === 'object' ? tls.certificate : null

  // 1. Certificate Validity & Trust (Expiration, Chain Trust, Hostname Match, Self-Signed)
  if (cert) {
    const expired = cert.expired === true || (typeof cert.days_remaining === 'number' && cert.days_remaining < 0)
    const notYetValid = cert.not_yet_valid === true
    const hostnameMismatch = cert.hostname_matches === false
    const selfSigned = cert.self_signed === true
    const untrusted = cert.trust === 'untrusted'
    const expiringSoon = !expired && typeof cert.days_remaining === 'number' && cert.days_remaining < 30

    const certProblems = []
    if (expired) certProblems.push(formatDaysRemaining(cert.days_remaining))
    if (notYetValid) certProblems.push('Certificate is not yet valid')
    if (hostnameMismatch) certProblems.push('Hostname does not match certificate SANs')
    if (selfSigned) certProblems.push('Self-signed certificate')
    else if (untrusted) certProblems.push('Certificate chain is not trusted')

    if (certProblems.length > 0) {
      rows.push({
        id: 'cert_validity',
        label: 'Certificate Validity & Trust',
        standard: 'X.509',
        status: 'fail',
        summary: certProblems.join(' · '),
        detail: 'Browsers and TLS clients reject expired, mismatched, self-signed, or untrusted certificates, exposing users to warning fatigue and man-in-the-middle attacks.',
        action: expired
          ? 'Renew and install a valid publicly trusted certificate covering this hostname, including all required intermediate CA certificates.'
          : hostnameMismatch
          ? 'Install a certificate whose Subject Alternative Names (SANs) include this hostname.'
          : 'Install the full certificate chain from a publicly trusted CA (leaf + intermediates).',
        loggedInFindings: true,
        ciphers: [],
      })
    } else if (expiringSoon) {
      rows.push({
        id: 'cert_validity',
        label: 'Certificate Validity & Trust',
        standard: 'X.509',
        status: 'warn',
        summary: `Certificate expires soon (${formatDaysRemaining(cert.days_remaining)})`,
        detail: 'Certificates nearing expiration risk sudden HTTPS outages for clients and automated integrations.',
        action: 'Renew the certificate before expiry and enable automated renewal (e.g., ACME / certbot).',
        loggedInFindings: true,
        ciphers: [],
      })
    } else if (cert.trust === 'trusted' || cert.days_remaining !== undefined || cert.hostname_matches === true) {
      const trustNote = cert.trust === 'trusted'
        ? 'Trusted chain'
        : cert.trust === 'not_evaluated'
        ? 'Chain trust not evaluated on legacy-only handshake'
        : 'Valid'
      rows.push({
        id: 'cert_validity',
        label: 'Certificate Validity & Trust',
        standard: 'X.509',
        status: 'pass',
        summary: [
          trustNote,
          cert.hostname_matches === true ? 'hostname matches' : '',
          typeof cert.days_remaining === 'number' ? `${formatDaysRemaining(cert.days_remaining)} remaining` : '',
        ].filter(Boolean).join(' · '),
        detail: undefined,
        action: null,
        loggedInFindings: false,
        ciphers: [],
      })
    }
  }

  // 2. TLS Protocol Versions
  if (acceptedLegacy.length > 0 || tls.legacy_protocol_negotiated === true) {
    rows.push({
      id: 'protocols',
      label: 'TLS Protocol Versions',
      standard: 'RFC 8996',
      status: 'fail',
      summary: `Accepts deprecated protocol: ${acceptedLegacy.join(', ') || 'pre-TLS 1.2'}`,
      detail: 'SSLv3, TLSv1.0, and TLSv1.1 have known cryptographic attacks and were formally deprecated in RFC 8996.',
      action: 'Disable SSLv3, TLSv1.0, and TLSv1.1; allow TLSv1.2 and TLSv1.3 only.',
      loggedInFindings: true,
      ciphers: acceptedLegacy,
    })
  } else if (tls13Refused) {
    rows.push({
      id: 'protocols',
      label: 'TLS Protocol Versions',
      standard: 'RFC 8446',
      status: 'warn',
      summary: 'TLSv1.2 only — TLSv1.3 is not enabled',
      detail: 'Legacy protocols are safely refused, but without TLS 1.3 the endpoint cannot negotiate modern 1-RTT handshakes or post-quantum ML-KEM key exchange.',
      action: 'Enable TLSv1.3 alongside TLSv1.2 on your web server or TLS terminator.',
      loggedInFindings: true,
      ciphers: [],
    })
  } else if (tls13Supported) {
    const allowedText = tls12Accepted ? 'TLSv1.2 and TLSv1.3 accepted' : 'TLSv1.3 accepted'
    const hasLegacyProbes = Array.isArray(tls.legacy_protocol_probes) && tls.legacy_protocol_probes.length > 0
    rows.push({
      id: 'protocols',
      label: 'TLS Protocol Versions',
      standard: 'RFC 8996 · RFC 8446',
      status: 'pass',
      summary: hasLegacyProbes
        ? `${allowedText}; SSLv3, TLSv1.0, and TLSv1.1 refused`
        : allowedText,
      detail: undefined,
      action: null,
      loggedInFindings: false,
      ciphers: [],
    })
  }

  // 3. Broken & Legacy Ciphers (RC4, DES/3DES, NULL, EXPORT, Anonymous)
  const weakSuites = Array.isArray(tls.weak_ciphers_supported) ? tls.weak_ciphers_supported : []
  const weakProbes = Array.isArray(tls.weak_cipher_probes) ? tls.weak_cipher_probes : []
  if (tls.weak_cipher === true || weakSuites.length > 0) {
    rows.push({
      id: 'broken_ciphers',
      label: 'Broken & Legacy Ciphers',
      standard: 'CWE-327',
      status: 'fail',
      summary: weakSuites.length > 0
        ? `Server accepted ${weakSuites.length} broken cipher suite${weakSuites.length === 1 ? '' : 's'}`
        : 'Broken or weak cipher negotiated',
      detail: 'RC4, DES/3DES (Sweet32), NULL, EXPORT, and anonymous ciphers can be broken or decrypted by network attackers.',
      action: 'Remove all RC4, DES, 3DES, NULL, EXPORT, and aNULL suites from your TLS cipher list immediately.',
      loggedInFindings: true,
      ciphers: weakSuites,
    })
  } else if (weakProbes.length > 0 || tls.weak_cipher === false) {
    const allInconclusive = weakProbes.length > 0 && weakProbes.every((p) => p?.result === 'no_answer')
    rows.push({
      id: 'broken_ciphers',
      label: 'Broken & Legacy Ciphers',
      standard: 'CWE-327',
      status: allInconclusive ? 'unknown' : 'pass',
      summary: allInconclusive
        ? 'Broken cipher probes received no response (inconclusive)'
        : 'Refused all probed RC4, DES/3DES, NULL, EXPORT, and anonymous suites',
      detail: undefined,
      action: null,
      loggedInFindings: false,
      ciphers: [],
    })
  }

  // 4. Past-Traffic Protection (Forward Secrecy / Static RSA)
  const postureProbes = Array.isArray(tls.cipher_posture_probes) ? tls.cipher_posture_probes : []
  const rsaProbe = findProbe(postureProbes, 'rsa_no_pfs')
  const noPfsSuites = Array.isArray(tls.no_pfs_ciphers_supported) ? tls.no_pfs_ciphers_supported : []
  if (tls.no_forward_secrecy_supported === true || noPfsSuites.length > 0) {
    rows.push({
      id: 'forward_secrecy',
      label: 'Past-Traffic Protection (Forward Secrecy)',
      standard: 'CWE-326',
      status: 'fail',
      summary: `Accepts static RSA key exchange (${noPfsSuites[0] || 'no PFS'})`,
      detail: 'Without Perfect Forward Secrecy, anyone who records traffic today and later obtains or breaks the server private key can decrypt every past session.',
      action: 'Disable TLS_RSA_* (kRSA) suites so every TLS 1.2 session uses ephemeral ECDHE.',
      loggedInFindings: true,
      ciphers: noPfsSuites,
    })
  } else if (isConclusiveRefusal(rsaProbe)) {
    rows.push({
      id: 'forward_secrecy',
      label: 'Past-Traffic Protection (Forward Secrecy)',
      standard: 'CWE-326',
      status: 'pass',
      summary: 'Enforced — static RSA key exchange refused',
      detail: undefined,
      action: null,
      loggedInFindings: false,
      ciphers: [],
    })
  } else if (rsaProbe) {
    rows.push({
      id: 'forward_secrecy',
      label: 'Past-Traffic Protection (Forward Secrecy)',
      standard: 'CWE-326',
      status: 'unknown',
      summary: 'Static RSA probe received no response (inconclusive)',
      detail: undefined,
      action: null,
      loggedInFindings: false,
      ciphers: [],
    })
  }

  // 5. Modern AEAD Encryption (CBC / SHA-1)
  const cbcProbe = findProbe(postureProbes, 'cbc_sha1')
  const cbcSuites = Array.isArray(tls.cbc_ciphers_supported) ? tls.cbc_ciphers_supported : []
  if (tls.cbc_cipher_supported === true || cbcSuites.length > 0) {
    rows.push({
      id: 'cbc_sha1',
      label: 'Modern AEAD Encryption',
      standard: 'CWE-327',
      status: 'warn',
      summary: `Accepts deprecated CBC / SHA-1 suite (${cbcSuites[0] || 'CBC'})`,
      detail: 'CBC-mode suites and SHA-1 MACs carry historical padding-oracle risks (Lucky13 / GoldenDoodle) and are superseded by authenticated encryption.',
      action: 'Restrict TLS 1.2 ciphers to AEAD suites only (ECDHE with AES-GCM or ChaCha20-Poly1305).',
      loggedInFindings: true,
      ciphers: cbcSuites,
    })
  } else if (isConclusiveRefusal(cbcProbe)) {
    rows.push({
      id: 'cbc_sha1',
      label: 'Modern AEAD Encryption',
      standard: 'CWE-327',
      status: 'pass',
      summary: 'AEAD-only — deprecated CBC and SHA-1 suites refused',
      detail: undefined,
      action: null,
      loggedInFindings: false,
      ciphers: [],
    })
  } else if (cbcProbe) {
    rows.push({
      id: 'cbc_sha1',
      label: 'Modern AEAD Encryption',
      standard: 'CWE-327',
      status: 'unknown',
      summary: 'CBC / SHA-1 probe received no response (inconclusive)',
      detail: undefined,
      action: null,
      loggedInFindings: false,
      ciphers: [],
    })
  }

  // 6. Diffie-Hellman Key Strength (Logjam)
  const dheProbe = findProbe(postureProbes, 'dhe_params')
  const allObservedDh = [
    ...(typeof tls.dh_param_bits === 'number' ? [tls.dh_param_bits] : []),
    ...[
      ...postureProbes,
      ...(Array.isArray(tls.legacy_protocol_probes) ? tls.legacy_protocol_probes : []),
      ...weakProbes,
    ]
      .filter((row) => row?.supported && typeof row.dh_param_bits === 'number')
      .map((row) => row.dh_param_bits),
  ]
  const dhBits = allObservedDh.length > 0 ? Math.min(...allObservedDh) : null
  const cipherUsesDhe = Boolean(tls.cipher && /^(DHE|EDH)-/i.test(String(tls.cipher)))
  if (tls.weak_dh_params === true || (dhBits !== null && dhBits < 2048)) {
    const broken = dhBits !== null && dhBits < 1024
    rows.push({
      id: 'dh_params',
      label: 'Diffie-Hellman Key Strength',
      standard: 'RFC 7919 · CWE-326',
      status: broken ? 'fail' : 'warn',
      summary: `Negotiated weak ${dhBits ? `${dhBits}-bit` : '<2048-bit'} DHE group`,
      detail: broken
        ? 'Diffie-Hellman groups below 1024 bits are practically breakable (Logjam attack).'
        : 'Diffie-Hellman groups below 2048 bits no longer meet NIST security margins (Logjam risk).',
      action: 'Prefer ECDHE-only cipher suites or configure RFC 7919 2048-bit+ DH parameters.',
      loggedInFindings: true,
      ciphers: [],
    })
  } else if (dhBits !== null) {
    rows.push({
      id: 'dh_params',
      label: 'Diffie-Hellman Key Strength',
      standard: 'RFC 7919',
      status: tls.crypto_transition?.entries?.some(e => /^(ffdhe|modp_)/.test(e.algorithm))
        && !tls.crypto_transition.entries.some(e => /^(dh_|unidentified_dh)/.test(e.algorithm)) ? 'pass' : 'unknown',
      summary: `Finite-field DH (${dhBits}-bit). Size alone cannot identify the group.`,
      detail: undefined,
      action: null,
      loggedInFindings: false,
      ciphers: [],
    })
  } else if (cipherUsesDhe) {
    rows.push({
      id: 'dh_params',
      label: 'Diffie-Hellman Key Strength',
      standard: 'RFC 7919',
      status: 'unknown',
      summary: `DHE negotiated (${tls.cipher}), but prime bit-length was not measured`,
      detail: undefined,
      action: null,
      loggedInFindings: false,
      ciphers: [],
    })
  } else if (isConclusiveRefusal(dheProbe)) {
    rows.push({
      id: 'dh_params',
      label: 'Diffie-Hellman Key Strength',
      standard: 'RFC 7919',
      status: 'pass',
      summary: 'ECDHE-only (legacy finite-field DHE refused)',
      detail: undefined,
      action: null,
      loggedInFindings: false,
      ciphers: [],
    })
  } else if (dheProbe) {
    rows.push({
      id: 'dh_params',
      label: 'Diffie-Hellman Key Strength',
      standard: 'RFC 7919',
      status: 'unknown',
      summary: 'DHE parameter probe received no response (inconclusive)',
      detail: undefined,
      action: null,
      loggedInFindings: false,
      ciphers: [],
    })
  }

  // 7. Certificate Key & Signature Algorithm
  if (cert) {
    const weakSig = cert.weak_signature === true
    const weakKey = cert.weak_public_key === true
    const keyDesc = formatKeyAlgorithmLabel(cert.key_algo, cert.key_size)
    const hashDesc = formatHashLabel(cert.signature_hash || '')
    const hasKey = keyDesc && keyDesc !== '—'
    if (weakSig || weakKey) {
      rows.push({
        id: 'cert_crypto',
        label: 'Certificate Key & Signature',
        standard: 'X.509',
        status: 'fail',
        summary: [
          weakKey ? `Weak public key (${hasKey ? keyDesc : 'too small'})` : '',
          weakSig ? `Weak signature hash (${hashDesc || 'MD5/SHA-1'})` : '',
        ].filter(Boolean).join(' · '),
        detail: 'Small public keys (<2048-bit RSA / <224-bit ECDSA) and MD5/SHA-1 certificate signatures can be forged or factored.',
        action: 'Reissue the certificate with RSA 2048+ or ECDSA P-384 and SHA-256 or stronger.',
        loggedInFindings: true,
        ciphers: [],
      })
    } else {
      const leaf = tls.crypto_transition?.entries?.find(entry => entry.role === 'leaf')
      const oldKey = String(cert.key_algo || cert.public_key_type || '')
      const migrate = ['deprecated', 'disallowed', 'accelerate'].includes(leaf?.status)
        || /ed25519|^_?dsa/i.test(oldKey) || /^(secp256r1|prime256v1|secp224r1|secp256k1)$/i.test(cert.public_key_curve || '')
      const known = ['interim', 'pqc_signature'].includes(leaf?.status)
        || (/rsa/i.test(oldKey) && cert.key_size >= 2048)
      const signed = Boolean(hashDesc || cert.signature_algorithm || cert.sig_algo)
      const key = leaf?.algorithm && leaf.algorithm !== 'unknown' ? leaf.algorithm : hasKey ? keyDesc : 'Key unknown'
      rows.push({
        id: 'cert_crypto',
        label: 'Certificate Key & Signature',
        standard: 'X.509',
        status: isLegacyFailure(leaf) || /^_?dsa/i.test(oldKey) ? 'fail' : migrate ? 'warn' : known && signed ? 'pass' : 'unknown',
        summary: [key, hashDesc ? `${hashDesc} signature` : '', leaf?.status, leaf?.disallow_on].filter(Boolean).join(' · '),
        detail: 'Key and issuer signature are evaluated separately from TLS key exchange.',
        action: migrate ? 'Plan signing key rollover. Prefer ML-DSA where supported or P-384 as an interim option.' : null,
        loggedInFindings: false,
        ciphers: [],
      })
    }
  }

  const endpoints = Array.isArray(tls.transition_endpoints) ? tls.transition_endpoints : [tls]
  for (const [index, endpoint] of endpoints.entries()) {
    const entries = endpoint?.crypto_transition?.entries
    if (!Array.isArray(entries)) continue
    // The main certificate row covers only the selected leaf. The first
    // address may have failed and other protocol versions can use other keys.
    const coveredLeaf = cert && (endpoint === tls || (
      endpoint.certificate_sha256 && endpoint.certificate_sha256 === cert.sha256
    )) ? entries.find(e => e.role === 'leaf') : null
    const affected = entries.filter(e => e !== coveredLeaf && ['accelerate', 'deprecated', 'disallowed'].includes(e.status))
    if (!affected.length) continue
    rows.push({
      id: `transition_${index}`,
      label: 'Cryptography transition',
      standard: 'USG · NIST',
      status: affected.some(isLegacyFailure) ? 'fail' : 'warn',
      summary: [endpoint.origin, endpoint.pinned_address, ...affected.map(e => [e.protocol, e.role, e.algorithm, `(${e.status})`].filter(Boolean).join(' '))].filter(Boolean).join(' · '),
      detail: affected.map(e => e.public_ca_review_by ? `Review public CA path by ${e.public_ca_review_by}. Local trust alone is inconclusive.`
        : e.disallow_on ? `${e.algorithm} new use disallowed from ${e.disallow_on}.` : `Accelerate migration from standalone ${e.algorithm}.`).join(' '),
      action: 'Review certificate paths and prefer standardized ML-KEM hybrids for key exchange.',
      loggedInFindings: true, ciphers: [],
    })
  }

  // 8. Quantum-Safe Key Exchange (FIPS 203 / RFC 10024) — Advisory when missing/blocked so real classical flaws stay first
  const showPqcCiphers = pqc.status === 'negotiated'
    ? (pqc.supportedGroups.length > 1 ? pqc.supportedGroups : [])
    : (pqc.supportedGroups.length ? pqc.supportedGroups : pqc.draftGroups)
  rows.push({
    id: 'pqc_kex',
    label: 'Quantum-Safe Key Exchange',
    standard: 'NIST FIPS 203 · RFC 10024',
    status: pqc.tone === 'good' ? 'pass' : pqc.tone === 'bad' ? 'fail' : pqc.tone === 'warn' ? 'warn' : 'unknown',
    summary: pqc.status === 'negotiated'
      ? `Probe selected ${pqc.groupTag}`
      : pqc.status === 'not_supported'
      ? `Server selected classical ${pqc.preferredGroup || 'ECDHE'}; no ML-KEM hybrid group accepted`
      : pqc.label,
    detail: pqc.detail,
    action: pqc.action,
    loggedInFindings: pqc.status === 'not_supported' || pqc.status === 'draft_only',
    ciphers: showPqcCiphers,
  })

  return rows
    .map((row, idx) => ({ row, idx }))
    .sort((a, b) => (CHECK_STATUS_ORDER[a.row.status] ?? 9) - (CHECK_STATUS_ORDER[b.row.status] ?? 9) || a.idx - b.idx)
    .map(({ row }) => row)
}

/** Count active cryptographic issues (fail = weak crypto, warn = modernization advisory, pass = passed). */
export function algorithmIssueCounts(checks) {
  let fail = 0
  let warn = 0
  let pass = 0
  let unknown = 0
  for (const row of checks || []) {
    if (row.status === 'fail') fail += 1
    else if (row.status === 'warn') warn += 1
    else if (row.status === 'pass') pass += 1
    else unknown += 1
  }
  return { fail, warn, pass, unknown, total: fail + warn }
}
