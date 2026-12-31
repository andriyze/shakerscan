'use client'

import React, { useState } from 'react'
import { AlertTriangle, Check, CheckCircle2, Copy, HelpCircle, ShieldAlert, ShieldCheck, XCircle } from 'lucide-react'
import { gradeTextColor } from '@/components/ui'
import { copyText } from '@/lib/copyText'
import { signatureAlgorithmLabel } from '@/lib/tlsNames.mjs'
import {
  algorithmChecks,
  algorithmIssueCounts,
  bestTlsNegotiation,
  formatAlpnLabel,
  formatDaysRemaining,
  formatKeyAlgorithmLabel,
  pqcStatusSummary,
  protocolSupportRows,
  type TlsAlgorithmCheck,
} from '@/lib/tlsPostureModel.mjs'

function toneCardClasses(tone: 'good' | 'warn' | 'bad' | 'neutral'): string {
  if (tone === 'good') return 'border-emerald-500/40 bg-emerald-950/30 text-emerald-100'
  if (tone === 'bad') return 'border-red-500/40 bg-red-950/30 text-red-100'
  if (tone === 'warn') return 'border-amber-500/40 bg-amber-950/30 text-amber-100'
  return 'border-gray-700 bg-gray-900 text-gray-200'
}

function checkRowAccent(status: TlsAlgorithmCheck['status']): string {
  if (status === 'fail') return 'border-l-2 border-l-red-500 bg-red-950/15'
  if (status === 'warn') return 'border-l-2 border-l-amber-400 bg-amber-950/10'
  if (status === 'pass') return 'border-l-2 border-l-emerald-500/60'
  return 'border-l-2 border-l-gray-700'
}

function checkStatusBadge(status: TlsAlgorithmCheck['status']) {
  if (status === 'pass') {
    return (
      <span className="inline-flex items-center gap-1 rounded-sm bg-emerald-900/60 px-2 py-0.5 text-xs font-medium text-emerald-200">
        <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
        Pass
      </span>
    )
  }
  if (status === 'fail') {
    return (
      <span className="inline-flex items-center gap-1 rounded-sm bg-red-900/70 px-2 py-0.5 text-xs font-medium text-red-200">
        <XCircle className="h-3.5 w-3.5" aria-hidden="true" />
        Weak
      </span>
    )
  }
  if (status === 'warn') {
    return (
      <span className="inline-flex items-center gap-1 rounded-sm bg-amber-900/60 px-2 py-0.5 text-xs font-medium text-amber-200">
        <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
        Advisory
      </span>
    )
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-sm bg-gray-800 px-2 py-0.5 text-xs font-medium text-gray-400">
      <HelpCircle className="h-3.5 w-3.5" aria-hidden="true" />
      Not measured
    </span>
  )
}

function formatIssuerLabel(issuer: string | null | undefined): string {
  const raw = issuer || ''
  const oMatch = raw.match(/O\s*=\s*([^,]+)/i)
  const cnMatch = raw.match(/CN\s*=\s*([^,]+)/i)
  const org = oMatch ? oMatch[1].trim() : null
  const cn = cnMatch ? cnMatch[1].trim() : null
  if (org && cn && org !== cn) return `${org} (${cn})`
  if (org) return org
  if (cn) return cn
  return raw || '—'
}

export default function TlsConfigurationSection({ tls, targetUrl }: { tls: any; targetUrl?: string | null }) {
  const [copiedKey, setCopiedKey] = useState<string | null>(null)

  const handleCopy = async (key: string, value: string) => {
    const res = await copyText(value)
    if (res.ok) {
      setCopiedKey(key)
      setTimeout(() => setCopiedKey((curr) => (curr === key ? null : curr)), 1600)
    }
  }

  const hasTlsData = Boolean(
    tls && (tls.certificate || tls.protocol || tls.cipher_suites || tls.sslyze || tls.testssl || tls.nmap || tls.supported_protocols)
  )
  const isPlainHttp = !hasTlsData && typeof targetUrl === 'string' && targetUrl.trim().toLowerCase().startsWith('http://')

  if (isPlainHttp) {
    return (
      <div className="bg-gray-800/50 backdrop-blur-lg rounded-lg p-6 mb-8" data-testid="tls-plain-http-notice">
        <div className="flex flex-wrap items-start justify-between gap-3 mb-4">
          <div>
            <h2 className="text-2xl font-bold">Transport Encryption (HTTP — No TLS)</h2>
            <p className="mt-1 text-xs text-gray-400">
              This target was scanned over unencrypted <span className="font-mono text-gray-300">http://</span> without HTTPS.
            </p>
          </div>
          <span className={`inline-flex items-center gap-1.5 rounded-sm border px-2.5 py-1 text-xs font-medium ${toneCardClasses('bad')}`}>
            <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
            Unencrypted HTTP
          </span>
        </div>

        <div className="rounded-lg border border-red-500/40 bg-red-950/20 p-4 space-y-2 text-xs text-red-100">
          <p className="font-semibold text-sm text-red-200">
            No TLS/HTTPS encryption is active on {targetUrl}
          </p>
          <p className="text-gray-300 leading-relaxed">
            <span className="font-medium text-gray-200">Why it matters: </span>
            All requests, responses, session cookies, and credentials sent to a plain HTTP origin travel in cleartext and can be intercepted or modified on the network. Post-quantum key exchange (NIST FIPS 203 ML-KEM) and HSTS also require HTTPS.
          </p>
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-gray-300 leading-relaxed">
            <span>
              <span className="font-medium text-gray-200">What to do: </span>
              Provision a publicly trusted TLS certificate, enable TLS 1.2 and TLS 1.3 with <span className="font-mono text-gray-200">X25519MLKEM768</span>, redirect <span className="font-mono text-gray-200">http://</span> to <span className="font-mono text-gray-200">https://</span>, and enable HSTS.
            </span>
            <span className="rounded-sm bg-gray-800 border border-gray-700 px-1.5 py-0.5 text-[11px] text-gray-300">
              Config fix in Findings tab
            </span>
          </div>
        </div>
      </div>
    )
  }

  if (!hasTlsData) {
    return null
  }

  const best = bestTlsNegotiation(tls)
  const pqc = pqcStatusSummary(tls)
  const checks = algorithmChecks(tls)
  const counts = algorithmIssueCounts(checks)
  const protocolRows = protocolSupportRows(tls)

  const cert = tls.certificate
  const isUntrustedChain = cert?.trust === 'untrusted' || cert?.self_signed === true
  const canonicalChain: Array<any> = Array.isArray(cert?.chain_details) ? cert.chain_details : []
  const sslyzeChain: Array<any> = Array.isArray(tls.sslyze?.certificate_chain) ? tls.sslyze.certificate_chain : []

  const protocolTone: 'good' | 'warn' | 'bad' | 'neutral' =
    best.protocol === 'TLSv1.3'
      ? 'good'
      : best.protocol === 'TLSv1.2'
      ? 'warn'
      : best.protocol
      ? 'bad'
      : 'neutral'

  const cryptoTone: 'good' | 'warn' | 'bad' | 'neutral' =
    counts.fail > 0
      ? 'bad'
      : counts.warn > 0
      ? 'warn'
      : checks.length > 0 && counts.pass > 0
      ? 'good'
      : 'neutral'

  const overallPill =
    counts.fail > 0
      ? { tone: 'bad' as const, label: 'TLS Issues Found' }
      : counts.warn > 0
      ? { tone: 'warn' as const, label: 'Modernization Advised' }
      : checks.length > 0 && counts.pass > 0 && counts.unknown === 0
      ? { tone: 'good' as const, label: 'Measured Checks Passed' }
      : checks.length > 0 && counts.pass > 0
      ? { tone: 'neutral' as const, label: 'Partial Coverage' }
      : null

  const breakdownParts = [
    counts.fail > 0 ? `${counts.fail} weak` : '',
    counts.warn > 0 ? `${counts.warn} advisory` : '',
    counts.pass > 0 ? `${counts.pass} passed` : '',
    counts.unknown > 0 ? `${counts.unknown} inconclusive` : '',
  ].filter(Boolean)

  const bestConnectionNote = [
    best.protocol === 'TLSv1.3'
      ? 'Modern TLS 1.3 encryption'
      : best.protocol === 'TLSv1.2'
      ? 'TLS 1.3 not negotiated'
      : best.protocol
      ? 'Legacy protocol — upgrade required'
      : '',
    best.alpn ? formatAlpnLabel(best.alpn) : '',
  ].filter(Boolean).join(' · ')

  const hasLegacyCipherInventory = Boolean(
    (tls.cipher_suites && typeof tls.cipher_suites === 'object' && Object.keys(tls.cipher_suites).length > 0) ||
    (tls.nmap?.ciphers_by_protocol && Object.keys(tls.nmap.ciphers_by_protocol).length > 0)
  )

  return (
    <div className="bg-gray-800/50 backdrop-blur-lg rounded-lg p-6 mb-8">
      {/* Header + Single Overall Verdict */}
      <div className="flex flex-wrap items-start justify-between gap-3 mb-5">
        <div>
          <h2 className="text-2xl font-bold">TLS/SSL Configuration</h2>
          <p className="mt-1 text-xs text-gray-400">
            Transport encryption strength, quantum-safe key exchange readiness, weak-algorithm checks, and certificate posture.
          </p>
        </div>
        {overallPill && (
          <span
            data-testid="tls-overall-badge"
            className={`inline-flex items-center gap-1.5 rounded-sm border px-2.5 py-1 text-xs font-medium ${toneCardClasses(overallPill.tone)}`}
          >
            {overallPill.tone === 'good'
              ? <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
              : <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />}
            {overallPill.label}
          </span>
        )}
      </div>

      {/* 1. At-a-Glance Verdict Cards (stacks below xl so cards never collide when sidebar is open) */}
      {(best.protocol || checks.length > 0) && (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-4 mb-6" data-testid="tls-crypto-summary">
          <div className={`min-w-0 rounded-lg border p-4 ${toneCardClasses(protocolTone)}`}>
            <div className="text-xs uppercase tracking-wider opacity-75">Best Connection</div>
            <div className="mt-1 flex flex-wrap items-baseline gap-2">
              <span className="font-mono text-lg font-semibold">{best.protocol || '—'}</span>
              {best.cipherBits && (
                <span className="text-xs font-medium opacity-80">{`${best.cipherBits}-bit`}</span>
              )}
            </div>
            {bestConnectionNote && (
              <div className="mt-1 text-xs opacity-90">{bestConnectionNote}</div>
            )}
            {best.cipher && (
              <div className="mt-1.5 font-mono text-[11px] opacity-70 break-all">{best.cipher}</div>
            )}
          </div>

          <div className={`min-w-0 rounded-lg border p-4 ${toneCardClasses(pqc.tone)}`} data-testid="tls-pqc-card">
            <div className="text-xs uppercase tracking-wider opacity-75">Quantum-Safe Key Exchange</div>
            <div className="mt-1 flex flex-wrap items-center gap-2">
              <span className="text-lg font-semibold">{pqc.headline}</span>
              {pqc.groupTag && (
                <span className="rounded-sm bg-black/25 px-1.5 py-0.5 font-mono text-xs break-all">
                  {pqc.groupTag}
                </span>
              )}
            </div>
            <div className="mt-1 text-xs opacity-90 leading-relaxed">{pqc.cardSubtext}</div>
          </div>

          <div className={`min-w-0 rounded-lg border p-4 ${toneCardClasses(cryptoTone)}`}>
            <div className="text-xs uppercase tracking-wider opacity-75">Security Audit</div>
            <div className="mt-1 text-lg font-semibold">
              {counts.fail > 0
                ? `${counts.fail} issue${counts.fail === 1 ? '' : 's'} require${counts.fail === 1 ? 's' : ''} action`
                : counts.warn > 0
                ? `${counts.warn} modernization advisor${counts.warn === 1 ? 'y' : 'ies'}`
                : counts.pass > 0
                ? `All ${counts.pass} checked strong`
                : 'Not evaluated'}
            </div>
            <div className="mt-1 text-xs opacity-90 leading-relaxed">
              {tls.legacy_probes_skipped
                ? 'Raw weak-cipher & PQC probes skipped (TCP budget limit)'
                : breakdownParts.length > 0
                ? breakdownParts.join(' · ')
                : 'Certificate, protocols, ciphers, PFS, DH parameters, and FIPS 203 ML-KEM'}
            </div>
          </div>
        </div>
      )}

      {/* 2. Security & Cryptography Checks Matrix (Issues First) */}
      {checks.length > 0 && (
        <div className="mb-6" data-testid="tls-algorithm-checks">
          <div className="flex flex-wrap items-baseline justify-between gap-2 mb-2">
            <h3 className="text-sm font-semibold text-gray-200">Security &amp; Cryptography Checks</h3>
            <span className="text-xs text-gray-500">
              Weak and advisory items are listed first with plain-language impact and fix guidance.
            </span>
          </div>
          <div className="divide-y divide-gray-800 rounded-lg border border-gray-800 bg-gray-900/80 overflow-hidden">
            {checks.map((row) => (
              <div key={row.id} className={`p-4 ${checkRowAccent(row.status)}`}>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-semibold text-gray-100">{row.label}</span>
                    {checkStatusBadge(row.status)}
                  </div>
                  <span className="text-[11px] font-mono text-gray-500">{row.standard}</span>
                </div>

                <p className="mt-1.5 text-xs text-gray-200 leading-relaxed">{row.summary}</p>

                {row.ciphers.length > 0 && (
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {row.ciphers.map((item) => (
                      <span
                        key={item}
                        className={`rounded-sm px-2 py-0.5 font-mono text-[11px] break-all ${
                          row.status === 'fail'
                            ? 'bg-red-900/50 text-red-200'
                            : row.status === 'warn'
                            ? 'bg-amber-900/50 text-amber-200'
                            : 'bg-emerald-900/50 text-emerald-200'
                        }`}
                      >
                        {item}
                      </span>
                    ))}
                  </div>
                )}

                {row.detail && (
                  <p className="mt-1.5 text-xs text-gray-400 leading-relaxed">
                    {(row.status === 'fail' || row.status === 'warn') && (
                      <span className="font-medium text-gray-300">Why it matters: </span>
                    )}
                    {row.detail}
                  </p>
                )}

                {row.action && (
                  <div className="mt-2 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-gray-300 leading-relaxed">
                    <span>
                      <span className="font-medium text-gray-200">What to do: </span>
                      {row.action}
                    </span>
                    {row.loggedInFindings && (
                      <span className="rounded-sm bg-gray-800 border border-gray-700 px-1.5 py-0.5 text-[11px] text-gray-300">
                        Config fix in Findings tab
                      </span>
                    )}
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Vulnerabilities & External Tool Warnings */}
      {tls.sslyze?.vulnerabilities && tls.sslyze.vulnerabilities.length > 0 && (
        <div className="mb-5 p-4 bg-red-900/20 border border-red-500/40 rounded-lg">
          <h3 className="text-sm font-semibold text-red-400 mb-2">TLS Vulnerabilities Detected</h3>
          <div className="space-y-1">
            {tls.sslyze.vulnerabilities.map((vuln: string, i: number) => (
              <div key={i} className="flex items-center gap-2 text-sm text-red-300">
                <span className="text-red-500">!</span>
                <span>{vuln}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {tls.nmap?.weak_indicators && tls.nmap.weak_indicators.length > 0 && (
        <div className="mb-5 p-4 bg-yellow-900/20 border border-yellow-500/40 rounded-lg">
          <h3 className="text-sm font-semibold text-yellow-400 mb-2">Additional Configuration Warnings</h3>
          <div className="space-y-1">
            {tls.nmap.weak_indicators.map((indicator: string, i: number) => (
              <div key={i} className="flex items-center gap-2 text-sm text-yellow-300">
                <span className="text-yellow-500">!</span>
                <span>{indicator}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 3. Protocol Support & Negotiated Handshakes */}
      {protocolRows.length > 0 && (
        <div className="mb-5">
          <div className="flex flex-wrap items-baseline justify-between gap-2 mb-2">
            <h3 className="text-sm font-semibold text-gray-300">Protocol Support</h3>
            <span className="text-xs text-gray-500">
              Versions below TLSv1.2 should be refused; TLSv1.3 is required for quantum-safe key exchange.
            </span>
          </div>
          <div className="flex flex-wrap gap-2">
            {protocolRows.map(({ protocol, supported, legacy, statusLabel }) => {
              const cls = supported
                ? legacy
                  ? 'border border-red-500/40 bg-red-950/60 text-red-200'
                  : 'border border-emerald-500/40 bg-emerald-950/50 text-emerald-200'
                : legacy
                ? 'border border-gray-700/80 bg-gray-900 text-gray-400'
                : protocol === 'TLSv1.3'
                ? 'border border-amber-500/40 bg-amber-950/50 text-amber-200'
                : 'border border-gray-700/80 bg-gray-900 text-gray-400'
              return (
                <span key={protocol} className={`inline-flex items-center gap-1.5 px-3 py-1 rounded text-xs ${cls}`}>
                  <span className="font-mono font-semibold">{protocol}</span>
                  <span className="opacity-75">· {statusLabel}</span>
                </span>
              )
            })}
          </div>
        </div>
      )}

      {Array.isArray(tls.transition_endpoints) && tls.transition_endpoints.length > 0 && (
        <details className="mb-6 text-xs text-gray-300">
          <summary className="cursor-pointer">NIST transition inventory · {tls.transition_endpoints.length} of {tls.transition_endpoint_count} endpoints</summary>
          {tls.transition_endpoints.map((endpoint: any, i: number) => (
            <div key={i} className="mt-2 rounded bg-gray-900/70 p-3 break-all">
              <strong>{endpoint.origin} · {endpoint.pinned_address}</strong>
              <div>Key exchange probe {endpoint.pqc_status || 'unmeasured'} · Handshake signature {endpoint.handshake_signature || 'unmeasured'}</div>
              <div>Authentication {endpoint.crypto_transition?.authentication?.replaceAll('_', ' ') || 'unmeasured'} · Local verified path {endpoint.crypto_transition?.verified_path_observed ? 'observed' : 'unmeasured'}</div>
              {endpoint.crypto_transition?.entries?.map((entry: any, j: number) => (
                <div key={j}>
                  {entry.role} {entry.path} {entry.protocol} · {entry.algorithm} · {entry.status}
                  {entry.deprecate_on && ` · Deprecation ${entry.deprecate_on}`}
                  {entry.disallow_on && ` · New use disallowed ${entry.disallow_on}`}
                  {entry.public_ca_review_by && ` · Check public CA path by ${entry.public_ca_review_by}`}
                </div>
              ))}
            </div>
          ))}
        </details>
      )}

      {Array.isArray(tls.protocol_attempts) && tls.protocol_attempts.some((p: any) => p.supported && p.cipher) && (
        <div className="mb-6">
          <h3 className="text-sm font-semibold text-gray-300 mb-2">Negotiated Handshakes</h3>
          <div className="space-y-1.5">
            {tls.protocol_attempts
              .filter((p: any) => p.supported && p.cipher && (p.protocol !== 'default_negotiation' || p.negotiated_protocol))
              .map((p: any, i: number) => {
                const isTls13 = String(p.negotiated_protocol || p.protocol || '').includes('1.3')
                const kexGroup = p.handshake_group
                const isPqcKex = isTls13 && /^(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|MLKEM(512|768|1024))$/.test(kexGroup)
                return (
                  <div key={i} className="flex flex-wrap items-center gap-2 rounded bg-gray-900/70 px-3 py-2 text-xs">
                    <span className={`font-mono font-semibold ${isTls13 ? 'text-emerald-300' : 'text-gray-300'}`}>
                      {p.negotiated_protocol || p.protocol}
                    </span>
                    <span className="font-mono text-gray-100 break-all">{p.cipher}</span>
                    {p.cipher_bits && (
                      <span className="rounded bg-gray-800 px-1.5 py-0.5 text-[11px] text-gray-300">
                        {`${p.cipher_bits}-bit`}
                      </span>
                    )}
                    {p.handshake_signature && <span className="font-mono text-gray-300">{p.handshake_signature}</span>}
                    {kexGroup && (
                      <span className={`rounded px-1.5 py-0.5 font-mono text-[11px] ${
                        isPqcKex ? 'bg-emerald-900/60 text-emerald-200' : 'bg-gray-800 text-gray-300'
                      }`}>
                        {`Key Exchange: ${kexGroup}`}
                      </span>
                    )}
                    {p.alpn_protocol && (
                      <span className="rounded bg-gray-800 px-1.5 py-0.5 text-[11px] text-gray-400">
                        {formatAlpnLabel(p.alpn_protocol)}
                      </span>
                    )}
                  </div>
                )
              })}
          </div>
        </div>
      )}

      {/* 4. Certificate Posture & Technical Details */}
      {cert && (
        <div className="pt-5 border-t border-gray-700/60">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
            <h3 className="text-sm font-semibold text-gray-300">Certificate Details</h3>
            <div className="flex flex-wrap items-center gap-2">
              {tls.ocsp && (
                <span className={`px-2 py-0.5 rounded-sm text-xs ${tls.ocsp.stapled ? 'bg-emerald-900/60 text-emerald-200' : 'bg-amber-900/50 text-amber-200'}`}>
                  OCSP Stapling: {tls.ocsp.stapled ? 'Enabled' : 'Not Detected'}
                </span>
              )}
              {tls.sslyze?.session_resumption?.session_id_resumption !== undefined && (
                <span className={`px-2 py-0.5 rounded-sm text-xs ${tls.sslyze.session_resumption.session_id_resumption ? 'bg-emerald-900/60 text-emerald-200' : 'bg-gray-800 text-gray-400'}`}>
                  Session Resumption: {tls.sslyze.session_resumption.session_id_resumption ? 'Enabled' : 'Disabled'}
                </span>
              )}
              {tls.testssl?.grade && (
                <span className={`px-2 py-0.5 rounded-sm text-xs font-mono bg-gray-900 ${gradeTextColor(tls.testssl.grade)}`}>
                  testssl Grade: {tls.testssl.grade}
                </span>
              )}
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3 mb-4">
            <div className={`bg-gray-900 rounded-lg p-3.5 ${cert.hostname_matches === false ? 'border border-red-500/40' : ''}`}>
              <h4 className="text-xs text-gray-400 mb-1">Subject</h4>
              <p className="font-mono text-sm text-white break-all">{cert.subject?.replace('CN = ', '') || '—'}</p>
              {cert.hostname_matches === false && (
                <p className="mt-1 text-xs text-red-400">Hostname mismatch — certificate does not cover this domain</p>
              )}
            </div>
            <div className={`bg-gray-900 rounded-lg p-3.5 ${isUntrustedChain ? 'border border-red-500/40' : ''}`}>
              <h4 className="text-xs text-gray-400 mb-1">Issuer</h4>
              <p className="font-mono text-sm text-white">{formatIssuerLabel(cert.issuer)}</p>
              {cert.self_signed === true ? (
                <p className="mt-1 text-xs text-red-400">Self-signed certificate</p>
              ) : cert.trust === 'untrusted' ? (
                <p className="mt-1 text-xs text-red-400">Untrusted certificate chain</p>
              ) : null}
            </div>
            <div className={`bg-gray-900 rounded-lg p-3.5 ${(cert.expired === true || (typeof cert.days_remaining === 'number' && cert.days_remaining < 0)) ? 'border border-red-500/40' : ''}`}>
              <h4 className="text-xs text-gray-400 mb-1">
                {cert.expired === true || (typeof cert.days_remaining === 'number' && cert.days_remaining < 0)
                  ? 'Expiration'
                  : 'Expires In'}
              </h4>
              <p className={`text-base font-bold ${
                cert.days_remaining === null || cert.days_remaining === undefined
                  ? 'text-gray-400'
                  : cert.days_remaining < 14
                  ? 'text-red-400'
                  : cert.days_remaining < 30
                  ? 'text-amber-400'
                  : 'text-emerald-400'
              }`}>
                {formatDaysRemaining(cert.days_remaining)}
              </p>
              {cert.not_before && cert.not_after && (
                <p className="mt-0.5 font-mono text-[11px] text-gray-400">
                  {new Date(cert.not_before).toLocaleDateString()} – {new Date(cert.not_after).toLocaleDateString()}
                </p>
              )}
            </div>
            <div className={`bg-gray-900 rounded-lg p-3.5 ${cert.weak_public_key ? 'border border-red-500/40' : ''}`}>
              <div className="flex items-center justify-between gap-2 mb-1">
                <h4 className="text-xs text-gray-400">Public Key</h4>
                {cert.weak_public_key && (
                  <span className="rounded-sm bg-red-900/70 px-1.5 py-0.5 text-[11px] font-medium text-red-200">Weak</span>
                )}
              </div>
              <p className={`font-mono text-sm ${cert.weak_public_key ? 'text-red-300' : 'text-white'}`}>
                {formatKeyAlgorithmLabel(cert.key_algo, cert.key_size)}
              </p>
            </div>
            <div className={`bg-gray-900 rounded-lg p-3.5 ${cert.weak_signature ? 'border border-red-500/40' : ''}`}>
              <div className="flex items-center justify-between gap-2 mb-1">
                <h4 className="text-xs text-gray-400">Signature</h4>
                {cert.weak_signature && (
                  <span className="rounded-sm bg-red-900/70 px-1.5 py-0.5 text-[11px] font-medium text-red-200">Weak</span>
                )}
              </div>
              <p className={`font-mono text-sm ${cert.weak_signature ? 'text-red-300' : 'text-white'}`}>
                {signatureAlgorithmLabel(cert.signature_algorithm || cert.sig_algo) || '—'}
              </p>
            </div>
            {(cert.wildcard !== undefined || cert.serial) && (
              <div className="bg-gray-900 rounded-lg p-3.5">
                <h4 className="text-xs text-gray-400 mb-1">Scope &amp; Serial</h4>
                {cert.wildcard !== undefined && (
                  <p className={`text-sm font-medium ${cert.wildcard ? 'text-amber-300' : 'text-emerald-400'}`}>
                    {cert.wildcard ? 'Wildcard Certificate' : 'Single Domain'}
                  </p>
                )}
                {cert.serial && (
                  <p className="mt-0.5 font-mono text-[11px] text-gray-400 break-all">{cert.serial}</p>
                )}
              </div>
            )}
          </div>

          {/* Certificate Fingerprints */}
          {cert.fingerprints && (
            <div className="mb-4">
              <h4 className="text-xs font-semibold text-gray-400 mb-1.5">Certificate Fingerprints</h4>
              <div className="bg-gray-900 rounded-lg p-3 space-y-1.5">
                {cert.fingerprints.sha256 && (
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <span className="text-xs text-gray-500">SHA-256: </span>
                      <span className="text-xs font-mono text-gray-300 break-all">{cert.fingerprints.sha256}</span>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleCopy('sha256', cert.fingerprints.sha256)}
                      className="shrink-0 inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] text-gray-400 hover:bg-gray-800 hover:text-gray-200"
                      aria-label="Copy SHA-256 fingerprint"
                    >
                      {copiedKey === 'sha256'
                        ? <><Check className="h-3 w-3 text-emerald-400" aria-hidden="true" />Copied</>
                        : <><Copy className="h-3 w-3" aria-hidden="true" />Copy</>}
                    </button>
                  </div>
                )}
                {cert.fingerprints.sha1 && (
                  <div>
                    <span className="text-xs text-gray-500">SHA-1: </span>
                    <span className="text-xs font-mono text-gray-400 break-all">{cert.fingerprints.sha1}</span>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Subject Alternative Names (SANs) */}
          {cert.sans && Array.isArray(cert.sans) && cert.sans.length > 0 && (
            <div className="mb-4">
              <h4 className="text-xs font-semibold text-gray-400 mb-1.5">Covered Hostnames (SANs)</h4>
              <div className="flex flex-wrap gap-1.5">
                {cert.sans.map((san: string, i: number) => (
                  <span key={i} className="px-2 py-1 bg-gray-900 text-gray-300 text-xs font-mono rounded-sm">
                    {san}
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* OCSP & CA Issuer URLs */}
          {(cert.ocsp_urls?.length > 0 || cert.ca_issuer_urls?.length > 0 || tls.ocsp?.ocsp_url) && (
            <div className="mb-4 grid grid-cols-1 md:grid-cols-2 gap-3">
              {(cert.ocsp_urls?.length > 0 || tls.ocsp?.ocsp_url) && (
                <div className="bg-gray-900 rounded-lg p-3">
                  <h4 className="text-xs font-semibold text-gray-400 mb-1.5">OCSP Responder</h4>
                  <div className="space-y-1">
                    {cert.ocsp_urls?.map((url: string, i: number) => (
                      <p key={i} className="text-xs font-mono text-blue-400 break-all">{url}</p>
                    ))}
                    {!cert.ocsp_urls?.length && tls.ocsp?.ocsp_url && (
                      <p className="text-xs font-mono text-blue-400 break-all">{tls.ocsp.ocsp_url}</p>
                    )}
                  </div>
                </div>
              )}
              {cert.ca_issuer_urls?.length > 0 && (
                <div className="bg-gray-900 rounded-lg p-3">
                  <h4 className="text-xs font-semibold text-gray-400 mb-1.5">CA Issuer URLs</h4>
                  <div className="space-y-1">
                    {cert.ca_issuer_urls.map((url: string, i: number) => (
                      <p key={i} className="text-xs font-mono text-blue-400 break-all">{url}</p>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Certificate Chain (canonical tls.inspect or legacy sslyze) */}
          {canonicalChain.length > 1 ? (
            <div className="mb-4">
              <h4 className="text-xs font-semibold text-gray-400 mb-1.5">Certificate Chain</h4>
              <div className="space-y-2">
                {canonicalChain.map((link: any, idx: number) => {
                  const isLast = idx === canonicalChain.length - 1
                  const circleCls = idx === 0
                    ? 'bg-blue-900 text-blue-200'
                    : isLast
                    ? (isUntrustedChain ? 'bg-amber-900/70 text-amber-200' : 'bg-emerald-900 text-emerald-200')
                    : 'bg-gray-700 text-gray-300'
                  const roleCls = idx === 0
                    ? 'bg-blue-900/50 text-blue-300'
                    : isLast
                    ? (isUntrustedChain ? 'bg-amber-900/50 text-amber-200' : 'bg-emerald-900/50 text-emerald-300')
                    : 'bg-gray-700 text-gray-400'
                  return (
                    <div key={idx} className="bg-gray-900 rounded-lg p-3 flex items-center gap-3">
                      <div className={`w-7 h-7 shrink-0 rounded-full flex items-center justify-center text-xs font-bold ${circleCls}`}>
                        {idx + 1}
                      </div>
                      <div className="flex-1 min-w-0">
                        <p className="text-white text-sm font-medium break-words">{link.subject || 'Unknown'}</p>
                        <p className="text-gray-400 text-xs break-words">
                          Issued by: {link.issuer || 'Unknown'}
                          {link.public_key_type ? ` · ${formatKeyAlgorithmLabel(link.public_key_type, link.public_key_bits)}` : ''}
                        </p>
                      </div>
                      <div className="shrink-0 text-right text-xs flex items-center gap-1.5">
                        {(link.weak_public_key || (link.weak_signature && !link.self_signed)) && (
                          <span className="px-2 py-0.5 bg-red-900/70 text-red-200 rounded-sm">Weak</span>
                        )}
                        <span className={`px-2 py-0.5 rounded-sm ${roleCls}`}>
                          {idx === 0 ? 'Leaf' : isLast ? (isUntrustedChain ? 'Untrusted Anchor' : 'Root/Intermediate') : 'Intermediate'}
                        </span>
                      </div>
                    </div>
                  )
                })}
              </div>
            </div>
          ) : sslyzeChain.length > 1 ? (
            <div className="mb-4">
              <h4 className="text-xs font-semibold text-gray-400 mb-1.5">Certificate Chain</h4>
              <div className="space-y-2">
                {sslyzeChain.map((item: any, idx: number) => {
                  const subjectCN = item.subject?.rfc4514_string || item.subject?.attributes?.find((a: any) => a.oid?.name === 'commonName')?.value || 'Unknown'
                  const issuerOrg = item.issuer?.attributes?.find((a: any) => a.oid?.name === 'organizationName')?.value
                  const issuerCN = item.issuer?.attributes?.find((a: any) => a.oid?.name === 'commonName')?.value
                  const issuerDisplay = issuerOrg && issuerCN && issuerOrg !== issuerCN ? `${issuerOrg} (${issuerCN})` : issuerOrg || issuerCN || 'Unknown'
                  return (
                    <div key={idx} className="bg-gray-900 rounded-lg p-3 flex items-center gap-3">
                      <div className={`w-7 h-7 shrink-0 rounded-full flex items-center justify-center text-xs font-bold ${idx === 0 ? 'bg-blue-900 text-blue-200' : idx === sslyzeChain.length - 1 ? 'bg-emerald-900 text-emerald-200' : 'bg-gray-700 text-gray-300'}`}>
                        {idx + 1}
                      </div>
                      <div className="flex-1 min-w-0">
                        <p className="text-white text-sm font-medium break-words">{subjectCN}</p>
                        <p className="text-gray-400 text-xs break-words">Issued by: {issuerDisplay}</p>
                      </div>
                      <div className="shrink-0 text-right text-xs text-gray-500">
                        {idx === 0 && <span className="px-2 py-0.5 bg-blue-900/50 text-blue-300 rounded-sm">Leaf</span>}
                        {idx === sslyzeChain.length - 1 && idx > 0 && <span className="px-2 py-0.5 bg-emerald-900/50 text-emerald-300 rounded-sm">Root/Intermediate</span>}
                        {idx > 0 && idx < sslyzeChain.length - 1 && <span className="px-2 py-0.5 bg-gray-700 text-gray-400 rounded-sm">Intermediate</span>}
                      </div>
                    </div>
                  )
                })}
              </div>
            </div>
          ) : null}
        </div>
      )}

      {/* Optional Full Cipher Inventory (legacy sslyze / nmap data) */}
      {hasLegacyCipherInventory && (
        <details className="mt-4 rounded-lg border border-gray-800 bg-gray-900/60">
          <summary className="cursor-pointer px-4 py-2.5 text-xs font-semibold text-gray-300 select-none">
            Full Cipher Suite Inventory
          </summary>
          <div className="px-4 pb-4 pt-1 space-y-3">
            {tls.cipher_suites && typeof tls.cipher_suites === 'object' ? (
              Object.entries(tls.cipher_suites)
                .filter(([, ciphers]) => Array.isArray(ciphers) && ciphers.length > 0)
                .map(([protocol, ciphers]: [string, any]) => (
                  <div key={protocol} className="bg-gray-900 rounded-lg p-3">
                    <h4 className="text-xs font-mono text-blue-400 mb-2">{protocol} ({ciphers.length})</h4>
                    <div className="flex flex-wrap gap-1">
                      {ciphers.slice(0, 8).map((cipher: any, i: number) => {
                        const cipherName = typeof cipher === 'string' ? cipher : cipher.name || String(cipher)
                        return (
                          <span key={i} className={`px-2 py-0.5 text-xs rounded font-mono ${
                            cipherName.includes('CHACHA') || cipherName.includes('GCM')
                              ? 'bg-emerald-900/50 text-emerald-300'
                              : cipherName.includes('CBC')
                              ? 'bg-amber-900/50 text-amber-300'
                              : 'bg-gray-700 text-gray-300'
                          }`}>
                            {cipherName.length > 40 ? cipherName.substring(0, 40) + '...' : cipherName}
                          </span>
                        )
                      })}
                      {ciphers.length > 8 && (
                        <span className="px-2 py-0.5 text-xs text-gray-500">+{ciphers.length - 8} more</span>
                      )}
                    </div>
                  </div>
                ))
            ) : (
              tls.nmap?.ciphers_by_protocol && (
                Object.entries(tls.nmap.ciphers_by_protocol)
                  .filter(([, ciphers]) => Array.isArray(ciphers) && ciphers.length > 0)
                  .map(([protocol, ciphers]: [string, any]) => (
                    <div key={protocol} className="bg-gray-900 rounded-lg p-3">
                      <h4 className="text-xs font-mono text-blue-400 mb-2">{protocol} ({ciphers.length})</h4>
                      <div className="flex flex-wrap gap-1">
                        {ciphers.slice(0, 8).map((cipher: string, i: number) => (
                          <span key={i} className={`px-2 py-0.5 text-xs rounded font-mono ${
                            cipher.includes('CHACHA') || cipher.includes('GCM')
                              ? 'bg-emerald-900/50 text-emerald-300'
                              : cipher.includes('CBC')
                              ? 'bg-amber-900/50 text-amber-300'
                              : 'bg-gray-700 text-gray-300'
                          }`}>
                            {cipher.length > 40 ? cipher.substring(0, 40) + '...' : cipher}
                          </span>
                        ))}
                        {ciphers.length > 8 && (
                          <span className="px-2 py-0.5 text-xs text-gray-500">+{ciphers.length - 8} more</span>
                        )}
                      </div>
                    </div>
                  ))
              )
            )}
          </div>
        </details>
      )}

      {!cert?.days_remaining && !best.protocol && !tls.sslyze?.tls_versions && !tls.testssl?.supports_tls13 && (
        <p className="text-gray-500 text-sm">No TLS/SSL data available - target may not support HTTPS or scan was limited.</p>
      )}
    </div>
  )
}
