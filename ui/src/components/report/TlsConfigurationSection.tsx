'use client'

import React from 'react'
import { AlertTriangle, CheckCircle2, HelpCircle, ShieldAlert, ShieldCheck, XCircle } from 'lucide-react'
import { gradeTextColor } from '@/components/ui'
import { signatureAlgorithmLabel } from '@/lib/tlsNames.mjs'
import {
  algorithmChecks,
  algorithmIssueCounts,
  bestTlsNegotiation,
  pqcStatusSummary,
  protocolSupportRows,
  type TlsAlgorithmCheck,
} from '@/lib/tlsPostureModel.mjs'

function pqcToneClasses(tone: 'good' | 'warn' | 'bad' | 'neutral'): string {
  if (tone === 'good') return 'border-emerald-500/40 bg-emerald-950/30 text-emerald-200'
  if (tone === 'bad') return 'border-red-500/40 bg-red-950/30 text-red-200'
  if (tone === 'warn') return 'border-amber-500/40 bg-amber-950/30 text-amber-200'
  return 'border-gray-700 bg-gray-900 text-gray-300'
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

export default function TlsConfigurationSection({ tls }: { tls: any }) {
  if (!tls || !(tls.certificate || tls.protocol || tls.cipher_suites || tls.sslyze || tls.testssl || tls.nmap || tls.supported_protocols)) {
    return null
  }

  const best = bestTlsNegotiation(tls)
  const pqc = pqcStatusSummary(tls)
  const checks = algorithmChecks(tls)
  const counts = algorithmIssueCounts(checks)
  const protocolRows = protocolSupportRows(tls)

  const cert = tls.certificate
  const canonicalChain: Array<any> = Array.isArray(cert?.chain_details) ? cert.chain_details : []
  const sslyzeChain: Array<any> = Array.isArray(tls.sslyze?.certificate_chain) ? tls.sslyze.certificate_chain : []

  const protocolTone =
    best.protocol === 'TLSv1.3'
      ? 'border-emerald-500/40 bg-emerald-950/30 text-emerald-200'
      : best.protocol === 'TLSv1.2'
      ? 'border-amber-500/40 bg-amber-950/30 text-amber-200'
      : best.protocol
      ? 'border-red-500/40 bg-red-950/30 text-red-200'
      : 'border-gray-700 bg-gray-900 text-gray-300'

  const cryptoTone =
    counts.fail > 0
      ? 'border-red-500/40 bg-red-950/30 text-red-200'
      : counts.warn > 0
      ? 'border-amber-500/40 bg-amber-950/30 text-amber-200'
      : checks.length > 0
      ? 'border-emerald-500/40 bg-emerald-950/30 text-emerald-200'
      : 'border-gray-700 bg-gray-900 text-gray-300'

  return (
    <div className="bg-gray-800/50 backdrop-blur-lg rounded-lg p-6 mb-8">
      <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
        <h2 className="text-2xl font-bold">TLS/SSL Configuration</h2>
        {pqc.status !== 'not_measured' && (
          <span
            data-testid="tls-pqc-badge"
            className={`inline-flex items-center gap-1.5 rounded-sm border px-2.5 py-1 text-xs font-medium ${pqcToneClasses(pqc.tone)}`}
          >
            {pqc.tone === 'good'
              ? <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
              : <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />}
            {pqc.label}
          </span>
        )}
      </div>

      {/* Cryptographic & Post-Quantum Readiness Summary */}
      {(best.protocol || checks.length > 0) && (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-5" data-testid="tls-crypto-summary">
          <div className={`rounded-lg border p-4 ${protocolTone}`}>
            <div className="text-xs uppercase tracking-wider opacity-75">Best Protocol &amp; Cipher</div>
            <div className="mt-1 font-mono text-base font-semibold">
              {best.protocol || '—'}
              {best.cipherBits ? ` · ${best.cipherBits}-bit` : ''}
            </div>
            {best.cipher && (
              <div className="mt-1 font-mono text-xs opacity-85 break-all">{best.cipher}</div>
            )}
          </div>

          <div className={`rounded-lg border p-4 ${pqcToneClasses(pqc.tone)}`}>
            <div className="text-xs uppercase tracking-wider opacity-75">Post-Quantum Key Exchange</div>
            <div className="mt-1 font-mono text-base font-semibold">{pqc.shortLabel}</div>
            <div className="mt-1 text-xs opacity-85">{pqc.standard}</div>
          </div>

          <div className={`rounded-lg border p-4 ${cryptoTone}`}>
            <div className="text-xs uppercase tracking-wider opacity-75">Algorithm Audit</div>
            <div className="mt-1 text-base font-semibold">
              {counts.fail > 0
                ? `${counts.fail} weak algorithm${counts.fail === 1 ? '' : 's'} detected`
                : counts.warn > 0
                ? `${counts.warn} modernization advisor${counts.warn === 1 ? 'y' : 'ies'}`
                : checks.length > 0
                ? 'All checked algorithms strong'
                : 'Not evaluated'}
            </div>
            <div className="mt-1 text-xs opacity-85">
              {counts.fail > 0 && counts.warn > 0
                ? `${counts.warn} additional advisor${counts.warn === 1 ? 'y' : 'ies'} (see matrix below)`
                : tls.legacy_probes_skipped
                ? 'Raw weak-cipher & PQC probes skipped (TCP budget limit)'
                : 'Protocols, ciphers, PFS, DH parameters, and FIPS 203 ML-KEM'}
            </div>
          </div>
        </div>
      )}

      {/* Certificate Summary Grid */}
      {cert && (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4 mb-4">
          <div className="bg-gray-900 rounded-lg p-4">
            <h4 className="text-sm text-gray-400 mb-1">Subject</h4>
            <p className="font-mono text-sm text-white">{cert.subject?.replace('CN = ', '') || '—'}</p>
            {cert.hostname_matches === false && (
              <p className="mt-1 text-xs text-red-400">Hostname mismatch</p>
            )}
          </div>
          <div className="bg-gray-900 rounded-lg p-4">
            <h4 className="text-sm text-gray-400 mb-1">Issuer</h4>
            <p className="font-mono text-sm text-white">
              {(() => {
                const issuer = cert.issuer || ''
                const oMatch = issuer.match(/O\s*=\s*([^,]+)/i)
                const cnMatch = issuer.match(/CN\s*=\s*([^,]+)/i)
                const org = oMatch ? oMatch[1].trim() : null
                const cn = cnMatch ? cnMatch[1].trim() : null
                if (org && cn && org !== cn) return `${org} (${cn})`
                if (org) return org
                if (cn) return cn
                return issuer || '—'
              })()}
            </p>
            {cert.trust === 'untrusted' && (
              <p className="mt-1 text-xs text-amber-400">Untrusted chain</p>
            )}
          </div>
          <div className="bg-gray-900 rounded-lg p-4">
            <h4 className="text-sm text-gray-400 mb-1">Validity Period</h4>
            {cert.not_before && cert.not_after ? (
              <p className="font-mono text-sm text-white">
                {new Date(cert.not_before).toLocaleDateString()} - {new Date(cert.not_after).toLocaleDateString()}
              </p>
            ) : (
              <p className="font-mono text-sm text-white">—</p>
            )}
          </div>
          <div className="bg-gray-900 rounded-lg p-4">
            <h4 className="text-sm text-gray-400 mb-1">Expires In</h4>
            <p className={`text-lg font-bold ${
              cert.days_remaining === null || cert.days_remaining === undefined
                ? 'text-gray-400'
                : cert.days_remaining < 14
                ? 'text-red-500'
                : cert.days_remaining < 30
                ? 'text-orange-500'
                : 'text-green-400'
            }`}>
              {cert.days_remaining !== null && cert.days_remaining !== undefined
                ? `${cert.days_remaining} days`
                : '—'}
            </p>
          </div>
          <div className={`bg-gray-900 rounded-lg p-4 ${cert.weak_public_key ? 'border border-red-500/40' : ''}`}>
            <div className="flex items-center justify-between gap-2 mb-1">
              <h4 className="text-sm text-gray-400">Key</h4>
              {cert.weak_public_key && (
                <span className="rounded-sm bg-red-900/70 px-1.5 py-0.5 text-[11px] font-medium text-red-200">Weak</span>
              )}
            </div>
            <p className={`font-mono text-sm ${cert.weak_public_key ? 'text-red-300' : 'text-white'}`}>
              {cert.key_algo?.replace('Encryption', '').replace('rsaE', 'RSA E') || '—'} {cert.key_size ? `${cert.key_size}-bit` : ''}
            </p>
          </div>
          <div className={`bg-gray-900 rounded-lg p-4 ${cert.weak_signature ? 'border border-red-500/40' : ''}`}>
            <div className="flex items-center justify-between gap-2 mb-1">
              <h4 className="text-sm text-gray-400">Signature</h4>
              {cert.weak_signature && (
                <span className="rounded-sm bg-red-900/70 px-1.5 py-0.5 text-[11px] font-medium text-red-200">Weak</span>
              )}
            </div>
            <p className={`font-mono text-sm ${cert.weak_signature ? 'text-red-300' : 'text-white'}`}>
              {signatureAlgorithmLabel(cert.signature_algorithm || cert.sig_algo) || '—'}
            </p>
          </div>
          {cert.serial && (
            <div className="bg-gray-900 rounded-lg p-4">
              <h4 className="text-sm text-gray-400 mb-1">Serial</h4>
              <p className="font-mono text-xs text-white break-all">{cert.serial}</p>
            </div>
          )}
          {cert.wildcard !== undefined && (
            <div className="bg-gray-900 rounded-lg p-4">
              <h4 className="text-sm text-gray-400 mb-1">Type</h4>
              <p className={`text-sm ${cert.wildcard ? 'text-yellow-400' : 'text-green-400'}`}>
                {cert.wildcard ? 'Wildcard Certificate' : 'Single Domain'}
              </p>
            </div>
          )}
        </div>
      )}

      {/* Algorithm & Post-Quantum Checks Matrix */}
      {checks.length > 0 && (
        <div className="mb-5" data-testid="tls-algorithm-checks">
          <h3 className="text-sm font-semibold text-gray-400 mb-2">Cryptographic &amp; Post-Quantum Checks</h3>
          <div className="divide-y divide-gray-800 rounded-lg border border-gray-800 bg-gray-900/80 overflow-hidden">
            {checks.map((row) => (
              <div key={row.id} className="p-3.5 flex flex-col gap-1.5 sm:flex-row sm:items-start sm:justify-between">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-medium text-gray-100">{row.label}</span>
                    {checkStatusBadge(row.status)}
                  </div>
                  <p className="mt-1 font-mono text-xs text-gray-200">{row.summary}</p>
                  {row.detail && (
                    <p className="mt-1 text-xs text-gray-400 leading-relaxed">{row.detail}</p>
                  )}
                  {row.ciphers.length > 0 && (
                    <div className="mt-1.5 flex flex-wrap gap-1.5">
                      {row.ciphers.map((item) => (
                        <span
                          key={item}
                          className={`rounded-sm px-1.5 py-0.5 font-mono text-[11px] ${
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
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Certificate Fingerprints */}
      {cert?.fingerprints && (
        <div className="mb-4">
          <h3 className="text-sm font-semibold text-gray-400 mb-2">Certificate Fingerprints</h3>
          <div className="bg-gray-900 rounded-lg p-3 space-y-2">
            {cert.fingerprints.sha256 && (
              <div>
                <span className="text-xs text-gray-500">SHA-256: </span>
                <span className="text-xs font-mono text-gray-300 break-all">{cert.fingerprints.sha256}</span>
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
      {cert?.sans && Array.isArray(cert.sans) && cert.sans.length > 0 && (
        <div className="mb-4">
          <h3 className="text-sm font-semibold text-gray-400 mb-2">Subject Alternative Names (SANs)</h3>
          <div className="flex flex-wrap gap-2">
            {cert.sans.map((san: string, i: number) => (
              <span key={i} className="px-2 py-1 bg-gray-900 text-gray-300 text-xs font-mono rounded-sm">
                {san}
              </span>
            ))}
          </div>
        </div>
      )}

      {/* OCSP & CA Issuer URLs */}
      {(cert?.ocsp_urls?.length > 0 || cert?.ca_issuer_urls?.length > 0 || tls.ocsp?.ocsp_url) && (
        <div className="mb-4 grid grid-cols-1 md:grid-cols-2 gap-4">
          {(cert?.ocsp_urls?.length > 0 || tls.ocsp?.ocsp_url) && (
            <div className="bg-gray-900 rounded-lg p-3">
              <h4 className="text-xs font-semibold text-gray-400 mb-2">OCSP Responder</h4>
              <div className="space-y-1">
                {cert?.ocsp_urls?.map((url: string, i: number) => (
                  <p key={i} className="text-xs font-mono text-blue-400 break-all">{url}</p>
                ))}
                {!cert?.ocsp_urls?.length && tls.ocsp?.ocsp_url && (
                  <p className="text-xs font-mono text-blue-400 break-all">{tls.ocsp.ocsp_url}</p>
                )}
              </div>
            </div>
          )}
          {cert?.ca_issuer_urls?.length > 0 && (
            <div className="bg-gray-900 rounded-lg p-3">
              <h4 className="text-xs font-semibold text-gray-400 mb-2">CA Issuer URLs</h4>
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
          <h3 className="text-sm font-semibold text-gray-400 mb-2">Certificate Chain</h3>
          <div className="space-y-2">
            {canonicalChain.map((link: any, idx: number) => (
              <div key={idx} className="bg-gray-900 rounded-lg p-3 flex items-center gap-3">
                <div className={`w-8 h-8 rounded-full flex items-center justify-center text-sm font-bold ${
                  idx === 0 ? 'bg-blue-900 text-blue-200' : idx === canonicalChain.length - 1 ? 'bg-green-900 text-green-200' : 'bg-gray-700 text-gray-300'
                }`}>
                  {idx + 1}
                </div>
                <div className="flex-1 min-w-0">
                  <p className="text-white text-sm font-medium truncate">{link.subject || 'Unknown'}</p>
                  <p className="text-gray-500 text-xs truncate">
                    Issued by: {link.issuer || 'Unknown'}
                    {link.public_key_type && link.public_key_bits ? ` · ${String(link.public_key_type).replace('PublicKey', '')} ${link.public_key_bits}-bit` : ''}
                    {link.signature_hash ? ` · ${String(link.signature_hash).toUpperCase()}` : ''}
                  </p>
                </div>
                <div className="text-right text-xs flex items-center gap-1.5">
                  {(link.weak_public_key || (link.weak_signature && !link.self_signed)) && (
                    <span className="px-2 py-0.5 bg-red-900/70 text-red-200 rounded-sm">Weak</span>
                  )}
                  <span className={`px-2 py-0.5 rounded-sm ${
                    idx === 0 ? 'bg-blue-900/50 text-blue-300' : idx === canonicalChain.length - 1 ? 'bg-green-900/50 text-green-300' : 'bg-gray-700 text-gray-400'
                  }`}>
                    {idx === 0 ? 'Leaf' : idx === canonicalChain.length - 1 ? 'Root/Intermediate' : 'Intermediate'}
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>
      ) : sslyzeChain.length > 1 ? (
        <div className="mb-4">
          <h3 className="text-sm font-semibold text-gray-400 mb-2">Certificate Chain</h3>
          <div className="space-y-2">
            {sslyzeChain.map((item: any, idx: number) => {
              const subjectCN = item.subject?.rfc4514_string || item.subject?.attributes?.find((a: any) => a.oid?.name === 'commonName')?.value || 'Unknown'
              const issuerOrg = item.issuer?.attributes?.find((a: any) => a.oid?.name === 'organizationName')?.value
              const issuerCN = item.issuer?.attributes?.find((a: any) => a.oid?.name === 'commonName')?.value
              const issuerDisplay = issuerOrg && issuerCN && issuerOrg !== issuerCN ? `${issuerOrg} (${issuerCN})` : issuerOrg || issuerCN || 'Unknown'
              return (
                <div key={idx} className="bg-gray-900 rounded-lg p-3 flex items-center gap-3">
                  <div className={`w-8 h-8 rounded-full flex items-center justify-center text-sm font-bold ${idx === 0 ? 'bg-blue-900 text-blue-200' : idx === sslyzeChain.length - 1 ? 'bg-green-900 text-green-200' : 'bg-gray-700 text-gray-300'}`}>
                    {idx + 1}
                  </div>
                  <div className="flex-1 min-w-0">
                    <p className="text-white text-sm font-medium truncate">{subjectCN}</p>
                    <p className="text-gray-500 text-xs truncate">Issued by: {issuerDisplay}</p>
                  </div>
                  <div className="text-right text-xs text-gray-500">
                    {idx === 0 && <span className="px-2 py-0.5 bg-blue-900/50 text-blue-300 rounded-sm">Leaf</span>}
                    {idx === sslyzeChain.length - 1 && idx > 0 && <span className="px-2 py-0.5 bg-green-900/50 text-green-300 rounded-sm">Root/Intermediate</span>}
                    {idx > 0 && idx < sslyzeChain.length - 1 && <span className="px-2 py-0.5 bg-gray-700 text-gray-400 rounded-sm">Intermediate</span>}
                  </div>
                </div>
              )
            })}
          </div>
        </div>
      ) : null}

      {/* Protocol Support (Accepted & Refused) */}
      {protocolRows.length > 0 && (
        <div className="mb-4">
          <h3 className="text-sm font-semibold text-gray-400 mb-2">Protocol Support</h3>
          <div className="flex flex-wrap gap-2">
            {protocolRows.map(({ protocol, supported, legacy }) => {
              const cls = supported
                ? legacy
                  ? 'bg-red-900 text-red-200'
                  : 'bg-green-900 text-green-200'
                : legacy
                ? 'bg-gray-800/80 text-gray-400'
                : protocol === 'TLSv1.3'
                ? 'bg-amber-900/60 text-amber-200'
                : 'bg-gray-800/80 text-gray-400'
              return (
                <span key={protocol} className={`px-3 py-1 rounded text-sm font-mono ${cls}`}>
                  {protocol}: {supported ? '✓' : '✗'}
                </span>
              )
            })}
          </div>
        </div>
      )}

      {/* Per-protocol negotiation from the canonical probe */}
      {Array.isArray(tls.protocol_attempts)
        && tls.protocol_attempts.some((a: any) => a?.supported && a?.cipher) && (
        <div className="mb-4">
          <h3 className="text-sm font-semibold text-gray-400 mb-2">Negotiated Ciphers</h3>
          <div className="space-y-1">
            {tls.protocol_attempts
              .filter((a: any) => a?.supported && a?.cipher)
              .map((attempt: any, index: number) => (
                <div key={`${attempt.protocol}-${index}`} className="flex flex-wrap items-baseline gap-2 text-sm">
                  <span className="font-mono text-gray-400">{attempt.protocol}</span>
                  <span className="font-mono text-gray-200">{attempt.cipher}</span>
                  {attempt.cipher_bits ? (
                    <span className="text-xs text-gray-500">{attempt.cipher_bits}-bit</span>
                  ) : null}
                  {attempt.protocol === 'TLSv1.3' && pqc.preferredGroup ? (
                    <span className="text-xs font-mono text-gray-400">KEX {pqc.preferredGroup}</span>
                  ) : null}
                  {attempt.alpn_protocol ? (
                    <span className="text-xs text-gray-500">ALPN {attempt.alpn_protocol}</span>
                  ) : null}
                </div>
              ))}
          </div>
        </div>
      )}

      {/* Legacy nmap/sslyze Cipher Suites */}
      {(tls.nmap?.ciphers_by_protocol || tls.sslyze?.cipher_suites) && (
        <div className="mb-4">
          <h3 className="text-sm font-semibold text-gray-400 mb-2">Cipher Suites</h3>
          <div className="space-y-3">
            {tls.nmap?.ciphers_by_protocol && Object.keys(tls.nmap.ciphers_by_protocol).length > 0 ? (
              Object.entries(tls.nmap.ciphers_by_protocol)
                .filter(([, ciphers]: [string, any]) => Array.isArray(ciphers) && ciphers.length > 0)
                .map(([protocol, ciphers]: [string, any]) => (
                  <div key={protocol} className="bg-gray-900 rounded-lg p-3">
                    <div className="flex items-center justify-between mb-2">
                      <h4 className="text-xs font-mono text-blue-400">{protocol}</h4>
                      <span className="text-xs text-gray-500">{ciphers.length} cipher{ciphers.length !== 1 ? 's' : ''}</span>
                    </div>
                    <div className="space-y-1.5">
                      {ciphers.map((cipher: any, i: number) => (
                        <div key={i} className="flex items-center gap-2 text-xs">
                          <span className={`px-1.5 py-0.5 rounded-sm font-bold min-w-[24px] text-center bg-gray-800 ${gradeTextColor(cipher.grade)}`}>
                            {cipher.grade || '?'}
                          </span>
                          <span className={`${
                            cipher.insecure ? 'text-red-400' :
                            cipher.weak ? 'text-yellow-400' :
                            cipher.secure ? 'text-green-400' :
                            'text-gray-400'
                          }`}>
                            {cipher.insecure ? '✗' : cipher.weak ? '!' : cipher.secure ? '✓' : '—'}
                          </span>
                          <span className="font-mono text-gray-300 truncate" title={cipher.name}>
                            {cipher.name?.length > 45 ? cipher.name.substring(0, 45) + '...' : cipher.name}
                          </span>
                          {cipher.reason && (
                            <span className="text-gray-500 truncate hidden sm:inline" title={cipher.reason}>
                              ({cipher.reason.length > 30 ? cipher.reason.substring(0, 30) + '...' : cipher.reason})
                            </span>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                ))
            ) : (
              tls.sslyze?.cipher_suites && Object.keys(tls.sslyze.cipher_suites).length > 0 && (
                Object.entries(tls.sslyze.cipher_suites)
                  .filter(([, ciphers]: [string, any]) => Array.isArray(ciphers) && ciphers.length > 0)
                  .map(([protocol, ciphers]: [string, any]) => (
                    <div key={protocol} className="bg-gray-900 rounded-lg p-3">
                      <h4 className="text-xs font-mono text-blue-400 mb-2">{protocol}</h4>
                      <div className="flex flex-wrap gap-1">
                        {ciphers.slice(0, 8).map((cipher: string, i: number) => (
                          <span key={i} className={`px-2 py-0.5 text-xs rounded font-mono ${
                            cipher.includes('CHACHA') || cipher.includes('GCM')
                              ? 'bg-green-900/50 text-green-300'
                              : cipher.includes('CBC')
                              ? 'bg-yellow-900/50 text-yellow-300'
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
        </div>
      )}

      {/* Vulnerabilities */}
      {tls.sslyze?.vulnerabilities && tls.sslyze.vulnerabilities.length > 0 && (
        <div className="mb-4 p-4 bg-red-900/20 border border-red-500/40 rounded-lg">
          <h3 className="text-sm font-semibold text-red-400 mb-2">Vulnerabilities Detected</h3>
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

      {/* Weak Indicators from nmap */}
      {tls.nmap?.weak_indicators && tls.nmap.weak_indicators.length > 0 && (
        <div className="mb-4 p-4 bg-yellow-900/20 border border-yellow-500/40 rounded-lg">
          <h3 className="text-sm font-semibold text-yellow-400 mb-2">Configuration Warnings</h3>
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

      {/* Bottom Summary Indicators (fixed to show best negotiated protocol, not TLSv1.2 when TLSv1.3 works) */}
      <div className="flex flex-wrap items-center gap-3">
        {tls.ocsp && (
          <span className={`px-3 py-1 rounded-sm text-sm ${tls.ocsp.stapled ? 'bg-green-900 text-green-200' : 'bg-yellow-900 text-yellow-200'}`}>
            OCSP Stapling: {tls.ocsp.stapled ? 'Enabled' : 'Not Detected'}
          </span>
        )}
        {best.protocol && (
          <span className={`px-3 py-1 rounded-sm text-sm ${
            best.protocol === 'TLSv1.3'
              ? 'bg-green-900 text-green-200'
              : best.protocol === 'TLSv1.2'
              ? 'bg-yellow-900 text-yellow-200'
              : 'bg-red-900 text-red-200'
          }`}>
            {best.protocol}{best.cipher ? ` · ${best.cipher}` : ''}
          </span>
        )}
        {tls.weak_cipher !== undefined && (
          <span className={`px-3 py-1 rounded-sm text-sm ${tls.weak_cipher ? 'bg-red-900 text-red-200' : 'bg-green-900 text-green-200'}`}>
            Cipher strength: {tls.weak_cipher ? 'Weak' : 'Strong'}{best.cipherBits ? ` (${best.cipherBits}-bit)` : ''}
          </span>
        )}
        {best.alpn && (
          <span className="px-3 py-1 rounded-sm text-sm bg-gray-700 text-gray-300">
            ALPN: {best.alpn}
          </span>
        )}
        {tls.testssl?.supports_tls13 != null && (
          <span className={`px-3 py-1 rounded-sm text-sm ${tls.testssl.supports_tls13 ? 'bg-green-900 text-green-200' : 'bg-yellow-900 text-yellow-200'}`}>
            TLS 1.3: {tls.testssl.supports_tls13 ? 'Supported' : 'Not Supported'}
          </span>
        )}
        {tls.sslyze?.session_resumption?.session_id_resumption !== undefined && (
          <span className={`px-3 py-1 rounded-sm text-sm ${tls.sslyze.session_resumption.session_id_resumption ? 'bg-green-900 text-green-200' : 'bg-gray-700 text-gray-400'}`}>
            Session Resumption: {tls.sslyze.session_resumption.session_id_resumption ? 'Enabled' : 'Disabled'}
          </span>
        )}
      </div>

      {!cert?.days_remaining && !best.protocol && !tls.sslyze?.tls_versions && !tls.testssl?.supports_tls13 && (
        <p className="text-gray-500 text-sm">No TLS/SSL data available - target may not support HTTPS or scan was limited.</p>
      )}
    </div>
  )
}
