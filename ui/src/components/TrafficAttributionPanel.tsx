import type { AutomationSettings } from '@/lib/api'
import { CopyButton } from '@/components/CopyButton'

const toolNames: Record<string, string> = {
  nuclei: 'Nuclei', katana: 'Katana', katana_headless: 'Katana (headless)', dalfox: 'Dalfox',
}

const agentLabels = { default: 'ShakerScan', custom: 'Custom token', none: 'No token' }

export default function TrafficAttributionPanel({ status, loading, saving = false, onToggle }: {
  status: AutomationSettings['traffic_attribution']
  loading: boolean
  saving?: boolean
  onToggle?: (enabled: boolean) => void
}) {
  const known = typeof status?.enabled === 'boolean'
  const stealthOn = known && status?.enabled === false
  const badgeText = loading ? 'Loading…' : !known ? 'Unavailable' : stealthOn ? 'Stealth mode · Active' : 'Identified · X-ShakerScan-Run'
  const color = !known || loading ? 'bg-gray-800 text-gray-300'
    : stealthOn ? 'bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/30' : 'bg-blue-500/15 text-blue-300 ring-1 ring-blue-500/30'

  return (
    <section aria-labelledby="traffic-attribution" className="mt-4 rounded-lg border border-gray-800 bg-gray-950/30 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 id="traffic-attribution" className="text-sm font-medium text-gray-100">Traffic mode &amp; stealth</h3>
        <span role="status" className={`rounded-full px-2.5 py-1 text-xs font-medium ${color}`}>{badgeText}</span>
      </div>
      <p className="mt-1 text-xs leading-5 text-gray-400">
        {loading ? 'Reading API settings…' : !known ? 'The API did not report traffic attribution settings.'
          : stealthOn
            ? 'Stealth mode is active by default: omits X-ShakerScan-* headers, sends desktop Chrome browser headers & TLS, and neutralizes scanner probe paths. Individual scans and hunts can still override this.'
            : 'Identified mode is active by default: outbound scans and hunts send X-ShakerScan-Run headers for log correlation and allowlisting. Slide right for Stealth mode. Individual scans and hunts can override this.'}
      </p>
      {known && status && !loading && onToggle && (
        <div className="mt-3 rounded-lg border border-gray-800 bg-gray-900/60 p-3.5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-3">
              <button
                type="button"
                disabled={loading || saving}
                onClick={() => onToggle(true)}
                className={`text-xs font-medium transition-colors ${!stealthOn ? 'text-blue-300' : 'text-gray-400 hover:text-gray-200'}`}
              >
                Identified <span className="font-mono text-[11px] opacity-80">(X-ShakerScan-Run)</span>
              </button>
              <button
                type="button"
                role="switch"
                aria-checked={stealthOn}
                aria-label="Toggle Stealth mode"
                disabled={loading || saving}
                onClick={() => onToggle(stealthOn)}
                className={`relative inline-flex h-7 w-14 shrink-0 cursor-pointer items-center rounded-full border transition-colors focus:outline-none focus:ring-2 focus:ring-blue-500/60 disabled:cursor-not-allowed disabled:opacity-50 ${
                  stealthOn
                    ? 'border-emerald-400/50 bg-emerald-500/80'
                    : 'border-blue-400/40 bg-blue-600/40'
                }`}
              >
                <span
                  aria-hidden="true"
                  className={`pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow-md transition-transform duration-200 ${
                    stealthOn ? 'translate-x-7' : 'translate-x-1'
                  }`}
                />
              </button>
              <button
                type="button"
                disabled={loading || saving}
                onClick={() => onToggle(false)}
                className={`text-xs font-medium transition-colors ${stealthOn ? 'text-emerald-300' : 'text-gray-400 hover:text-gray-200'}`}
              >
                Stealth mode
              </button>
            </div>
            <span className="text-[11px] text-gray-400">
              {saving ? 'Saving…' : stealthOn ? 'Browser headers & TLS · no X-ShakerScan-*' : 'Attribution headers on'}
            </span>
          </div>
          <p className="mt-2 text-xs leading-5 text-gray-400">
            {stealthOn
              ? 'Omits all X-ShakerScan-* headers, uses a coherent desktop Chrome User-Agent, Accept/Sec-Fetch headers, HTTP/2 TLS fingerprint, and neutral probe paths (not-found-…).'
              : 'Sends X-ShakerScan-Run and scanner attribution tokens so WAFs, SIEMs, and origin logs can attribute authorized security tests.'}
          </p>
        </div>
      )}
      {known && status && !loading && (
        <div className="mt-4 grid gap-5 text-xs md:grid-cols-2">
          <div className="min-w-0">
            <div className="flex items-center justify-between gap-2">
              <h4 className="font-medium text-gray-200">Header preview</h4>
              <CopyButton text={status.header} label="Copy header name">Copy name</CopyButton>
            </div>
            <dl className="mt-2 space-y-3 rounded-md border border-gray-800 bg-gray-950 p-3">
              {['scan', 'hunt'].map(kind => (
                <div key={kind}>
                  <dt className="mb-1 text-gray-400">{kind === 'scan' ? 'Scan or retest' : 'Hunt'}</dt>
                  <dd className="break-all font-mono text-blue-300">{status.header}: {kind}:&lt;id&gt;</dd>
                </div>
              ))}
            </dl>
            <p className="mt-2 leading-5 text-gray-400">
              {status.enabled ? 'Match the run ID in server logs to a scan or hunt.' : 'Examples only. The run header is disabled by default on this API (Stealth mode).'}
            </p>
          </div>
          <div>
            <h4 className="font-medium text-gray-200">Tool coverage when enabled</h4>
            <dl className="mt-2 space-y-2 leading-5 text-gray-300">
              <div>
                <dt className="text-gray-400">Run header · engine HTTP clients and curl</dt>
                <dd>User-Agent suffix · {agentLabels[status.user_agent]}</dd>
              </div>
              <div>
                <dt className="text-gray-400">Run header · tool’s own User-Agent</dt>
                <dd>{status.external_tools.map(tool => toolNames[tool] ?? tool).join(', ')}</dd>
              </div>
              <div className="flex flex-wrap gap-x-2"><dt className="text-gray-400">No run header</dt><dd>Playwright</dd></div>
              <div className="flex flex-wrap gap-x-2"><dt className="text-gray-400">Network and TLS checks</dt><dd>nmap, naabu, tlsx · N/A</dd></div>
            </dl>
          </div>
        </div>
      )}
    </section>
  )
}
