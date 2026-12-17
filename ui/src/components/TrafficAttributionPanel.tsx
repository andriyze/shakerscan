import type { AutomationSettings } from '@/lib/api'
import { CopyButton } from '@/components/CopyButton'
import { ToggleField } from '@/components/ui'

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
  const state = loading ? 'Loading…' : !known ? 'Unavailable' : status?.enabled ? 'Enabled' : 'Disabled'
  const color = !known || loading ? 'bg-gray-800 text-gray-300'
    : status?.enabled ? 'bg-green-500/10 text-green-300' : 'bg-amber-500/10 text-amber-300'

  return (
    <section aria-labelledby="traffic-attribution" className="mt-4 rounded-lg border border-gray-800 bg-gray-950/30 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 id="traffic-attribution" className="text-sm font-medium text-gray-100">Traffic attribution</h3>
        <span role="status" className={`rounded-full px-2.5 py-1 text-xs font-medium ${color}`}>Run header · {state}</span>
      </div>
      <p className="mt-1 text-xs leading-5 text-gray-400">
        {loading ? 'Reading API settings…' : !known ? 'The API did not report traffic attribution settings.'
          : status?.enabled
            ? 'Default for new scans and hunts: send X-ShakerScan-Run for log attribution. Turn off for Stealth mode (browser headers, no X-ShakerScan-* headers). Individual scans and hunts can override this.'
            : 'Stealth mode is active by default: X-ShakerScan-* headers are omitted and HTTP probes use standard desktop browser headers. Individual scans and hunts can still override this.'}
      </p>
      {known && status && !loading && onToggle && (
        <div className="mt-3">
          <ToggleField
            label="Send X-ShakerScan-Run header (turn off for Stealth mode)"
            description={status.enabled
              ? 'Identified mode: outbound requests include X-ShakerScan-Run and scanner User-Agent tokens.'
              : 'Stealth mode: omits X-ShakerScan-* headers, uses a standard browser User-Agent and Accept headers, and neutralizes scanner probe host/path names.'}
            checked={status.enabled}
            disabled={loading || saving}
            onChange={onToggle}
            className="p-3"
          />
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
