import type { TrafficIdentityMode, TrafficIdentityStatus } from '@/lib/api'
import { CopyButton } from '@/components/CopyButton'
import { ToggleField } from '@/components/ui'

const toolNames: Record<string, string> = {
  nuclei: 'Nuclei', katana: 'Katana', katana_headless: 'Katana (headless)', dalfox: 'Dalfox',
}

const agentLabels = { default: 'ShakerScan', custom: 'Custom token', none: 'No token', browser: 'Browser' }

export default function TrafficAttributionPanel({ status, loading, saving = false, onModeChange }: {
  status: TrafficIdentityStatus | undefined
  loading: boolean
  saving?: boolean
  onModeChange?: (mode: TrafficIdentityMode) => void
}) {
  const known = typeof status?.enabled === 'boolean'
  const stealth = known && (status?.stealth ?? !status?.enabled)
  const locked = Boolean(status?.locked_by_environment)
  // An engine older than the stealth switch reports no mode: show it, but it cannot be changed here.
  const switchable = known && typeof status?.mode === 'string' && Boolean(onModeChange)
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
          : switchable ? 'Applies to Scans submitted and Hunt actions started from now on. A Scan can still choose its own with options.traffic_attribution.'
            : 'This read-only view shows the API default. Individual scans and workers can differ.'}
      </p>
      {switchable && !loading && (
        <ToggleField
          label="Stealth mode"
          description={locked
            ? 'Locked on by SHAKERSCAN_TRAFFIC_ATTRIBUTION=off in the engine environment.'
            : stealth
              ? 'No X-ShakerScan headers. Every User-Agent that names a bot, scanner or tool is replaced with a browser’s.'
              : 'Off: every request names its run in the X-ShakerScan-Run header so the target’s security team can recognise authorized testing.'}
          checked={stealth}
          disabled={saving || locked}
          onChange={next => onModeChange?.(next ? 'stealth' : 'attributed')}
          className="mt-3 p-3"
        >
          {stealth && status?.stealth_user_agent && (
            <span className="mt-2 block break-all font-mono text-[11px] text-gray-500">User-Agent: {status.stealth_user_agent}</span>
          )}
        </ToggleField>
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
              {status.enabled ? 'Match the run ID in server logs to a scan or hunt.'
                : stealth && switchable ? 'Examples only. Stealth mode sends no X-ShakerScan header.'
                  : 'Examples only. The run header is disabled by default on this API.'}
            </p>
          </div>
          <div>
            <h4 className="font-medium text-gray-200">Tool coverage when enabled</h4>
            <dl className="mt-2 space-y-2 leading-5 text-gray-300">
              <div>
                <dt className="text-gray-400">Run header · engine HTTP clients and curl</dt>
                <dd>{status.user_agent === 'browser' ? 'User-Agent · a browser’s, no suffix' : `User-Agent suffix · ${agentLabels[status.user_agent] ?? status.user_agent}`}</dd>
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
