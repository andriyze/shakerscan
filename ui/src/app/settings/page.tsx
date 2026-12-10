import AISettingsPanel from '@/components/AISettingsPanel'
import EvidenceRetentionPanel from '@/components/EvidenceRetentionPanel'
import PolicyProfilesPanel from '@/components/PolicyProfilesPanel'
import ScanExecutionSettingsPanel from '@/components/ScanExecutionSettingsPanel'
import ThreatIntelligencePanel from '@/components/ThreatIntelligencePanel'
import WorkerPoolsPanel from '@/components/WorkerPoolsPanel'
import Link from '@/components/WorkspaceLink'
import { Boxes, Cpu, FileArchive, Radio, Server, ShieldCheck, Sparkles } from 'lucide-react'
import { PageHeader, Tabs } from '@/components/ui'

type SettingsSection = 'automation' | 'ai' | 'intelligence' | 'policies' | 'workers' | 'evidence'

const SECTIONS: Array<{ id: SettingsSection; label: string }> = [
  { id: 'automation', label: 'Automation' },
  { id: 'ai', label: 'AI & verification' },
  { id: 'intelligence', label: 'Threat intelligence' },
  { id: 'policies', label: 'Release policies' },
  { id: 'workers', label: 'Worker pools' },
  { id: 'evidence', label: 'Evidence & retention' },
]

function IntroBanner({ icon, title, text }: { icon: React.ReactNode; title: string; text: string }) {
  return (
    <div className="flex items-start gap-3 rounded-lg border border-gray-800 bg-gray-900/60 px-4 py-3">
      <span className="mt-0.5 shrink-0">{icon}</span>
      <div>
        <p className="text-sm font-medium text-gray-100">{title}</p>
        <p className="mt-1 text-xs leading-5 text-gray-500">{text}</p>
      </div>
    </div>
  )
}

export default async function SettingsPage({
  searchParams,
}: {
  searchParams: Promise<{ section?: string }>
}) {
  const params = await searchParams
  const requestedSection = params.section
  const activeSection: SettingsSection = SECTIONS.some((section) => section.id === requestedSection)
    ? (requestedSection as SettingsSection)
    : 'automation'

  return (
    <div className="space-y-6">
      <PageHeader
        title="Settings"
        description="Organization-wide defaults, AI verification, release policies, worker readiness, and evidence administration."
      />

      {/* Tabs is inline-flex: Tailwind v4's space-y puts the gap on the preceding sibling,
          where PageHeader's own mb-6 overrides it, so keep the strip's top gap explicitly. */}
      <Tabs
        ariaLabel="Settings sections"
        className="mt-6"
        active={activeSection}
        items={SECTIONS.map((section) => ({
          key: section.id,
          label: section.label,
          href: `/settings?section=${section.id}`,
        }))}
      />

      {activeSection === 'automation' ? (
        <section aria-label="Scanning and coverage defaults" className="space-y-4">
          <IntroBanner
            icon={<Cpu className="h-5 w-5 text-blue-400" />}
            title="Changes save immediately"
            text="These controls save as soon as you change them. They affect new work only unless the control says otherwise."
          />
          <ScanExecutionSettingsPanel />
        </section>
      ) : activeSection === 'ai' ? (
        <section aria-label="AI provider and verification" className="space-y-4">
          <IntroBanner
            icon={<Sparkles className="h-5 w-5 text-purple-400" />}
            title="Review, then save"
            text="Provider changes are applied only after you select Save. Start with Basic; advanced controls are optional."
          />
          <AISettingsPanel />
        </section>
      ) : activeSection === 'intelligence' ? (
        <section aria-label="Threat intelligence and Cloudflare Zero Wire" className="space-y-4">
          <IntroBanner
            icon={<Radio className="h-5 w-5 text-sky-400" />}
            title="Verified offline advisory intelligence"
            text="Inspect every Cloudflare Radar Zero Wire briefing and CVE in the loaded snapshot, toggle matching sources, or install a newer Ed25519-signed bundle without restarting."
          />
          <ThreatIntelligencePanel />
        </section>
      ) : activeSection === 'policies' ? (
        <section aria-label="Release policies" className="space-y-4">
          <IntroBanner
            icon={<ShieldCheck className="h-5 w-5 text-emerald-400" />}
            title="Release gate policies"
            text="Define severity blocking thresholds and exception expiry windows used by CI/CD gates and AI Gate decisions."
          />
          <PolicyProfilesPanel />
        </section>
      ) : activeSection === 'workers' ? (
        <section aria-label="Worker pool readiness" className="space-y-4">
          <IntroBanner
            icon={<Server className="h-5 w-5 text-sky-400" />}
            title="Worker pools"
            text="Readiness is tracked independently for every release image and execution boundary."
          />
          <WorkerPoolsPanel />
        </section>
      ) : (
        <section aria-label="Evidence and retention administration" className="space-y-4">
          <IntroBanner
            icon={<FileArchive className="h-5 w-5 text-amber-400" />}
            title="Evidence export and retention"
            text="Export portable evidence bundles or preview and run target-scoped retention cleanup. Per-finding proof stays on Findings and Hunts."
          />
          <EvidenceRetentionPanel />
          <div className="rounded-lg border border-gray-800 bg-gray-900/40 p-4">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-gray-400">Advanced diagnostics</h3>
            <p className="mt-1 text-xs text-gray-500">
              Low-level inspection pages for maintainers and troubleshooting.
            </p>
            <div className="mt-3 flex flex-wrap gap-3">
              <Link
                href="/evidence"
                className="inline-flex items-center gap-1.5 rounded-md border border-gray-700 bg-gray-900 px-3 py-1.5 text-xs font-medium text-gray-200 hover:bg-gray-800"
              >
                <FileArchive className="h-3.5 w-3.5 text-gray-400" />
                Raw evidence log
              </Link>
              <Link
                href="/settings/arsenal"
                className="inline-flex items-center gap-1.5 rounded-md border border-gray-700 bg-gray-900 px-3 py-1.5 text-xs font-medium text-gray-200 hover:bg-gray-800"
              >
                <Boxes className="h-3.5 w-3.5 text-gray-400" />
                Command Arsenal (developer schemas)
              </Link>
            </div>
          </div>
        </section>
      )}
    </div>
  )
}
