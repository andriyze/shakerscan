'use client'

import { useEffect, useState } from 'react'
import { BEFORE_PALETTE_NAVIGATION } from '@/lib/commandPalette'
import { FolderSearch, Inbox } from 'lucide-react'
import Link from '@/components/WorkspaceLink'
import { CardSkeleton, EmptyState, ErrorState, LastUpdated, PageHeader, buttonClasses, Select } from '@/components/ui'
import { SectionTabs, type SectionTab } from '@/components/ui/SectionTabs'
import { useUrlFilters } from '@/lib/useUrlFilters'
import { isTargetId } from '@/lib/targetSearchModel.mjs'
import { targetChoiceLabel } from '@/lib/targetChoices'
import { workspaceExtensions } from '@/lib/workspaceCapabilities'
import { InvestigationTargets } from './InvestigationTargets'
import { InvestigationNotes, useInvestigationDrafts } from './InvestigationNotes'
import { DecisionQueue, FeedNotice } from './OperatorInbox'
import { InvestigationRecords, InvestigationScope } from './InvestigationRecords'
import { useInvestigation } from './useInvestigation'
import { AssessmentReview } from './AssessmentReview'

export function InvestigationWorkspace() {
  const { filters, setFilters } = useUrlFilters<{ target?: string; tab?: string }>()
  const targetId = isTargetId(filters.target) ? filters.target.toLowerCase() : undefined
  const drafts = useInvestigationDrafts()
  useEffect(() => {
    // The same workspace keeps drafts across tabs and targets. Leaving destroys them.
    const confirmLeave = (event: Event) => {
      if (!drafts.size || (event as CustomEvent<string>).detail.split('?')[0] === '/investigations') return
      if (!window.confirm('Leave Investigations and discard unsaved notes?')) event.preventDefault()
    }
    window.addEventListener(BEFORE_PALETTE_NAVIGATION, confirmLeave)
    return () => window.removeEventListener(BEFORE_PALETTE_NAVIGATION, confirmLeave)
  }, [drafts])
  const campaigns = workspaceExtensions().pages.some(page => page.id === 'campaigns')

  return <div>
    <PageHeader title="Investigations" icon={<FolderSearch />} className="no-print"
      description="Follow a target across Scans and Hunts, review its evidence and prepare a report."
      actions={<>{campaigns && <Link href="/ext/campaigns" className={buttonClasses('secondary', 'sm')}>Campaigns</Link>}
        <Link href="/inbox" className={buttonClasses('secondary', 'sm')}><Inbox className="h-4 w-4" />Operator inbox</Link></>} />
    <div className="grid min-w-0 items-start gap-4 lg:grid-cols-[14rem_minmax(0,1fr)] print:block">
      <InvestigationTargets targetId={targetId} select={id => setFilters({ target: id, kind: undefined })} />
      {targetId ? <TargetWorkspace key={targetId} targetId={targetId} drafts={drafts}
        requestedTab={filters.tab} selectTab={tab => setFilters({ tab, kind: undefined })} />
        : filters.target ? <ErrorState message="Invalid target reference. Choose a target from the list." />
        : <EmptyState message="Choose a target" hint="You can search by name or host, including archived targets."
            action={{ label: 'Open target inventory', href: '/targets' }} />}
    </div>
  </div>
}

function TargetWorkspace({ targetId, requestedTab, selectTab, drafts }: {
  targetId: string; requestedTab?: string; selectTab: (tab: string) => void; drafts: ReturnType<typeof useInvestigationDrafts>
}) {
  const { data, access, refresh, error } = useInvestigation(targetId)
  const [status, setStatus] = useState('all')
  if (!data) return error ? <ErrorState message="Could not open investigation." onRetry={refresh} /> : <CardSkeleton count={3} />
  const { asset } = data
  const target = asset?.origins?.find(origin => origin.id === targetId)
    || (asset?.target.id === targetId ? asset.target : null)
  if (!target || (asset?.requested_target_id && asset.requested_target_id !== targetId)) {
    return <ErrorState message="This target could not be confirmed. Check your access or select another target." onRetry={refresh} />
  }
  const { label, description } = targetChoiceLabel(target)
  const tabs: SectionTab[] = []
  if (access.timeline) tabs.push({ key: 'timeline', label: 'Timeline' })
  if (access.scans) tabs.push({ key: 'scans', label: 'Scans' })
  if (access.hunts) tabs.push({ key: 'hunts', label: 'Hunts' })
  if (access.findings) tabs.push({ key: 'findings', label: 'Findings' })
  tabs.push(
    { key: 'decisions', label: 'Decisions', badge: data.queue.length || undefined, badgeTone: 'warning' },
    { key: 'notes', label: 'Notes' },
    { key: 'review', label: 'Report preview' },
  )
  const tab = tabs.find(item => item.key === requestedTab)?.key ?? tabs[0].key
  const records = {
    ...data,
    scans: data.scans.filter(row => status === 'all' || (status === 'completed' ? row.status === 'completed' : ['running', 'pending', 'queued'].includes(row.status))),
    hunts: data.hunts.filter(row => status === 'all' || (status === 'completed' ? Boolean(row.completed_at) && !['failed', 'cancelled'].includes(row.status) : !row.completed_at && ['created', 'active', 'awaiting_planner'].includes(row.status))),
  }
  return <div className="min-w-0 space-y-4">
    <div className="no-print flex flex-wrap items-start justify-between gap-2">
      <div className="min-w-0">
        <h2 className="wrap-anywhere text-lg font-semibold text-white">{label}{!target.is_active && ' · Archived'}</h2>
        {description && <p className="mt-1 wrap-anywhere text-sm text-gray-400">{description}</p>}
      </div>
      <LastUpdated updatedAt={data.updatedAt} onRefresh={refresh} />
    </div>
    <div className="no-print space-y-2">
      {Boolean(error) && <ErrorState message="Refresh failed. Displaying previously loaded records." onRetry={refresh} />}
      <FeedNotice data={data} refresh={refresh} />
    </div>
    <div className={`grid min-w-0 items-start gap-4 print:block ${tab !== 'review' ? '2xl:grid-cols-[minmax(0,1fr)_15rem]' : ''}`}>
      <div className="min-w-0">
        <SectionTabs id="investigation" tabs={tabs} active={tab} onChange={selectTab} ariaLabel="Investigation sections" />
        <section role="tabpanel" id={`investigation-panel-${tab}`} aria-labelledby={`investigation-tab-${tab}`} className="mt-4 min-w-0">
          {tab === 'review' ? <AssessmentReview targetId={targetId} />
            : tab === 'notes' ? <InvestigationNotes targetId={targetId} drafts={drafts} />
            : tab === 'decisions' ? <DecisionQueue data={data} compact />
            : <>
              {(tab === 'scans' || tab === 'hunts') && <div className="mb-3">
                <Select aria-label="Run status" fullWidth={false} value={status} onChange={event => setStatus(event.target.value)}>
                  <option value="all">All recent runs</option>
                  <option value="active">Active</option>
                  <option value="completed">Completed</option>
                </Select>
              </div>}
              <InvestigationRecords targetId={targetId} tab={tab} data={records} />
            </>}
        </section>
      </div>
      {tab !== 'review' && <InvestigationScope data={data} targetId={targetId} />}
    </div>
  </div>
}
