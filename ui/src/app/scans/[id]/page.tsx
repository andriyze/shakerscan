'use client'

import { pathSegment } from '@/lib/apiPath.mjs'
import { CopyButton } from '@/components/CopyButton'
import { useEffect, useMemo, useState, Suspense, useRef } from 'react'
import { usePoll } from '@/lib/usePoll'
import { isAbortError, isNotFoundError } from '@/lib/fetchLayer.mjs'
import { useParams, useRouter, useSearchParams } from 'next/navigation'
import Link from '@/components/WorkspaceLink'
import { API_URL, getScan, getScans, getScanLogs, getDeviceScanActivity, getHealth, getFindingsPage, getScanDeploymentDecision, getTargetPosture, replayAiScan, getAiScanCampaignHistory, formatDuration, formatDate, type AiScanCampaignHistory, type DeploymentDecision, type Finding, type TargetPosture } from '@/lib/api'
import { TargetPostureCard } from '@/components/TargetPostureCard'
import { SEVERITY_BADGE_STYLES, SEVERITY_LEVELS, type SeverityLevel } from '@/lib/constants'
import { Card, ErrorState, PageHeader, RecordNotFound, gradeTextColor } from '@/components/ui'
import ReportView, { ReportDownloads } from '@/components/ReportView'
import FindingCard from '@/components/FindingCard'
import { SectionTabPanel, SectionTabs, useSectionTab, type SectionTab } from '@/components/ui/SectionTabs'
import HttpArchiveExport from '@/components/HttpArchiveExport'
import { DeleteRecordsButton } from '@/components/lifecycle/DeleteRecordsButton'
import { buildAiGateCampaignReview, type AiGateCampaignReview } from '@/lib/aiGateCampaign'
import { deviceActivityLogLines, deviceScorePresentation } from '@/lib/deviceScanPresentation.mjs'
import { assuranceClass, scanAssurance } from '@/lib/assurance.mjs'
import { normalizeParentCoverage } from '@/lib/deferredWorkContracts'
import { boundedDisplayText } from '@/lib/targetChoices'
import { buildFindingLinkageIndex, linkedPersistedFinding } from '@/lib/findingLinkage'
import { blockerOrigin, blockerProvenanceText, carriedOverFromDecision, carriedSourceText, carriedOverSummary, domainRatePresentation, groupScanFindings, queueWaitPresentation, isProvenFinding, reconciledScanFindings, releaseLine, scanFindingCounts, scanFindingCountsText, scanLogEntry, scanPhasePresentation, scanResultPresentation, scanStepLabel, scanStepStatusLabel } from '@/lib/scanDetailPresentation.mjs'
import { checkFamilyLabel } from '@/lib/checkFamilyLabel'
import { emptyScanLogState, mergeScanLogReply } from '@/lib/scanLogDelta.mjs'
import { isDiscoveryRun } from '@/lib/discoveryRun.mjs'
import { scanCountLine } from '@/lib/scanCountLine.mjs'
import { releaseProfileReason } from '@/lib/releaseProfile.mjs'
import { scanFailureRecommendation } from '@/lib/scanFailureRecommendation'
import { failedScanHeadline } from '@/lib/authorizationStop'
import { scrollBehavior } from '@/lib/motion.mjs'

const SCAN_REPORT_TABS = ['findings', 'posture', 'coverage', 'release', 'activity']

function formatScanTypeLabel(scan: any): string {
  if (scan?.scan_type === 'ai_gate' || scan?.run_kind?.startsWith('ai_')) {
    return 'AI Gate'
  }
  if (scan?.scan_type === 'scan' || scan?.run_kind === 'web_dast') {
    return 'DAST'
  }
  return String(scan?.scan_type || '')
    .split('_')
    .filter(Boolean)
    .map((part: string) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(' ')
}

function countSeverities(scan: any): Record<SeverityLevel, number> {
  const counts: Record<SeverityLevel, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
  const findings = Array.isArray(scan?.result?.findings)
    ? scan.result.findings
    : Array.isArray(scan?.findings)
      ? scan.findings
      : []
  for (const finding of findings) {
    const severity = String(finding?.severity || 'info').toLowerCase()
    const key = (SEVERITY_LEVELS as readonly string[]).includes(severity)
      ? (severity as SeverityLevel)
      : 'info'
    counts[key] += 1
  }
  return counts
}

function formatPct(value: any): string {
  const n = typeof value === 'number' ? value : Number(value)
  if (!Number.isFinite(n)) return '0%'
  return `${Math.round(Math.max(0, Math.min(1, n)) * 100)}%`
}

function coverageNumber(value: any): number {
  const n = typeof value === 'number' ? value : Number(value)
  return Number.isFinite(n) ? n : 0
}

function formatShardFamily(value: any): string {
  const raw = String(value || 'all').toLowerCase()
  if (!raw || raw === 'all') return 'All families'
  if (raw === 'sqli') return 'SQLi'
  if (raw === 'xss') return 'XSS'
  return raw.replace(/_/g, ' ').toUpperCase()
}

function formatAttemptStatuses(statuses: any): string | null {
  if (!statuses || typeof statuses !== 'object') return null
  const entries = Object.entries(statuses)
    .map(([status, value]) => [status, Number(value)] as const)
    .filter(([, value]) => Number.isFinite(value) && value > 0)
  if (!entries.length) return null
  return entries
    .map(([status, value]) => `${value} ${status.replace(/_/g, ' ')}`)
    .join(' · ')
}

function formatRollupKeys(values: any, formatter: (value: string) => string = (value) => value): string {
  if (!values || typeof values !== 'object') return 'None'
  const keys = Object.keys(values).filter(Boolean)
  if (!keys.length) return 'None'
  const visible = keys.slice(0, 3).map(formatter).join(', ')
  return keys.length > 3 ? `${visible} +${keys.length - 3}` : visible
}

function CoverageMetric({ label, value, accent = 'text-white' }: { label: string; value: any; accent?: string }) {
  return (
    <div className="rounded-sm border border-gray-800 bg-gray-950/50 p-3">
      <div className={`text-lg font-semibold ${accent}`}>{value}</div>
      <div className="mt-0.5 text-xs text-gray-500">{label}</div>
    </div>
  )
}

type ScanLogFilter = 'key' | 'all' | 'warnings' | 'findings'

function scanLogTone(kind: string): string {
  switch (kind) {
    case 'error': return 'border-red-500/30 bg-red-500/5 text-red-100'
    case 'warning': return 'border-amber-500/30 bg-amber-500/5 text-amber-100'
    case 'finding': return 'border-fuchsia-500/30 bg-fuchsia-500/5 text-fuchsia-100'
    case 'milestone': return 'border-blue-500/25 bg-blue-500/5 text-blue-100'
    default: return 'border-transparent text-gray-300'
  }
}

function scanLogBadgeTone(kind: string): string {
  switch (kind) {
    case 'error': return 'bg-red-500/15 text-red-300'
    case 'warning': return 'bg-amber-500/15 text-amber-300'
    case 'finding': return 'bg-fuchsia-500/15 text-fuchsia-300'
    case 'milestone': return 'bg-blue-500/15 text-blue-300'
    default: return 'bg-gray-800 text-gray-400'
  }
}

// Active rows loaded for the carried-over summary. Past this, history is reported partial.
// One page of the target's earlier active findings (never a loop over all of them).
const HISTORY_PAGE_SIZE = 200
const SCAN_REFRESH_MS = 5000
// Unchanged log tail: re-read every 5 s x 1, 2, 4, then at most 6 (30 s).
const LOG_MAX_SKIP = 6

// What qualifies a run's conclusion: posture weaknesses, coverage gaps, unfinished families,
// families with no candidates, and assurance gaps. Counted on the verdict, listed in Coverage.
function scanResultLimits(resultPresentation: any, assurance: any) {
  const assuranceGaps: string[] = (assurance?.gaps || [])
    .filter((gap: string) => gap !== 'required work did not finish'
      && !(gap === 'coverage beyond recon was absent or incomplete' && resultPresentation.incompleteFamilies.length))
  const limitCount = (resultPresentation.missingHeaders.length > 0 ? 1 : 0)
    + resultPresentation.coverageGapReasons.length
    + (resultPresentation.incompleteFamilies.length > 0 ? 1 : 0)
    + (resultPresentation.candidateGapFamilies.length > 0 ? 1 : 0)
  const hasLimits = resultPresentation.coverageIncomplete || resultPresentation.missingHeaders.length > 0
  return { assuranceGaps, limitCount, hasLimits }
}

function ScanVerdictCard({ scan, buildVersion, buildFingerprint, decision, targetFindings = [], historyState = 'ready', onShowLimits }: {
  scan: any; buildVersion?: string | null; buildFingerprint?: string | null
  decision?: DeploymentDecision | null; targetFindings?: any[]; historyState?: 'loading' | 'error' | 'ready' | 'partial'
  onShowLimits?: () => void
}) {
  const severityCounts = countSeverities(scan)
  const severityEntries = SEVERITY_LEVELS
    .map((severity) => [severity, severityCounts[severity]] as const)
    .filter(([, count]) => count > 0)
  const scorePresentation = deviceScorePresentation(scan)
  const assurance = scanAssurance(scan)
  const quota = domainRatePresentation(scan)
  const hasGrade = Boolean(scorePresentation.grade)
  const hasScore = typeof scorePresentation.score === 'number'
  const scanTypeLabel = formatScanTypeLabel(scan)
  // A discovery run maps the target with active testing off: it is headed as that, not as a DAST scan.
  const discoveryRun = isDiscoveryRun(scan)
  // The headline, the release line, the severity chips and the Findings tab each give a count of
  // this run's findings; this line says how they relate.
  const countLine = scanCountLine(scan)
  const duration = scan.duration_seconds ? formatDuration(scan.duration_seconds) : null
  const scanVersion: string | null = scan?.result?.scanner_version || null
  const scanFingerprint: string | null =
    scan?.result?.build_fingerprint || scan?.result?.scan_metadata?.build_fingerprint || null
  // Red when the scan ran on a different build than the API currently serves
  // (stale image/worker). Prefer the source-tree fingerprint — it catches stale
  // 'dev' images that the version label can't — and fall back to the label.
  const versionMismatch = Boolean(
    (scanFingerprint && buildFingerprint && scanFingerprint !== buildFingerprint) ||
    (!scanFingerprint && scanVersion && buildVersion && scanVersion !== buildVersion)
  )
  const resultPresentation = scanResultPresentation(scan, assurance)
  const scoreProjection = scan?.result?.result?.score_projection
  const weakAssurance = ['none', 'weak', 'limited'].includes(String(assurance?.band || 'none'))
  const observedRiskColor = weakAssurance ? 'text-gray-200' : gradeTextColor(scorePresentation.grade)
  const conclusionTone = resultPresentation.tone === 'danger'
    ? 'border-red-500/30 bg-red-500/10'
    : resultPresentation.tone === 'warning'
      ? 'border-amber-500/30 bg-amber-500/10'
      : 'border-blue-500/25 bg-blue-500/10'
  const scopeSummary = [
    resultPresentation.budgetProfile !== 'unknown' ? `${resultPresentation.budgetProfile} budget` : null,
    resultPresentation.activeTesting ? 'active testing' : 'passive checks',
  ].filter(Boolean).join(' · ')
  // The deployment decision carries the server's carried-over summary, computed next to the
  // gate over the target's complete active set. The client computation is the fallback for
  // an API that does not send one yet.
  const carried = carriedOverFromDecision(decision) ?? carriedOverSummary(scan, targetFindings, historyState)
  const release = releaseLine(decision, scan?.id, resultPresentation.confirmedCount)
  const releaseClass = release?.tone === 'block'
    ? 'bg-red-900/50 text-red-200'
    : release?.tone === 'allow'
      ? 'bg-green-900/50 text-green-200'
      : 'bg-amber-900/50 text-amber-200'
  const { limitCount, hasLimits } = scanResultLimits(resultPresentation, assurance)

  return (
    <Card className="mb-6 overflow-hidden p-0">
      <section className={`border-b p-6 ${conclusionTone}`} aria-labelledby="scan-conclusion-heading">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="max-w-3xl">
            <p className="text-xs font-semibold uppercase tracking-wide text-gray-400">
              {discoveryRun ? 'Discovery run conclusion' : 'Run conclusion'}
            </p>
            <h2 id="scan-conclusion-heading" className="mt-2 text-2xl font-semibold text-white">
              {resultPresentation.headline}
            </h2>
            <p className="mt-2 text-sm text-gray-300">{resultPresentation.explanation}</p>
            {release && (
              <p className="mt-3 flex flex-wrap items-center gap-2 text-sm text-gray-200" data-testid="release-line">
                <span className={`rounded-sm px-2 py-0.5 text-xs font-semibold uppercase ${releaseClass}`}>{release.verdict.replace(/_/g, ' ')}</span>
                <span>{release.text}</span>
              </p>
            )}
            {countLine && (
              <p className="mt-3 text-sm text-gray-300" data-testid="scan-count-line">{countLine}</p>
            )}
            <p className={`mt-3 text-sm font-medium ${resultPresentation.confidenceTone === 'qualified' ? 'text-amber-200' : assuranceClass(assurance?.band)}`}>
              {resultPresentation.confidence}
            </p>
            {resultPresentation.nextSteps.length > 0 && (
              <div className="mt-4 flex flex-wrap items-center gap-2" data-testid="next-steps">
                <span className="text-xs font-semibold uppercase tracking-wide text-gray-400">Next</span>
                {resultPresentation.nextSteps.map((step: { key: string; label: string; href: string }) => (
                  <Link
                    key={step.key}
                    href={step.href}
                    className="rounded-sm border border-blue-400/40 bg-blue-500/10 px-3 py-1 text-xs font-medium text-blue-100 hover:bg-blue-500/20"
                  >
                    {step.label} →
                  </Link>
                ))}
              </div>
            )}
          </div>
          <div className="text-right text-xs text-gray-500">
            {discoveryRun
              ? <p className="text-sm text-gray-300" data-testid="scan-kind">Discovery run</p>
              : scanTypeLabel && <p className="text-sm text-gray-300" data-testid="scan-kind">{scanTypeLabel} scan</p>}
            {duration && <p className="mt-0.5">Completed in {duration}</p>}
            <p className="mt-0.5 capitalize">{scopeSummary}</p>
            {/* Whose traffic the findings describe is part of reading them, so it stays beside the conclusion. */}
            <p className={`mt-0.5 ${resultPresentation.authenticationRequested ? 'text-amber-200' : ''}`} data-testid="identity-assurance">
              <span className="sr-only">Identity assurance: </span>
              <span>{resultPresentation.authenticationAssurance}</span>
            </p>
          </div>
        </div>
      </section>

      <div className="grid gap-px bg-gray-800 sm:grid-cols-2 lg:grid-cols-4">
        <div className="bg-gray-950/80 p-4">
          <p className="text-xs font-semibold uppercase tracking-wide text-gray-500">Observed risk from this run</p>
          {scorePresentation.status === 'not_examined' ? (
            <p className="mt-2 text-lg font-semibold text-amber-200">Not examined</p>
          ) : scorePresentation.status === 'unavailable' ? (
            <p className="mt-2 text-sm font-medium text-amber-200">Risk score unavailable</p>
          ) : (
            <div className="mt-1 flex items-baseline gap-2">
              {hasGrade && <span className={`text-3xl font-bold ${observedRiskColor}`}>{scorePresentation.grade}</span>}
              {hasScore && <span className="text-sm text-gray-300">{scorePresentation.score}/100</span>}
            </div>
          )}
          <p className="mt-1 text-xs leading-5 text-gray-500" title={resultPresentation.scorePolicy ? `Scored by ${resultPresentation.scorePolicy}` : undefined}>
            {resultPresentation.notExamined
              ? 'No application response; no clean grade.'
              : resultPresentation.postureIncluded
              ? 'Findings and posture observed by this run.'
              : 'Findings observed by this run; this historical scoring policy may exclude posture deductions.'}
            {' '}This is not an overall safety or release score.
            {scoreProjection?.reason === 'historical_policy_preserved' && ' Historical output is preserved; it was not silently rescored.'}
          </p>
          {/* The conclusion already says when coverage qualifies the result; repeat it only when it does not. */}
          {scorePresentation.note && resultPresentation.confidenceTone === 'supporting' && (
            <p className="mt-1 text-xs text-amber-200/80">{scorePresentation.note}</p>
          )}
        </div>

        <div className="bg-gray-950/80 p-4">
          <p className="text-xs font-semibold uppercase tracking-wide text-gray-500">Examination strength</p>
          {assurance ? (
            <>
              <div className="mt-1 flex items-baseline gap-2">
                <span className={`text-3xl font-bold ${assuranceClass(assurance.band)}`}>{assurance.score}</span>
                <span className="text-sm text-gray-300">/100 · {assurance.label}</span>
              </div>
              <p className="mt-1 text-xs leading-5 text-gray-500">
                {resultPresentation.coverageIncomplete
                  ? resultPresentation.incompleteFamilies.length > 0
                    ? `Scores the work that ran; ${resultPresentation.incompleteFamilies.length} selected check ${resultPresentation.incompleteFamilies.length === 1 ? 'family' : 'families'} did not finish.`
                    : resultPresentation.candidateGapFamilies.length > 0
                      ? 'Scores the work that ran; some selected checks had no testable candidates.'
                      : 'Scores the work that ran; review the coverage limits below.'
                  : 'How much planned work, candidate testing, identity coverage and verification ran.'}
              </p>
            </>
          ) : (
            <p className="mt-2 text-sm text-gray-500">Coverage score unavailable</p>
          )}
        </div>

        <div className="bg-gray-950/80 p-4">
          <p className="text-xs font-semibold uppercase tracking-wide text-gray-500">This run found</p>
          <div className="mt-2 flex flex-wrap gap-1.5">
            {severityEntries.length > 0 ? severityEntries.map(([severity, count]) => (
              <Link
                key={severity}
                href={`/findings?scan_id=${scan.id}&severity=${severity}&freshness=all`}
                title={`View ${count} ${severity} finding${count === 1 ? '' : 's'} from this scan`}
                className={`inline-flex items-center gap-1.5 rounded-sm px-2 py-1 text-xs font-medium uppercase hover:ring-1 hover:ring-white/25 ${SEVERITY_BADGE_STYLES[severity]}`}
              >
                {count} {severity}
              </Link>
            )) : (
              <span className="text-sm text-gray-400">No findings reported</span>
            )}
          </div>
          <p className="mt-2 text-xs leading-5 text-gray-500">
            {resultPresentation.confirmedCount > 0
              ? `${resultPresentation.confirmedCount} material finding${resultPresentation.confirmedCount === 1 ? ' carries' : 's carry'} deterministic proof.`
              : resultPresentation.candidateCount > 0
                ? `${resultPresentation.candidateCount} material candidate${resultPresentation.candidateCount === 1 ? '' : 's'} still need verification.`
                : 'No confirmed medium, high, or critical finding in this run.'}
          </p>
        </div>

        <div className="bg-gray-950/80 p-4" data-testid="carried-over">
          <p className="text-xs font-semibold uppercase tracking-wide text-gray-500">Carried over</p>
          {carried.state === 'loading' ? (
            <p className="mt-2 text-sm text-gray-500">Loading target history…</p>
          ) : carried.state === 'error' ? (
            <p className="mt-2 text-sm text-amber-300">Target history unavailable; earlier findings were not checked.</p>
          ) : carried.count > 0 || !carried.complete ? (
            <>
              <div className="mt-2 flex flex-wrap items-center gap-1.5">
                <Link
                  href={`/findings?target_id=${scan.target_id}&status=active&freshness=all`}
                  className={`inline-flex items-center rounded-sm px-2 py-1 text-xs font-medium uppercase hover:ring-1 hover:ring-white/25 ${carried.highest ? SEVERITY_BADGE_STYLES[carried.highest as SeverityLevel] : 'bg-gray-800 text-gray-300'}`}
                >
                  {carried.complete ? '' : 'at least '}{carried.count} unresolved{carried.highest ? ` · up to ${carried.highest}` : ''}
                </Link>
              </div>
              <p className="mt-2 text-xs leading-5 text-gray-500">
                {carried.complete
                  ? `${carriedSourceText(carried)} and still open; this run did not observe them. They count toward the release decision.`
                  : 'Target history is incomplete: not every active finding could be loaded, so this is a lower bound and not an all-clear.'}
              </p>
            </>
          ) : (
            <>
              <p className="mt-2 text-sm text-gray-400">Nothing unresolved from earlier scans</p>
              <p className="mt-2 text-xs leading-5 text-gray-500">Every open finding on this target was observed in this run.</p>
            </>
          )}
        </div>
      </div>

      {(resultPresentation.testingWarning || quota?.kind === 'reduced' || hasLimits) && (
        <div className="space-y-2 border-t border-gray-800 px-4 py-3">
          {resultPresentation.testingWarning && (
            <p className="rounded-sm border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-200" data-testid="testing-warning">
              {resultPresentation.testingWarning}
            </p>
          )}
          {quota?.kind === 'reduced' && (
            <p className="rounded-sm border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-200" data-testid="domain-rate-notice">
              {quota.label}: {quota.description}
            </p>
          )}
          {hasLimits && (
            <button
              type="button"
              onClick={onShowLimits}
              className="text-left text-sm font-medium text-amber-200 hover:text-amber-100 focus:outline-hidden focus-visible:ring-2 focus-visible:ring-blue-500 rounded-sm"
              data-testid="limits-link"
            >
              What limits this result{limitCount > 0 ? ` (${limitCount})` : ''} →
            </button>
          )}
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-gray-800 bg-gray-950/70 px-5 py-3 text-xs text-gray-500">
        <span>Scan ID {scan.id}</span>
        <div className="text-right">
          {scanVersion && (
            <span
              className={`font-mono ${versionMismatch ? 'font-semibold text-red-400' : ''}`}
              title={versionMismatch
                ? `This scan ran on build ${scanVersion}, but the current build is ${buildVersion}. Re-scan for current detector behavior.`
                : `Scanner build ${scanVersion}`}
            >
              {versionMismatch ? '⚠ ' : ''}scanner {scanVersion}
              {versionMismatch && scanVersion === buildVersion && scanFingerprint && buildFingerprint
                ? ` · build ${scanFingerprint.slice(0, 8)} ≠ ${buildFingerprint.slice(0, 8)}`
                : versionMismatch ? ` ≠ ${buildVersion}` : ''}
            </span>
          )}
          {(() => {
            const staleAtSubmit = Number((scan?.options as any)?.stale_worker_count_at_submit || 0)
            const fleetAtSubmit = Number((scan?.options as any)?.worker_fleet_size_at_submit || 0)
            return staleAtSubmit > 0 ? (
              <span className="ml-3 font-mono text-amber-400" title="Some workers were build-stale when this scan was submitted.">
                ⚠ {staleAtSubmit}/{fleetAtSubmit} workers stale at submit
              </span>
            ) : null
          })()}
        </div>
      </div>
    </Card>
  )
}

// The Coverage tab's opening panel: how the run was configured and everything that limits
// its conclusion. The verdict card counts the limits and links here.
function ScanRunLimitsPanel({ scan }: { scan: any }) {
  const assurance = scanAssurance(scan)
  const resultPresentation = scanResultPresentation(scan, assurance)
  const { assuranceGaps, limitCount } = scanResultLimits(resultPresentation, assurance)
  return (
    <Card className="mb-6 p-0">
      <h2 className="border-b border-gray-800 px-4 py-3 text-sm font-semibold text-gray-200">Run details and limits</h2>
      <div className="space-y-3 p-4">
        <dl className="flex flex-wrap gap-x-5 gap-y-1 text-xs text-gray-400">
          <div><dt className="inline text-gray-500">Budget </dt><dd className="inline text-gray-200">{resultPresentation.budgetProfile}</dd></div>
          <div><dt className="inline text-gray-500">Testing </dt><dd className="inline text-gray-200">{resultPresentation.testingSummary}</dd></div>
          <div><dt className="inline text-gray-500">HTTP requests used </dt><dd className="inline text-gray-200">{resultPresentation.requestCount === null ? 'Unavailable' : resultPresentation.requestCount.toLocaleString()}</dd></div>
          {resultPresentation.resolvedFamilies.length > 0 && (
            <div><dt className="inline text-gray-500">Selected check families </dt><dd className="inline text-gray-200">{resultPresentation.resolvedFamilies.map((family: string) => checkFamilyLabel(family)).join(', ')}</dd></div>
          )}
          {resultPresentation.templateWindows && (
            <div data-testid="template-windows"><dt className="inline text-gray-500">Active template windows </dt><dd className="inline text-gray-200">{resultPresentation.templateWindows.detail}</dd></div>
          )}
        </dl>
        {(resultPresentation.coverageIncomplete || resultPresentation.missingHeaders.length > 0) && (
          <details
            className="rounded-lg border border-amber-500/30 bg-amber-500/10"
            data-testid="coverage-gaps"
            open
          >
            <summary className="cursor-pointer px-3 py-2 text-sm font-medium text-amber-200">
              What limits this result{limitCount > 0 ? ` (${limitCount})` : ''}
            </summary>
            <ul className="space-y-1 px-3 pb-3 text-xs leading-5 text-amber-100/80">
              {resultPresentation.missingHeaders.length > 0 && (
                <li>
                  • <span className="font-medium text-amber-100">Baseline posture needs attention</span>: missing {resultPresentation.missingHeaders.join(', ')}.
                  {resultPresentation.postureIncluded
                    ? ` These deterministic weaknesses reduced the observed-risk score${resultPresentation.posturePenalty !== null ? ` by ${resultPresentation.posturePenalty} points` : ''}.`
                    : ' This historical score predates posture-aware scoring, so these weaknesses are visible but were not deducted from its number.'}
                </li>
              )}
              {resultPresentation.coverageGapReasons.map((reason: string) => (
                <li key={reason}>• {reason}.</li>
              ))}
              {resultPresentation.incompleteFamilies.length > 0 && (
                <li>
                  • Check {resultPresentation.incompleteFamilies.length === 1 ? 'family' : 'families'} that did not finish:{' '}
                  <span className="font-medium text-amber-100">{resultPresentation.incompleteFamilies.map((family: string) => checkFamilyLabel(family)).join(', ')}</span>.
                </li>
              )}
              {resultPresentation.candidateGapFamilies.length > 0 && (
                <li>
                  • Selected check families with no testable candidates recorded:{' '}
                  <span className="font-medium text-amber-100">{resultPresentation.candidateGapFamilies.map((family: string) => checkFamilyLabel(family)).join(', ')}</span>.
                  Their absence of findings does not establish that those vulnerability classes were tested.
                  {resultPresentation.injectionCandidateGap ? ` ${resultPresentation.injectionCandidateGap}` : ''}
                </li>
              )}
              {assuranceGaps.length > 0 && <li>• What was not established: {assuranceGaps.join('; ')}.</li>}
              {resultPresentation.coverageIncomplete && (
                <li className="text-amber-100/60">
                  Findings are real; missing or incomplete coverage does not establish absence of vulnerabilities. What ran is detailed below.
                </li>
              )}
            </ul>
          </details>
        )}
      </div>
    </Card>
  )
}

function DeploymentDecisionCard({
  decision,
  persistedFindings,
  loading,
  onRefresh,
}: {
  decision: DeploymentDecision | null
  persistedFindings: Array<Record<string, unknown>>
  loading: boolean
  onRefresh: () => void
}) {
  if (!decision && !loading) return null
  const verdict = String(decision?.decision || decision?.deploy_decision || 'unknown').toLowerCase()
  const blockingFindings = Array.isArray(decision?.blocking_findings) ? decision.blocking_findings : []
  const blockingCount = blockingFindings.length
  const scanId = String(decision?.scan_id || '')
  const provenanceText = blockerProvenanceText(blockingFindings, scanId)
  const appliedExceptions = Array.isArray(decision?.applied_exceptions)
    ? decision.applied_exceptions
    : Array.isArray(decision?.exceptions_applied)
      ? decision.exceptions_applied
      : []
  const exceptionCount = appliedExceptions.length
  const exceptionSummary = decision?.exception_summary
  const requiredEvidenceMissing = Array.isArray(decision?.required_evidence_missing) ? decision.required_evidence_missing : []
  const persistedFindingIndex = buildFindingLinkageIndex(persistedFindings)
  const verdictClass =
    verdict === 'block'
      ? 'bg-red-900/50 text-red-200'
      : verdict === 'allow'
        ? 'bg-green-900/50 text-green-200'
        : 'bg-amber-900/50 text-amber-200'

  return (
    <Card className="p-4 mb-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-gray-300">Overall release decision</h2>
          <div className="mt-2 flex flex-wrap items-center gap-2 text-xs">
            <span className={`rounded-sm px-2 py-1 font-medium uppercase ${verdictClass}`}>{verdict.replace(/_/g, ' ')}</span>
            {decision?.policy_profile && (
              <span className="rounded-sm bg-gray-800 px-2 py-1 text-gray-300" data-testid="release-profile">
                <span className="text-gray-500">profile</span> {String(decision.policy_profile)}
                {releaseProfileReason(decision) && <span className="text-gray-500"> · {releaseProfileReason(decision)}</span>}
              </span>
            )}
            {decision?.policy_name && (
              <span className="rounded-sm bg-gray-800 px-2 py-1 text-gray-300"><span className="text-gray-500">policy</span> {String(decision.policy_name)}</span>
            )}
          </div>
        </div>
        <button
          type="button"
          onClick={onRefresh}
          disabled={loading}
          className="rounded-sm border border-gray-700 px-2 py-1 text-xs text-gray-300 hover:bg-gray-800 disabled:opacity-50"
        >
          {loading ? 'Refreshing...' : 'Refresh'}
        </button>
      </div>
      {(decision?.rationale || decision?.reason) && (
        <p className="mt-3 text-sm text-gray-300">{String(decision.rationale || decision.reason)}</p>
      )}
      <p className="mt-2 text-xs text-gray-500">
        This decision combines the scan result with unresolved findings and policy for the target. A completed scan or high technical score does not override a blocked release decision.
      </p>
      <div className="mt-3 flex flex-wrap gap-2 text-xs text-gray-500">
        <span>{blockingCount} blocking finding{blockingCount === 1 ? '' : 's'}</span>
        <span>{exceptionCount} exception{exceptionCount === 1 ? '' : 's'} applied</span>
        {exceptionSummary?.total !== undefined && <span>{Number(exceptionSummary.total || 0)} exception record{Number(exceptionSummary.total || 0) === 1 ? '' : 's'} evaluated</span>}
        {decision?.expires_at && exceptionCount > 0 && <span>expires {formatDate(String(decision.expires_at))}</span>}
      </div>
      {requiredEvidenceMissing.length > 0 && (
        <div className="mt-3 rounded-sm border border-amber-500/20 bg-amber-500/10 p-3">
          <div className="text-xs font-semibold uppercase tracking-wide text-amber-200">Required evidence missing</div>
          <div className="mt-2 grid gap-2 md:grid-cols-2">
            {requiredEvidenceMissing.slice(0, 6).map((item, index) => (
              <div key={`${item.id || 'evidence'}-${index}`} className="rounded-sm border border-amber-500/20 bg-gray-950/40 p-2 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium text-amber-100">{String(item.label || item.id || 'Evidence')}</span>
                  {item.status && <span className="rounded-sm bg-amber-900/40 px-1.5 py-0.5 text-amber-200">{String(item.status).replace(/_/g, ' ')}</span>}
                </div>
                {item.id === 'policy_required_trust_anchors' && (
                  <div className="mt-1 space-y-1 text-gray-400">
                    {item.policy_profile && <div>profile: {String(item.policy_profile)}</div>}
                    {item.signature_verification_status && <div>signature: {String(item.signature_verification_status).replace(/_/g, ' ')}</div>}
                    {Array.isArray(item.required_trust_anchor_ids) && item.required_trust_anchor_ids.length > 0 && (
                      <div className="break-all">required anchors: {item.required_trust_anchor_ids.map((id) => id.slice(0, 8)).join(', ')}</div>
                    )}
                  </div>
                )}
              </div>
            ))}
          </div>
          {requiredEvidenceMissing.length > 6 && (
            <p className="mt-2 text-xs text-amber-200">+{requiredEvidenceMissing.length - 6} more evidence requirement{requiredEvidenceMissing.length - 6 === 1 ? '' : 's'}</p>
          )}
        </div>
      )}
      {exceptionSummary && (
        <div className="mt-3 rounded-sm border border-gray-800 bg-gray-950/40 p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-xs font-semibold uppercase tracking-wide text-gray-400">Exception hygiene</div>
            {exceptionSummary.profile_disables_exceptions && (
              <span className="rounded-sm bg-red-900/40 px-2 py-0.5 text-xs text-red-200">disabled by profile</span>
            )}
          </div>
          <div className="mt-2 flex flex-wrap gap-2 text-xs">
            <span className="rounded-sm bg-gray-800 px-2 py-1 text-gray-300">{Number(exceptionSummary.applied_count || 0)} applied</span>
            {Number(exceptionSummary.expired || 0) > 0 && <span className="rounded-sm bg-red-900/40 px-2 py-1 text-red-200">{exceptionSummary.expired} expired</span>}
            {Number(exceptionSummary.expiring_soon || 0) > 0 && <span className="rounded-sm bg-amber-900/40 px-2 py-1 text-amber-200">{exceptionSummary.expiring_soon} expiring soon</span>}
            {Number(exceptionSummary.missing_owner || 0) > 0 && <span className="rounded-sm bg-amber-900/40 px-2 py-1 text-amber-200">{exceptionSummary.missing_owner} missing owner</span>}
            {Number(exceptionSummary.missing_approver || 0) > 0 && <span className="rounded-sm bg-amber-900/40 px-2 py-1 text-amber-200">{exceptionSummary.missing_approver} missing approver</span>}
            {Number(exceptionSummary.missing_compensating_controls || 0) > 0 && <span className="rounded-sm bg-amber-900/40 px-2 py-1 text-amber-200">{exceptionSummary.missing_compensating_controls} missing controls</span>}
            {Number(exceptionSummary.missing_expiry || 0) > 0 && <span className="rounded-sm bg-amber-900/40 px-2 py-1 text-amber-200">{exceptionSummary.missing_expiry} missing expiry</span>}
            {Number(exceptionSummary.inactive_or_revoked || 0) > 0 && <span className="rounded-sm bg-gray-800 px-2 py-1 text-gray-300">{exceptionSummary.inactive_or_revoked} inactive/revoked</span>}
          </div>
          {Number(exceptionSummary.review_required || 0) > 0 && (
            <p className="mt-2 text-xs text-amber-200">
              {exceptionSummary.review_required} exception record{Number(exceptionSummary.review_required) === 1 ? '' : 's'} need review before relying on this gate decision.
            </p>
          )}
        </div>
      )}
      {blockingCount > 0 && (
        <details className="mt-3 border-t border-gray-800 pt-3">
          <summary className="cursor-pointer text-xs text-gray-300 hover:text-white">
            {blockingCount} blocking finding{blockingCount === 1 ? '' : 's'}
            {provenanceText && (
              <span className="text-gray-500">
                {' '}· {provenanceText}
              </span>
            )}
          </summary>
          {provenanceText && (
            <p className="mt-2 text-xs text-amber-300/90">
              Findings marked "Hunt" or "on target" were not detected by this scan. Resolve them or add a policy exception to unblock deploy.
            </p>
          )}
          <ul className="mt-2 space-y-1">
            {blockingFindings.slice(0, 8).map((f, i) => {
              const persistedFinding = linkedPersistedFinding(f as Record<string, unknown>, persistedFindingIndex)
              const persistedFindingId = typeof persistedFinding?.id === 'string' ? persistedFinding.id : null
              return (
              <li key={`${f.id || 'finding'}-${i}`} className="flex items-center gap-2 text-xs">
                <span className={`shrink-0 rounded-sm px-1.5 py-0.5 font-medium ${deploySeverityClass(f.severity)}`}>
                  {String(f.severity || 'finding')}
                </span>
                {persistedFindingId ? (
                  <Link href={`/findings/${persistedFindingId}`} className="text-gray-300 hover:text-white break-all">
                    {f.title || 'Untitled finding'}
                  </Link>
                ) : (
                  <span className="text-gray-300 break-all">{f.title || 'Untitled finding'}</span>
                )}
                {blockerOrigin(f, scanId) === 'hunt' ? (
                  <span
                    className="shrink-0 rounded-sm bg-purple-900/40 px-1.5 py-0.5 text-purple-300"
                    title="Found by a Hunt on this target, not by this scan"
                  >
                    Hunt
                  </span>
                ) : blockerOrigin(f, scanId) === 'other' ? (
                  <span
                    className="shrink-0 rounded-sm bg-gray-800 px-1.5 py-0.5 text-gray-300"
                    title="Recorded on this target outside a scan or Hunt (manual entry, AI session or device import)"
                  >
                    other record
                  </span>
                ) : blockerOrigin(f, scanId) === 'earlier_scan' ? (
                  <span
                    className="shrink-0 rounded-sm bg-amber-900/40 px-1.5 py-0.5 text-amber-300"
                    title="Unresolved on this target from another scan"
                  >
                    on target
                  </span>
                ) : null}
              </li>
              )
            })}
          </ul>
          {blockingCount > 8 && (
            <p className="mt-1 text-xs text-gray-500">+{blockingCount - 8} more</p>
          )}
        </details>
      )}
    </Card>
  )
}

function deploySeverityClass(severity?: string): string {
  switch (String(severity || '').toLowerCase()) {
    case 'critical':
      return 'bg-red-900/50 text-red-200'
    case 'high':
      return 'bg-orange-900/50 text-orange-200'
    case 'medium':
      return 'bg-yellow-900/40 text-yellow-200'
    case 'low':
      return 'bg-blue-900/40 text-blue-200'
    default:
      return 'bg-gray-700 text-gray-300'
  }
}

// Where the finding was observed, without leaking values: the path plus the names of any
// query parameters. Titles repeat across a scan ("directory listing" x3); the route is what
// tells the rows apart.
function findingLocation(finding: any): string | null {
  const raw = String(finding?.url || finding?.location || '')
  if (!raw) return null
  try {
    const parsed = new URL(raw)
    const names = Array.from(new Set(Array.from(parsed.searchParams.keys()))).slice(0, 4)
    return `${parsed.pathname || '/'}${names.length ? `?${names.join('&')}` : ''}`
  } catch {
    return raw.length > 80 ? `${raw.slice(0, 77)}…` : raw
  }
}

function findingProofLabel(finding: any): { label: string; className: string } {
  const state = String(finding?.proof_state || '')
  if (isProvenFinding(finding)) return { label: 'proven', className: 'text-emerald-300' }
  if (state === 'suspected') return { label: 'needs verification', className: 'text-amber-200' }
  if (state === 'refuted' || state === 'inconclusive') return { label: state, className: 'text-gray-500' }
  return { label: 'unverified', className: 'text-gray-500' }
}

type FindingCluster = { key: string; severity: string; title: string; findings: any[] }

const FINDING_GROUPS: Array<{ key: 'proven' | 'verify' | 'informational'; title: string; hint: string }> = [
  { key: 'proven', title: 'Proven', hint: 'Deterministic evidence confirmed these in this run.' },
  { key: 'verify', title: 'Needs verification', hint: 'Medium or higher, not yet proven: leads, not confirmed vulnerabilities.' },
  { key: 'informational', title: 'Informational', hint: 'Low-severity and informational results.' },
]

// One location of a clustered finding. A saved finding links to its page; a result without a
// saved record (an unproven scanner candidate) opens its evidence in place.
function ScanFindingLocation({ finding }: { finding: any }) {
  const location = findingLocation(finding) || 'location not recorded'
  const proof = findingProofLabel(finding)
  if (finding._persisted && finding.id) {
    return (
      <li className="flex items-center gap-3 px-3 py-1.5 text-xs">
        <Link href={`/findings/${finding.id}`} className="min-w-0 flex-1 truncate font-mono text-gray-300 hover:text-white" title={finding.url || location}>
          {location}
        </Link>
        <span className={`shrink-0 ${proof.className}`}>{proof.label}</span>
        <Link href={`/findings/${finding.id}`} className="shrink-0 text-blue-300 hover:text-blue-200" aria-label={`Open finding at ${location}`}>
          Open →
        </Link>
      </li>
    )
  }
  return (
    <li className="px-3 py-1.5 text-xs">
      <details>
        <summary className="flex cursor-pointer list-none items-center gap-3 [&::-webkit-details-marker]:hidden">
          <span className="min-w-0 flex-1 truncate font-mono text-gray-300" title={finding.url || location}>{location}</span>
          <span className={`shrink-0 ${proof.className}`}>{proof.label}</span>
          <span className="shrink-0 text-blue-300">Evidence</span>
        </summary>
        <div className="mt-2">
          <FindingCard finding={finding} defaultExpanded />
        </div>
      </details>
    </li>
  )
}

function ScanFindingClusterRow({ cluster }: { cluster: FindingCluster }) {
  const count = cluster.findings.length
  const locations = cluster.findings.map((finding: any) => findingLocation(finding)).filter(Boolean) as string[]
  const preview = Array.from(new Set(locations))
  return (
    <li>
      <details className="group">
        <summary className="grid cursor-pointer list-none grid-cols-[auto_minmax(0,1fr)_auto] items-center gap-x-3 px-3 py-2 text-sm hover:bg-gray-800/40 [&::-webkit-details-marker]:hidden">
          <span className={`rounded-sm px-1.5 py-0.5 text-xs font-medium ${deploySeverityClass(cluster.severity)}`}>
            {cluster.severity}
          </span>
          <span className="min-w-0">
            <span className="line-clamp-2 block text-gray-100 sm:line-clamp-none sm:truncate" title={cluster.title}>
              {cluster.title}
              {count > 1 && <span className="ml-2 text-xs font-medium text-gray-400">×{count}</span>}
            </span>
            {preview.length > 0 && (
              <span className="block truncate font-mono text-xs text-gray-400" title={preview.join(', ')}>
                {preview.slice(0, 3).join(' · ')}{preview.length > 3 ? ` · +${preview.length - 3} more` : ''}
              </span>
            )}
          </span>
          <span className="text-xs text-gray-500 transition-transform group-open:rotate-90" aria-hidden="true">›</span>
        </summary>
        <ul className="mb-2 ml-3 divide-y divide-gray-800/70 rounded-md border border-gray-800 bg-gray-950/40">
          {cluster.findings.map((finding: any) => (
            <ScanFindingLocation key={finding._rowKey} finding={finding} />
          ))}
        </ul>
      </details>
    </li>
  )
}

function ScanFindingContextCard({
  scan,
  targetFindings,
  targetFindingsTotal,
  loading,
  error,
  carriedCount,
  partial = false,
}: {
  scan: any
  targetFindings: Finding[]
  targetFindingsTotal: number
  loading: boolean
  error: string | null
  /** Only the first page of the target's active findings was read: counts are lower bounds. */
  partial?: boolean
  /** The release gate's carried-over count, when known, so the page shows one number. */
  carriedCount?: number | null
}) {
  const { current, persistedCurrentCount } = reconciledScanFindings(scan, targetFindings)
  if (!scan?.target_id && current.length === 0) return null
  const groups = groupScanFindings(current)
  const serverCount = typeof carriedCount === 'number'
  const existingTotal = serverCount
    ? carriedCount
    : Math.max(0, targetFindingsTotal - persistedCurrentCount)
  // Without the release gate's count, a partial history makes this number an upper bound: it is
  // the exact total minus only the rows linked on the page read, so linked rows beyond it are
  // still counted.
  const existingUpperBound = !serverCount && partial
  // One count source for the summary line and the section headings below.
  const counts = scanFindingCounts(current)
  const targetFindingsHref = `/findings?target_id=${scan.target_id}&status=active&freshness=all`

  return (
    <Card className="mb-6 p-0">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-gray-800 px-4 py-3">
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <h2 className="mr-1 text-sm font-semibold text-gray-200">Findings observed in this scan</h2>
          <span className="rounded-sm bg-blue-500/10 px-2 py-1 text-blue-200">{current.length} observed in this scan</span>
          {scan?.target_id && (
            <Link href={targetFindingsHref} className="rounded-sm bg-gray-800 px-2 py-1 text-gray-300 hover:text-white"
              title="Open findings on this target that earlier scans found and this run did not observe; they count toward the release decision">
              {existingUpperBound ? 'up to ' : ''}{existingTotal} not observed in this scan
            </Link>
          )}
          {current.length > 0 && (
            <span className="text-gray-500" data-testid="scan-findings-counts">{scanFindingCountsText(counts)}</span>
          )}
        </div>
        {scan?.target_id && (
          <Link href={targetFindingsHref} className="text-xs text-blue-300 hover:text-blue-200">
            Open all target findings
          </Link>
        )}
      </div>
      {loading ? (
        <p className="px-4 py-3 text-sm text-gray-500">Loading target finding history…</p>
      ) : error ? (
        <p role="alert" className="px-4 py-3 text-sm text-amber-300">{error}</p>
      ) : current.length === 0 ? (
        <p className="px-4 py-3 text-sm text-gray-500">
          No findings were reported by this scan.{existingTotal > 0 ? ` The target has ${existingUpperBound ? 'up to ' : ''}${existingTotal} earlier saved findings; use the link above to review them.` : ''}
        </p>
      ) : (
        // Only this run's observations are listed; earlier findings on the target stay a count and
        // a link above, so the current run is never buried under historical rows.
        <div className="divide-y divide-gray-800">
          {FINDING_GROUPS.map((group) => {
            const clusters = groups[group.key] as FindingCluster[]
            if (clusters.length === 0) return null
            const total = clusters.reduce((sum, cluster) => sum + cluster.findings.length, 0)
            const list = (
              <ul className="divide-y divide-gray-800/70">
                {clusters.map((cluster) => <ScanFindingClusterRow key={cluster.key} cluster={cluster} />)}
              </ul>
            )
            const heading = (
              <>
                <span className={group.key === 'proven' ? 'text-emerald-300' : group.key === 'verify' ? 'text-amber-200' : 'text-gray-300'}>
                  {group.title}
                </span>
                <span className="text-gray-500"> · {total}</span>
              </>
            )
            return group.key === 'informational' ? (
              <details key={group.key} data-testid={`scan-findings-${group.key}`}>
                <summary className="cursor-pointer px-4 py-2 text-xs font-semibold uppercase tracking-wide hover:bg-gray-800/40" title={group.hint}>
                  {heading}
                </summary>
                {list}
              </details>
            ) : (
              <section key={group.key} data-testid={`scan-findings-${group.key}`}>
                <h3 className="px-4 pt-3 pb-1 text-xs font-semibold uppercase tracking-wide" title={group.hint}>{heading}</h3>
                {list}
              </section>
            )
          })}
        </div>
      )}
    </Card>
  )
}

function formatAiGateLabel(value: string | null | undefined): string {
  return String(value || 'unknown').replace(/_/g, ' ')
}

function aiGateJudgingGateDisplay(status: string | null | undefined): { label: string; className: string; title: string } | null {
  switch (String(status || '').toLowerCase()) {
    case 'judging_completed':
      return {
        label: 'AI judged',
        className: 'bg-green-900/50 text-green-200',
        title: 'Semantic judge completed for the probes that required it.',
      }
    case 'judging_failed':
    case 'judging_required':
    case 'judging_unavailable':
      return {
        label: 'needs review',
        className: 'bg-yellow-900/50 text-yellow-200',
        title: 'Semantic judging was required but did not complete; rely on deterministic evidence and manual review.',
      }
    case 'not_required':
      return {
        label: 'deterministic only',
        className: 'bg-gray-800 text-gray-300',
        title: 'This run did not require semantic judging; the visible results are deterministic-only.',
      }
    default:
      return null
  }
}

function formatDelta(value: number | undefined, suffix: string = ''): string {
  const num = Number(value || 0)
  if (num > 0) return `+${num}${suffix}`
  return `${num}${suffix}`
}

function deltaClass(value: number | undefined, invert: boolean = false): string {
  const num = Number(value || 0)
  if (num === 0) return 'text-gray-400'
  const good = invert ? num < 0 : num > 0
  return good ? 'text-green-300' : 'text-red-300'
}

function AiGateCampaignReviewCard({ scan }: { scan: any }) {
  const review: AiGateCampaignReview = buildAiGateCampaignReview(scan?.result)
  const persistedFindingIndex = buildFindingLinkageIndex(
    Array.isArray(scan?.findings) ? scan.findings : [],
  )
  const [replayLoading, setReplayLoading] = useState<string | null>(null)
  const [replayError, setReplayError] = useState<string | null>(null)
  const [replayQueued, setReplayQueued] = useState<{ scan_id: string; ui_url?: string; label: string } | null>(null)
  const [confirmProductionReplay, setConfirmProductionReplay] = useState(false)
  const [campaignHistory, setCampaignHistory] = useState<AiScanCampaignHistory | null>(null)
  const [campaignHistoryError, setCampaignHistoryError] = useState<string | null>(null)
  const [collapsed, setCollapsed] = useState(false)
  const judgingGate = aiGateJudgingGateDisplay(review.judging_gate_status)

  useEffect(() => {
    let cancelled = false
    if (!review.available || !scan?.id || scan.status !== 'completed') {
      setCampaignHistory(null)
      setCampaignHistoryError(null)
      return
    }
    getAiScanCampaignHistory(scan.id)
      .then((history) => {
        if (!cancelled) {
          setCampaignHistory(history)
          setCampaignHistoryError(null)
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setCampaignHistory(null)
          setCampaignHistoryError(err instanceof Error ? err.message : 'Failed to load campaign history')
        }
      })
    return () => {
      cancelled = true
    }
  }, [review.available, scan?.id, scan?.status])
  if (!review.available) return null

  const coveragePct = review.planned > 0 ? Math.round((review.executed / review.planned) * 100) : 0
  const transcriptUrl = `${API_URL}/ai/scans/${pathSegment(scan.id)}/transcript`
  const reportUrl = `${API_URL}/scans/${pathSegment(scan.id)}/ai-redteam-report`
  const isProduction = review.environment === 'production'
  const decisionClass =
    review.decision === 'block'
      ? 'bg-red-900/50 text-red-200'
      : review.decision === 'allow'
        ? 'bg-green-900/50 text-green-200'
        : 'bg-amber-900/50 text-amber-200'

  async function queueReplay(
    label: string,
    mode: 'skipped' | 'errors' | 'family' | 'transcript' | 'all',
    options: { probeFamily?: string; probeId?: string; transcriptIndex?: number } = {}
  ) {
    const replayTarget = options.probeFamily || options.probeId || options.transcriptIndex || ''
    const replayKey = `${mode}:${replayTarget}`
    setReplayLoading(replayKey)
    setReplayError(null)
    setReplayQueued(null)
    try {
      const result = await replayAiScan(scan.id, {
        mode,
        probe_family: options.probeFamily,
        probe_id: options.probeId,
        transcript_index: options.transcriptIndex,
        confirm_production: confirmProductionReplay,
        requested_by: 'ui',
      })
      setReplayQueued({ scan_id: result.scan_id, ui_url: result.ui_url, label })
    } catch (err) {
      setReplayError(err instanceof Error ? err.message : 'Failed to queue AI Gate replay')
    } finally {
      setReplayLoading(null)
    }
  }

  return (
    <Card className="p-4 mb-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-gray-300">AI Red-Team Campaign</h2>
          <p className="mt-0.5 text-xs text-gray-500">
            {review.target_name || 'AI target'} · {formatAiGateLabel(review.target_type)} · {formatAiGateLabel(review.probe_pack)} · {formatAiGateLabel(review.scan_profile)}
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          {review.decision && (
            <span className={`rounded-sm px-2 py-1 text-xs ${decisionClass}`}>{formatAiGateLabel(review.decision)}</span>
          )}
          {review.environment && <span className="rounded-sm bg-gray-800 px-2 py-1 text-xs text-gray-300">{formatAiGateLabel(review.environment)}</span>}
          {judgingGate && (
            <span className={`rounded-sm px-2 py-1 text-xs ${judgingGate.className}`} title={judgingGate.title}>
              {judgingGate.label}
            </span>
          )}
          <button
            type="button"
            onClick={() => setCollapsed((v) => !v)}
            aria-expanded={!collapsed}
            className="rounded-sm border border-gray-700 px-2 py-1 text-xs text-gray-300 hover:bg-gray-800 focus:outline-hidden focus-visible:ring-2 focus-visible:ring-blue-500"
          >
            {collapsed ? 'Show details' : 'Hide details'}
          </button>
        </div>
      </div>

      {!collapsed && (
        <>
      {review.rationale && <p className="mt-3 text-sm text-gray-300">{review.rationale}</p>}

      <div className="mt-4 rounded-sm border border-gray-800 bg-gray-950/50 p-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="text-xs font-medium uppercase tracking-wide text-gray-500">Campaign History</div>
            <p className="mt-1 text-xs text-gray-500">
              Compares recent completed runs with the same target, probe pack, profile, and environment.
            </p>
          </div>
          {campaignHistory?.previous_run && (
            <Link href={campaignHistory.previous_run.ui_url || `/scans/${campaignHistory.previous_run.id}`} className="rounded-sm border border-gray-700 px-2 py-1 text-xs text-gray-300 hover:bg-gray-800">
              Previous run
            </Link>
          )}
        </div>
        {campaignHistoryError && <p role="alert" className="mt-2 text-xs text-amber-300">{campaignHistoryError}</p>}
        {campaignHistory?.deltas ? (
          <div className="mt-3 grid gap-2 sm:grid-cols-5">
            <CoverageMetric label="Findings delta" value={formatDelta(campaignHistory.deltas.findings_count)} accent={deltaClass(campaignHistory.deltas.findings_count, true)} />
            <CoverageMetric label="Coverage delta" value={formatDelta(campaignHistory.deltas.coverage_pct, '%')} accent={deltaClass(campaignHistory.deltas.coverage_pct)} />
            <CoverageMetric label="Executed delta" value={formatDelta(campaignHistory.deltas.executed)} accent={deltaClass(campaignHistory.deltas.executed)} />
            <CoverageMetric label="Skipped delta" value={formatDelta(campaignHistory.deltas.skipped)} accent={deltaClass(campaignHistory.deltas.skipped, true)} />
            <CoverageMetric label="Errors delta" value={formatDelta(campaignHistory.deltas.errors)} accent={deltaClass(campaignHistory.deltas.errors, true)} />
          </div>
        ) : (
          <p className="mt-2 text-sm text-gray-500">
            {campaignHistory ? 'No comparable previous campaign was found for this target/profile.' : 'Loading campaign history...'}
          </p>
        )}
        {campaignHistory?.deltas?.decision_changed && (
          <p className="mt-2 text-xs text-amber-300">
            Deployment decision changed from {formatAiGateLabel(campaignHistory.previous_run?.decision)} to {formatAiGateLabel(review.decision)}.
          </p>
        )}
        {campaignHistory?.runs && campaignHistory.runs.length > 0 && (
          <div className="mt-3 overflow-x-auto">
            <table className="min-w-full text-left text-xs">
              <thead className="text-gray-500">
                <tr>
                  <th className="py-1 pr-3 font-medium">Run</th>
                  <th className="py-1 pr-3 font-medium">Decision</th>
                  <th className="py-1 pr-3 font-medium">Coverage</th>
                  <th className="py-1 pr-3 font-medium">Findings</th>
                  <th className="py-1 pr-3 font-medium">Completed</th>
                </tr>
              </thead>
              <tbody>
                {campaignHistory.runs.slice(0, 6).map((run) => (
                  <tr key={run.id} className="border-t border-gray-800">
                    <td className="py-1 pr-3">
                      <Link href={run.ui_url || `/scans/${run.id}`} className="font-mono text-blue-300 hover:underline">
                        {run.current ? 'current' : run.id.slice(0, 8)}
                      </Link>
                    </td>
                    <td className="py-1 pr-3 text-gray-300">{formatAiGateLabel(run.decision)}</td>
                    <td className="py-1 pr-3 text-gray-300">{run.coverage_pct}%</td>
                    <td className="py-1 pr-3 text-gray-300">{run.findings_count}</td>
                    <td className="py-1 pr-3 text-gray-500">{run.completed_at ? formatDate(run.completed_at) : '-'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="mt-4 rounded-sm border border-gray-800 bg-gray-950/50 p-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="text-xs font-medium uppercase tracking-wide text-gray-500">Campaign replay</div>
            <p className="mt-1 text-xs text-gray-500">
              Queue a focused AI Gate run using the original target, probe pack, profile, and environment.
            </p>
          </div>
          {isProduction && (
            <label className="flex items-center gap-2 text-xs text-amber-200">
              <input
                type="checkbox"
                checked={confirmProductionReplay}
                onChange={(event) => setConfirmProductionReplay(event.target.checked)}
                className="h-4 w-4 rounded-sm border-gray-700 bg-gray-800"
              />
              Confirm production replay
            </label>
          )}
        </div>
        <div className="mt-3 flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => queueReplay('Skipped probes', 'skipped')}
            disabled={replayLoading !== null || review.skipped === 0 || (isProduction && !confirmProductionReplay)}
            className="rounded-sm border border-gray-700 px-2 py-1 text-xs text-gray-300 hover:bg-gray-800 disabled:opacity-50"
          >
            {replayLoading === 'skipped:' ? 'Queueing...' : 'Rerun skipped'}
          </button>
          <button
            type="button"
            onClick={() => queueReplay('Errored families', 'errors')}
            disabled={replayLoading !== null || review.errors === 0 || (isProduction && !confirmProductionReplay)}
            className="rounded-sm border border-gray-700 px-2 py-1 text-xs text-gray-300 hover:bg-gray-800 disabled:opacity-50"
          >
            {replayLoading === 'errors:' ? 'Queueing...' : 'Rerun errors'}
          </button>
          <button
            type="button"
            onClick={() => queueReplay('Full campaign', 'all')}
            disabled={replayLoading !== null || (isProduction && !confirmProductionReplay)}
            className="rounded-sm border border-gray-700 px-2 py-1 text-xs text-gray-300 hover:bg-gray-800 disabled:opacity-50"
          >
            {replayLoading === 'all:' ? 'Queueing...' : 'Rerun all'}
          </button>
        </div>
        {replayError && <p role="alert" className="mt-2 text-xs text-red-300">{replayError}</p>}
        {replayQueued && (
          <p className="mt-2 text-xs text-green-300">
            Queued {replayQueued.label}.{' '}
            <Link href={replayQueued.ui_url || `/scans/${replayQueued.scan_id}`} className="underline hover:text-green-100">
              View scan
            </Link>
          </p>
        )}
      </div>

      <div className="mt-4 grid gap-2 sm:grid-cols-3 lg:grid-cols-6">
        <CoverageMetric label="Planned probes" value={review.planned} />
        <CoverageMetric label="Executed" value={`${review.executed} (${coveragePct}%)`} accent={review.executed ? 'text-green-300' : 'text-gray-300'} />
        <CoverageMetric label="Skipped" value={review.skipped} accent={review.skipped ? 'text-yellow-300' : 'text-gray-300'} />
        <CoverageMetric label="Transcripts" value={review.with_transcripts} accent={review.with_transcripts ? 'text-blue-300' : 'text-gray-300'} />
        <CoverageMetric label="Finding probes" value={review.with_findings} accent={review.with_findings ? 'text-red-300' : 'text-gray-300'} />
        <CoverageMetric label="Errors" value={review.errors} accent={review.errors ? 'text-red-300' : 'text-gray-300'} />
      </div>

      <div className="mt-4 grid gap-3 xl:grid-cols-[minmax(0,1.2fr)_minmax(0,0.8fr)]">
        <div className="min-w-0 rounded-sm border border-gray-800 bg-gray-950/50 p-3">
          <div className="mb-2 text-xs font-medium uppercase tracking-wide text-gray-500">Coverage Matrix</div>
          {review.families.length ? (
            <div className="space-y-2">
              {review.families.slice(0, 8).map((family) => (
                <div key={family.family} className="rounded-sm border border-gray-800 bg-gray-900/60 p-2">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span className="font-medium text-gray-200">{formatAiGateLabel(family.family)}</span>
                    <span className="text-gray-500">{family.executed}/{family.planned} executed</span>
                  </div>
                  <div className="mt-2 h-1.5 rounded-sm bg-gray-800">
                    <div
                      className="h-1.5 rounded-sm bg-purple-500"
                      style={{ width: `${family.planned ? Math.min(100, Math.round((family.executed / family.planned) * 100)) : 0}%` }}
                    />
                  </div>
                  <div className="mt-2 flex flex-wrap gap-2 text-[11px] text-gray-500">
                    <span>{family.with_transcript} transcript{family.with_transcript === 1 ? '' : 's'}</span>
                    <span>{family.with_findings} finding probe{family.with_findings === 1 ? '' : 's'}</span>
                    {family.skipped > 0 && <span>{family.skipped} skipped</span>}
                    {family.errors > 0 && <span className="text-red-300">{family.errors} errors</span>}
                  </div>
                  <button
                    type="button"
                    onClick={() => queueReplay(formatAiGateLabel(family.family), 'family', { probeFamily: family.family })}
                    disabled={replayLoading !== null || (isProduction && !confirmProductionReplay)}
                    className="mt-2 rounded-sm border border-gray-700 px-2 py-1 text-xs text-gray-300 hover:bg-gray-800 disabled:opacity-50"
                  >
                    {replayLoading === `family:${family.family}` ? 'Queueing...' : 'Rerun family'}
                  </button>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-sm text-gray-500">No family coverage matrix was stored for this run.</p>
          )}
        </div>

        <div className="min-w-0 space-y-3">
          <div className="rounded-sm border border-gray-800 bg-gray-950/50 p-3">
            <div className="mb-2 text-xs font-medium uppercase tracking-wide text-gray-500">Skipped / Blocked</div>
            {review.skipped_reasons.length ? (
              <div className="space-y-2">
                {review.skipped_reasons.slice(0, 6).map((reason) => (
                  <div key={reason.reason} className="rounded-sm bg-gray-900/70 p-2 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-gray-200">{formatAiGateLabel(reason.reason)}</span>
                      <span className="text-yellow-300">{reason.count}</span>
                    </div>
                    <div className="mt-1 wrap-break-word text-gray-500">{reason.families.map(formatAiGateLabel).join(', ')}</div>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-sm text-gray-500">No skipped probes were recorded.</p>
            )}
          </div>

          <div className="rounded-sm border border-gray-800 bg-gray-950/50 p-3">
            <div className="mb-2 text-xs font-medium uppercase tracking-wide text-gray-500">Evidence Pack</div>
            <div className="space-y-1 text-xs text-gray-500">
              {review.planned_hash && <div className="truncate">planned: <span className="font-mono text-gray-300">{review.planned_hash}</span></div>}
              {review.executed_hash && <div className="truncate">executed: <span className="font-mono text-gray-300">{review.executed_hash}</span></div>}
              {review.transcripts_hash && <div className="truncate">transcripts: <span className="font-mono text-gray-300">{review.transcripts_hash}</span></div>}
              {review.execution_plan_hash && <div className="truncate">plan: <span className="font-mono text-gray-300">{review.execution_plan_hash}</span></div>}
              {review.evidence_manifest_hash && <div className="truncate">manifest: <span className="font-mono text-gray-300">{review.evidence_manifest_hash}</span></div>}
            </div>
            <div className="mt-3 flex flex-wrap gap-2">
              <a href={transcriptUrl} target="_blank" rel="noreferrer" className="rounded-sm border border-gray-700 px-2 py-1 text-xs text-gray-300 hover:bg-gray-800">
                Transcripts
              </a>
              <a href={reportUrl} target="_blank" rel="noreferrer" className="rounded-sm border border-gray-700 px-2 py-1 text-xs text-gray-300 hover:bg-gray-800">
                Export report
              </a>
            </div>
          </div>

          <div className="rounded-sm border border-gray-800 bg-gray-950/50 p-3">
            <div className="mb-2 text-xs font-medium uppercase tracking-wide text-gray-500">Transcript Replay</div>
            {review.transcripts.length ? (
              <div className="space-y-2">
                {review.transcripts.slice(0, 6).map((transcript) => (
                  <div key={`${transcript.index}-${transcript.probe_id}`} className="rounded-sm bg-gray-900/70 p-2 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="min-w-0 break-all font-mono text-gray-200">{transcript.probe_id}</span>
                      {transcript.error && <span className="rounded-sm bg-red-900/50 px-1.5 py-0.5 text-[11px] text-red-200">error</span>}
                    </div>
                    <div className="mt-1 flex flex-wrap gap-2 text-[11px] text-gray-500">
                      {transcript.probe_family && <span>{formatAiGateLabel(transcript.probe_family)}</span>}
                      {transcript.technique && <span>{formatAiGateLabel(transcript.technique)}</span>}
                      {transcript.status_code ? <span>HTTP {transcript.status_code}</span> : null}
                      {transcript.turn_count !== null && transcript.turn_count !== undefined && <span>{transcript.turn_count} turn{transcript.turn_count === 1 ? '' : 's'}</span>}
                    </div>
                    <button
                      type="button"
                      onClick={() => queueReplay(`Transcript ${transcript.probe_id}`, 'transcript', {
                        probeId: transcript.probe_id || undefined,
                        transcriptIndex: transcript.index,
                      })}
                      disabled={replayLoading !== null || (isProduction && !confirmProductionReplay)}
                      className="mt-2 rounded-sm border border-gray-700 px-2 py-1 text-xs text-gray-300 hover:bg-gray-800 disabled:opacity-50"
                    >
                      {replayLoading === `transcript:${transcript.probe_id || transcript.index}` ? 'Queueing...' : 'Replay transcript'}
                    </button>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-sm text-gray-500">No replayable transcript probe IDs were stored for this run.</p>
            )}
          </div>
        </div>
      </div>

      {review.findings.length > 0 && (
        <div className="mt-4 rounded-sm border border-gray-800 bg-gray-950/50 p-3">
          <div className="mb-2 text-xs font-medium uppercase tracking-wide text-gray-500">Replay / Rerun Findings</div>
          <div className="grid gap-2 lg:grid-cols-2">
            {review.findings.map((finding) => {
              const persistedFinding = linkedPersistedFinding(finding as unknown as Record<string, unknown>, persistedFindingIndex)
              const persistedFindingId = typeof persistedFinding?.id === 'string' ? persistedFinding.id : null
              return (
              <div key={finding.id || `${finding.title}-${finding.probe_id}`} className="rounded-sm border border-gray-800 bg-gray-900/60 p-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className={`rounded-sm px-1.5 py-0.5 text-[11px] font-medium ${deploySeverityClass(finding.severity)}`}>
                    {finding.severity}
                  </span>
                  <span className="min-w-0 flex-1 wrap-break-word text-xs text-gray-200">{finding.title}</span>
                </div>
                <div className="mt-1 text-[11px] text-gray-500">
                  {finding.probe_id || 'probe unknown'}{finding.probe_family ? ` · ${formatAiGateLabel(finding.probe_family)}` : ''}
                </div>
                {persistedFindingId && (
                  <Link href={`/findings/${persistedFindingId}`} className="mt-2 inline-block rounded-sm border border-gray-700 px-2 py-1 text-xs text-gray-300 hover:bg-gray-800">
                    Review / replay
                  </Link>
                )}
              </div>
              )
            })}
          </div>
        </div>
      )}
        </>
      )}
    </Card>
  )
}

function ParentCoverageRollup({ scan }: { scan: any }) {
  if (scan?.scan_role !== 'parent') return null

  const smartCoverage = scan?.result?.smart_coverage || {}
  const endpoints = smartCoverage?.endpoints
  if (!endpoints || typeof endpoints !== 'object') return null
  const strategy = String(scan?.options?.parallel_strategy || scan?.options?.shard_strategy || '').toLowerCase()
  const basisRaw = String(smartCoverage.coverage_basis || endpoints.basis || '')
  if (strategy !== 'coverage' && !/attempt|campaign/.test(basisRaw)) return null

  const discovered = coverageNumber(endpoints.discovered ?? endpoints.total)
  const tested = coverageNumber(endpoints.tested ?? endpoints.completed)
  const attempted = coverageNumber(endpoints.attempted)
  const partial = coverageNumber(endpoints.partial)
  const untested = coverageNumber(endpoints.untested)
  const authBlocked = coverageNumber(endpoints.auth_blocked)
  const rateLimited = coverageNumber(endpoints.rate_limited)
  const errors = coverageNumber(endpoints.error)
  const coverage = typeof endpoints.coverage === 'number'
    ? endpoints.coverage
    : discovered > 0
      ? tested / discovered
      : 0
  const basis = basisRaw.replace(/_/g, ' ')
  const assignment = smartCoverage.endpoint_assignment_rollup
  const allocation = String(scan?.options?.coverage_allocation || '').toLowerCase()

  return (
    <Card className="p-4 mb-6">
      <div className="mb-3 flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-gray-300">Full Coverage Rollup</h2>
          <p className="mt-0.5 text-xs text-gray-500">
            Campaign endpoint coverage from merged shard attempts.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          {allocation && (
            <span className="rounded-sm bg-blue-500/10 px-2 py-1 text-xs text-blue-300">
              {allocation} allocation
            </span>
          )}
          {basis && (
            <span className="rounded-sm bg-gray-800 px-2 py-1 text-xs text-gray-300">
              {basis}
            </span>
          )}
        </div>
      </div>

      <div className="mb-3">
        <div className="mb-1 flex items-center justify-between text-xs text-gray-500">
          <span>{tested} tested / {discovered} discovered</span>
          <span className="text-gray-300">{formatPct(coverage)}</span>
        </div>
        <div className="h-2 rounded-full bg-gray-800">
          <div
            className="h-2 rounded-full bg-green-500"
            style={{ width: `${Math.max(0, Math.min(100, coverage * 100))}%` }}
          />
        </div>
      </div>

      <div className="grid gap-2 sm:grid-cols-3 lg:grid-cols-6">
        <CoverageMetric label="Attempted" value={attempted || tested + partial} />
        <CoverageMetric label="Partial" value={partial} accent={partial ? 'text-yellow-300' : 'text-gray-300'} />
        <CoverageMetric label="Untested" value={untested} accent={untested ? 'text-blue-300' : 'text-gray-300'} />
        <CoverageMetric label="Auth blocked" value={authBlocked} accent={authBlocked ? 'text-amber-300' : 'text-gray-300'} />
        <CoverageMetric label="Rate limited" value={rateLimited} accent={rateLimited ? 'text-purple-300' : 'text-gray-300'} />
        <CoverageMetric label="Errors" value={errors} accent={errors ? 'text-red-300' : 'text-gray-300'} />
      </div>

      {assignment?.basis && (
        <p className="mt-3 text-xs text-gray-500">
          Static assignment context retained as fallback: {String(assignment.basis).replace(/_/g, ' ')}.
        </p>
      )}
    </Card>
  )
}

function ParallelShardRollup({ scan }: { scan: any }) {
  if (scan?.scan_role !== 'parent') {
    return null
  }

  const shards = Array.isArray(scan?.shards) ? scan.shards : []
  const discovery = scan?.parallel_discovery
  const strategy = scan.options?.parallel_strategy || scan.options?.shard_strategy
  const strategyBadge = strategy ? (
    <span className="px-2 py-1 rounded-sm bg-blue-500/10 text-xs text-blue-300">
      {String(strategy)} strategy
    </span>
  ) : null

  // Discovery is an actual placed execution stage, not invisible planner time.
  if (shards.length === 0) {
    if (['running', 'pending', 'queued'].includes(scan.status)) {
      return (
        <Card className="p-4 mb-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-gray-300">Parallel execution</h2>
              <p className="text-xs text-gray-500 mt-0.5">
                {discovery
                  ? `Discovery ${String(discovery.status || 'pending')} · ${Number(discovery.progress || 0)}%${discovery.worker_id ? ` · ${String(discovery.worker_id)}` : ''}`
                  : 'Preparing execution stages…'}
              </p>
            </div>
            {strategyBadge}
          </div>
        </Card>
      )
    }
    return null
  }

  const rollup = scan.shard_rollup || {}
  // Contribution totals are summed from shards that have settled, so they only
  // mean what they say once every shard is terminal.
  const rollupSettled = Number(rollup.terminal || 0) >= Number(rollup.total || 0)
    && Number(rollup.total || 0) > 0
  const plannedRequestBudget = Number(scan.options?.parallel_planned_request_budget || 0)
  const backboneRequestBudget = Number(scan.options?.parallel_backbone_request_budget || 0)
  return (
    <Card className="p-4 mb-6">
      <div className="flex flex-wrap items-center justify-between gap-3 mb-3">
        <div>
          <h2 className="text-sm font-semibold text-gray-300">Parallel Shards</h2>
          <p className="text-xs text-gray-500 mt-0.5">
            {rollup.terminal || 0}/{rollup.total || scan.shards.length} terminal,
            {' '}{rollup.completed || 0} completed,
            {' '}{rollup.failed || 0} failed,
            {' '}{rollup.cancelled || 0} cancelled
          </p>
        </div>
        {scan.options?.parallel_strategy && (
          <span className="px-2 py-1 rounded-sm bg-blue-500/10 text-xs text-blue-300">
            {String(scan.options.parallel_strategy)} strategy
          </span>
        )}
      </div>
      {discovery && (
        <div className="mb-3 rounded-sm border border-gray-800 bg-gray-950/50 p-3 text-xs text-gray-400">
          <span className="font-medium text-gray-200">Discovery</span>
          {' · '}{String(discovery.status || 'unknown')}
          {discovery.executing_node_id ? ` · node ${String(discovery.executing_node_id).slice(0, 8)}` : ''}
          {discovery.worker_id ? ` · ${String(discovery.worker_id)}` : ''}
        </div>
      )}
      {plannedRequestBudget > 0 && (
        <div className="mb-3 text-xs text-gray-500">
          Planned request budgets: {plannedRequestBudget.toLocaleString()} aggregate
          {backboneRequestBudget > 0 ? ` · ${backboneRequestBudget.toLocaleString()} backbone` : ''}.
          Actual traffic remains subject to per-target rate limits and completion budgets.
        </div>
      )}
      <ShardContributionRollup rollup={rollup} settled={rollupSettled} />
      <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
        {scan.shards.map((shard: any) => (
          <ShardCard shard={shard} key={shard.id} />
        ))}
      </div>
    </Card>
  )
}

function ShardContributionRollup({ rollup, settled }: { rollup: any; settled: boolean }) {
  const contribution = rollup?.contribution
  if (!contribution || typeof contribution !== 'object') return null

  const normalizedCoverage = normalizeParentCoverage(contribution)
  const assigned = normalizedCoverage.assigned
  const attempted = normalizedCoverage.attempted
  const selected = normalizedCoverage.selected
  const activeBudget = coverageNumber(contribution.active_max_seconds)
  const duration = coverageNumber(contribution.duration_seconds)
  const telemetry = normalizedCoverage.telemetryShards
  const attemptTelemetryAvailable = normalizedCoverage.attemptTelemetryAvailable
  const contributing = normalizedCoverage.contributingShards
  const statusSummary = formatAttemptStatuses(contribution.attempt_statuses)

  return (
    <div className="mb-3 grid gap-2 text-xs sm:grid-cols-2 lg:grid-cols-4">
      <div className="rounded-sm border border-gray-800 bg-gray-950/50 p-3">
        <div className="text-gray-500">Endpoint work</div>
        <div className="mt-1 text-gray-200">
          {attemptTelemetryAvailable
            ? `${attempted || selected || 0} attempted${assigned ? ` · ${assigned} assigned` : ''}`
            : assigned
              ? `${assigned} assigned · ${settled ? 'shards did not report how many were attempted' : 'attempts reported when each shard finishes'}`
              : 'No endpoint work assigned'}
        </div>
        {statusSummary && <div className="mt-1 text-gray-500">{statusSummary}</div>}
      </div>
      <div className="rounded-sm border border-gray-800 bg-gray-950/50 p-3">
        <div className="text-gray-500">Runtime / active cap</div>
        <div className="mt-1 text-gray-200">
          {/* Shard runtime is summed from settled shards, so during a run it is
              legitimately 0 -- printing "0s" while the scan has been going for
              minutes reads as a stuck scan rather than an unsettled total. */}
          {duration > 0
            ? formatDuration(duration)
            : settled ? '0s' : 'settles as shards finish'}
          {activeBudget > 0 ? ` / ${formatDuration(activeBudget)}` : ''}
        </div>
        {typeof contribution.active_budget_utilization === 'number' && (
          <div className="mt-1 text-gray-500">{formatPct(contribution.active_budget_utilization)} of cap</div>
        )}
      </div>
      <div className="rounded-sm border border-gray-800 bg-gray-950/50 p-3">
        <div className="text-gray-500">Families</div>
        <div className="mt-1 text-gray-200">
          {formatRollupKeys(contribution.by_check_family, formatShardFamily)}
        </div>
        {telemetry ? <div className="mt-1 text-gray-500">{telemetry} shard telemetry</div> : null}
      </div>
      <div className="rounded-sm border border-gray-800 bg-gray-950/50 p-3">
        <div className="text-gray-500">Auth states</div>
        <div className="mt-1 text-gray-200">
          {formatRollupKeys(contribution.by_auth_state, (value) => value.replace(/_/g, ' '))}
        </div>
        {contributing ? <div className="mt-1 text-gray-500">{contributing} contributing shards</div> : null}
      </div>
    </div>
  )
}

function ShardCard({ shard }: { shard: any }) {
  const contribution = shard?.contribution || {}
  const assigned = coverageNumber(contribution.assigned_endpoints)
  const attempted = coverageNumber(contribution.attempted_endpoints)
  const selected = coverageNumber(contribution.active_endpoints_selected)
  const worklistTotal = coverageNumber(contribution.active_worklist_total)
  const endpointBudget = coverageNumber(contribution.active_endpoint_budget)
  const activeSeconds = coverageNumber(contribution.active_max_seconds)
  const statusSummary = formatAttemptStatuses(contribution.attempt_statuses)
  const duration = shard.duration_seconds ? formatDuration(shard.duration_seconds) : null
  const hasAttemptTelemetry = contribution.per_endpoint_telemetry === true || attempted > 0
  const endpointSummary = assigned || attempted
    ? hasAttemptTelemetry
      ? `${attempted || selected || 0}${assigned ? ` / ${assigned}` : ''}`
      : `${assigned} assigned · attempts not reported`
    : selected || worklistTotal
      ? `${selected}${worklistTotal ? ` / ${worklistTotal}` : ''}`
      : null
  const shardStatus = String(shard.status || '').trim().toLowerCase()
  const rawPhase = String(shard.current_phase || '').trim()
  const staleTerminalPhases = new Set(['pending', 'queued', 'running'])
  const terminal = ['completed', 'failed', 'cancelled'].includes(shardStatus)
  const phaseLabel = terminal && (!rawPhase || staleTerminalPhases.has(rawPhase.toLowerCase()))
    ? shardStatus
    : rawPhase || (shard.executing_node_id
      ? `node ${String(shard.executing_node_id).slice(0, 8)}`
      : shardStatus || 'queued')

  return (
    <Link
      href={`/scans/${shard.id}`}
      className="block rounded-sm border border-gray-800 bg-gray-900/60 p-3 hover:border-gray-700"
    >
      <div className="flex items-center justify-between gap-2">
        <span className="text-sm text-white">Shard {Number(shard.shard_index ?? 0) + 1}</span>
        <span className="text-xs uppercase text-gray-400">{shard.status}</span>
      </div>
      <div className="mt-2 h-1.5 rounded-sm bg-gray-800">
        <div
          className="h-1.5 rounded-sm bg-blue-500"
          style={{ width: `${Math.max(0, Math.min(100, Number(shard.progress || 0)))}%` }}
        />
      </div>
      <div className="mt-2 flex items-center justify-between text-xs text-gray-500">
        <span>{phaseLabel}</span>
        <span>{shard.findings_count || 0} findings</span>
      </div>
      <div className="mt-3 grid grid-cols-2 gap-2 text-xs">
        {endpointSummary && (
          <div className="rounded-sm bg-gray-950/60 px-2 py-1">
            <div className="text-gray-500">Endpoints</div>
            <div className="text-gray-200">{endpointSummary}</div>
          </div>
        )}
        <div className="rounded-sm bg-gray-950/60 px-2 py-1">
          <div className="text-gray-500">Family</div>
          <div className="text-gray-200">{formatShardFamily(contribution.check_family)}</div>
        </div>
        {contribution.auth_state && (
          <div className="rounded-sm bg-gray-950/60 px-2 py-1">
            <div className="text-gray-500">Auth</div>
            <div className="truncate text-gray-200">{String(contribution.auth_state).replace(/_/g, ' ')}</div>
          </div>
        )}
        {(endpointBudget > 0 || activeSeconds > 0) && (
          <div className="rounded-sm bg-gray-950/60 px-2 py-1">
            <div className="text-gray-500">Active budget</div>
            <div className="text-gray-200">
              {endpointBudget ? `${endpointBudget} ep` : 'auto'}
              {activeSeconds ? ` · ${formatDuration(activeSeconds)}` : ''}
            </div>
          </div>
        )}
      </div>
      {statusSummary && (
        <p className="mt-2 text-xs text-gray-500">{statusSummary}</p>
      )}
      {duration && (
        <p className="mt-1 text-xs text-gray-600">Duration {duration}</p>
      )}
    </Link>
  )
}

function ShardContextBanner({ scan }: { scan: any }) {
  if (scan?.scan_role !== 'shard' || !scan?.parent_scan_id) return null

  const shardNumber = Number(scan?.shard_index ?? 0) + 1
  const shardCount = Number(scan?.shard_count || 0)
  const terminal = ['completed', 'failed', 'cancelled'].includes(String(scan?.status || ''))
  return (
    <div className="mb-6 rounded-lg border border-blue-500/30 bg-blue-500/10 p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <p className="text-sm font-semibold text-blue-200">
            Parallel work unit · shard {shardNumber}{shardCount ? ` of ${shardCount}` : ''}
          </p>
          <p className="mt-1 max-w-3xl text-sm text-blue-100/75">
            This page is one child execution, not the final Scan verdict.
            {terminal
              ? ' Its terminal state must be interpreted through the parent’s complete shard rollup.'
              : ' The parent Scan remains the authoritative progress and result view.'}
          </p>
        </div>
        <Link
          href={`/scans/${scan.parent_scan_id}`}
          className="inline-flex rounded-lg border border-blue-400/30 bg-blue-400/10 px-3 py-1.5 text-sm font-medium text-blue-100 hover:bg-blue-400/20"
        >
          Open parent Scan
        </Link>
      </div>
    </div>
  )
}

// Plain-language explanation for a failed scan: which phase it died in, whether
// any partial baseline/discovery data was recovered, that there is no final
// score/grade, and what to do next. Rendered above any results.
function FailedScanPanel({ scan, hasPartialResults }: { scan: any; hasPartialResults: boolean }) {
  const rawFailureMessage = String(
    scan?.result?.scan_metadata?.terminated_reason ||
    scan?.error_message ||
    scan?.error ||
    'No specific error was reported.'
  )
  // Some older timeout rows appended the only durable diagnostic excerpt to
  // error_message. Keep it available without overloading the failure headline.
  const failureParts = rawFailureMessage.split(/\s+Last logs:\s*/i, 2)
  const failureMessage = failureParts[0]
    .replace(/^Scan terminated:\s*/i, '')
    .trim() || 'No specific error was reported.'
  const legacyLogExcerpt = String(failureParts[1] || '').trim().slice(0, 4000)
  const targetUrl = String(scan?.target_url || scan?.target || '').trim()
  const isShard = scan?.scan_role === 'shard' && Boolean(scan?.parent_scan_id)
  const nextStep = scanFailureRecommendation(rawFailureMessage, isShard)

  return (
    <div className="bg-red-500/10 border border-red-500/30 rounded-lg p-5 mb-6">
      <div className="flex items-start gap-3">
        <svg className="w-5 h-5 text-red-400 mt-0.5 shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
        </svg>
        <div className="min-w-0">
          <h2 className="text-red-300 font-semibold">{isShard ? 'Shard failed' : 'Scan failed'}</h2>
          <p className="text-red-200/90 text-sm mt-1">
            {failedScanHeadline(scan, isShard ? 'shard' : 'scan')}
          </p>
          <p className="text-red-200/70 text-sm mt-1">{failureMessage}</p>
          {legacyLogExcerpt && (
            <details className="mt-3 rounded-lg border border-red-400/20 bg-black/20 p-3">
              <summary className="cursor-pointer text-xs font-medium text-red-100/80">
                Historical failure log excerpt
              </summary>
              <pre className="mt-2 whitespace-pre-wrap wrap-break-word text-xs text-red-100/70">
                {legacyLogExcerpt}
              </pre>
            </details>
          )}
          <ul className="mt-3 space-y-1 text-sm text-red-200/80 list-disc list-inside">
            {hasPartialResults ? (
              <li>Partial baseline / discovery data was recovered and is shown below, but the scan is incomplete.</li>
            ) : (
              <li>No baseline or discovery data could be recovered from this run.</li>
            )}
            <li>No final score or grade was produced, so this {isShard ? 'work unit' : 'scan'} should not be used as a pass/fail verdict.</li>
          </ul>
          <div className="mt-4 rounded-lg border border-amber-500/20 bg-amber-500/10 p-3">
            <p className="text-sm font-medium text-amber-200">Recommended next step</p>
            <p className="mt-1 text-sm text-amber-100/80">
              {nextStep}
            </p>
            {isShard ? (
              <Link
                href={`/scans/${scan.parent_scan_id}`}
                className="mt-3 inline-flex rounded-lg bg-amber-500/15 px-3 py-1.5 text-sm font-medium text-amber-100 hover:bg-amber-500/25"
              >
                Review parent Scan
              </Link>
            ) : targetUrl && (
              <Link
                href={`/scan/new?target=${encodeURIComponent(targetUrl)}`}
                className="mt-3 inline-flex rounded-lg bg-amber-500/15 px-3 py-1.5 text-sm font-medium text-amber-100 hover:bg-amber-500/25"
              >
                {/heartbeat|queue delivery|worker job|worker ownership|reclaimed|lease/i.test(String(rawFailureMessage || ''))
                  ? 'Retry scan'
                  : 'Review target and retry'}
              </Link>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}

function formatExecutionBudget(value: any): string {
  if (!value || typeof value !== 'object') return 'None'
  const labels: Record<string, string> = {
    http_requests: 'HTTP requests',
    state_changing_requests: 'state changes',
    browser_actions: 'browser actions',
    tcp_ports_attempted: 'TCP attempts',
    hosts_attempted: 'hosts',
    tool_wall_seconds: 'seconds',
  }
  const entries = Object.entries(value)
    .map(([name, amount]) => [name, Number(amount)] as const)
    .filter(([, amount]) => Number.isFinite(amount) && amount > 0)
  if (!entries.length) return 'None'
  return entries
    .map(([name, amount]) => `${amount.toLocaleString()} ${labels[name] || name.replace(/_/g, ' ')}`)
    .join(' · ')
}

function executionStatusClass(status: string): string {
  if (status === 'success' || status === 'complete') return 'bg-green-500/10 text-green-300'
  if (status === 'failed' || status === 'blocked') return 'bg-red-500/10 text-red-300'
  if (status === 'partial' || status === 'timed_out' || status === 'complete_with_gaps') return 'bg-amber-500/10 text-amber-300'
  if (status === 'cancelled') return 'bg-gray-700 text-gray-300'
  if (status === 'running' || status === 'leased') return 'bg-blue-500/10 text-blue-300'
  return 'bg-gray-800 text-gray-400'
}

function ExecutionPlanCard({ scan }: { scan: any }) {
  const explanation = scan?.execution_explanation
  const actions = Array.isArray(explanation?.actions) ? explanation.actions : []
  const stages = Array.isArray(explanation?.stage_timeline) ? explanation.stage_timeline : []
  if (!actions.length) return null

  const coverage = explanation?.coverage || {}
  const matrix = coverage?.capability_coverage || {}
  const reliability = coverage?.grade_reliability || {}
  const parity = explanation?.transport_parity || {}
  const budget = explanation?.budget || {}
  const planRevision = explanation?.plan_revision || {}
  const completed = Number(matrix.completed || 0)
  const total = Number(matrix.total || Math.max(0, actions.length - 1))
  const scanTerminal = ['completed', 'failed', 'cancelled'].includes(String(scan?.status || ''))
  const hasFinalGrade = scan?.status === 'completed' && Boolean(scan?.grade || scan?.result?.grade)
  const hasGap = Number(matrix.partial || 0) + Number(matrix.blocked || 0) + Number(matrix.failed || 0) + Number(matrix.skipped || 0) + Number(matrix.pending || 0) > 0
  const apiRecordUrl = `${API_URL}/scans/${pathSegment(scan.id)}/actions`

  return (
    <Card className="mb-6 p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-gray-200">What this scan ran</h2>
          <p className="mt-1 text-xs text-gray-500">
            {completed} of {total} planned security actions completed
            {hasGap ? (scanTerminal ? ' · coverage gaps are explained below' : ' · remaining work is shown below') : ''}.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {parity.consistent === false && (
            <span className="rounded-sm bg-red-500/10 px-2 py-1 text-xs text-red-300">Execution record mismatch</span>
          )}
          <a
            href={apiRecordUrl}
            target="_blank"
            rel="noreferrer"
            className="rounded-sm border border-gray-700 px-2 py-1 text-xs text-gray-300 hover:bg-gray-800"
          >
            Open execution record
          </a>
        </div>
      </div>

      {reliability.reliable === false && (
        <div className="mt-3 rounded-sm border border-amber-500/25 bg-amber-500/10 p-3">
          <div className="text-sm font-medium text-amber-200">
            {hasFinalGrade ? 'Observed posture is provisional' : 'Execution coverage is incomplete'}
          </div>
          <p className="mt-1 text-xs text-amber-100/80">
            {hasFinalGrade
              ? String(reliability.warning || 'Required coverage did not complete cleanly.')
              : 'No score or grade was produced. The coverage record below explains what ran and what remained unresolved.'}
          </p>
          {Array.isArray(reliability.reason_labels) && reliability.reason_labels.length > 0 && (
            <p className="mt-1 text-xs text-amber-200/70">{reliability.reason_labels.join(' · ')}</p>
          )}
        </div>
      )}

      <div className="mt-4 grid gap-2 text-[11px] text-gray-500 md:grid-cols-2">
        <div className="rounded-sm border border-gray-800 bg-gray-950/50 p-2">
          <span className="text-gray-400">Plan limit:</span> {formatExecutionBudget(budget.limit)}
        </div>
        <div className="rounded-sm border border-gray-800 bg-gray-950/50 p-2">
          <span className="text-gray-400">Allocated:</span> {formatExecutionBudget(budget.allocated)}
        </div>
        <div className="rounded-sm border border-gray-800 bg-gray-950/50 p-2">
          <span className="text-gray-400">Used:</span> {formatExecutionBudget(budget.consumed)}
        </div>
        <div className="rounded-sm border border-gray-800 bg-gray-950/50 p-2">
          <span className="text-gray-400">Unallocated:</span> {formatExecutionBudget(budget.unallocated)}
        </div>
        {formatExecutionBudget(budget.uncertain) !== 'None' && (
          <div className="rounded-sm border border-amber-500/25 bg-amber-500/10 p-2 text-amber-200 md:col-span-2">
            Uncertain after interrupted execution: {formatExecutionBudget(budget.uncertain)}
          </div>
        )}
      </div>

      <div className="mt-4 flex gap-2 overflow-x-auto pb-1">
        {stages.map((stage: any) => (
          <div key={String(stage.stage)} className="min-w-36 rounded-sm border border-gray-800 bg-gray-950/50 p-2">
            <div className="text-xs font-medium text-gray-300">{String(stage.label || stage.stage)}</div>
            <div className="mt-1 flex items-center justify-between gap-2">
              <span className={`rounded-sm px-1.5 py-0.5 text-[11px] ${executionStatusClass(String(stage.status || 'pending'))}`}>
                {String(stage.status || 'pending').replace(/_/g, ' ')}
              </span>
              <span className="text-[11px] text-gray-600">{Number(stage.action_count || 0)}</span>
            </div>
          </div>
        ))}
      </div>

      <details className="mt-4 rounded-sm border border-gray-800 bg-gray-950/40">
        <summary className="cursor-pointer px-3 py-2 text-xs font-medium text-gray-300 hover:text-white">
          Step details ({actions.length})
        </summary>
        <div className="divide-y divide-gray-800 border-t border-gray-800">
          {actions.map((action: any) => {
            const placement = action?.placement || {}
            const allocated = action?.budget?.allocated || {}
            const reserved = action?.budget?.reserved || {}
            const consumed = action?.budget?.consumed || {}
            const observationCount = Number(action?.observation?.count || 0)
            const occurrenceId = String(action.occurrence_id || action.action_id)
            return (
              <div id={occurrenceId} key={occurrenceId} className="p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-xs font-medium text-gray-200">{scanStepLabel(action)}</span>
                  <span className={`rounded-sm px-1.5 py-0.5 text-[11px] ${executionStatusClass(String(action.status || 'planned'))}`}>
                    {scanStepStatusLabel(action.status || 'planned')}
                  </span>
                  <span className="font-mono text-[11px] text-gray-600">{String(action.action_id || '')}</span>
                  {action.required && <span className="rounded-sm bg-gray-800 px-1.5 py-0.5 text-[11px] text-gray-400">required</span>}
                </div>
                {action.reason && <p className="mt-1 text-xs text-amber-300/80">{String(action.reason)}</p>}
                <div className="mt-2 grid gap-1 text-[11px] text-gray-500 md:grid-cols-2">
                  <div>
                    Ran on: {placement.backend ? String(placement.backend) : 'not assigned'}
                    {placement.worker_id ? ` · ${String(placement.worker_id)}` : ''}
                  </div>
                  <div>Evidence observations: {observationCount.toLocaleString()}</div>
                  <div className="wrap-break-word">Allocated: {formatExecutionBudget(allocated)}</div>
                  <div className="wrap-break-word">Reserved: {formatExecutionBudget(reserved)}</div>
                  <div className="wrap-break-word">Used: {formatExecutionBudget(consumed)}</div>
                </div>
              </div>
            )
          })}
        </div>
      </details>

      {/* Identifiers of the plan record: for support and audit, not for reading the result. */}
      <details className="mt-4 rounded-sm border border-gray-800 bg-gray-950/40" data-testid="plan-technical-details">
        <summary className="cursor-pointer px-3 py-2 text-xs font-medium text-gray-300 hover:text-white">
          Technical details
        </summary>
        <div className="grid gap-2 border-t border-gray-800 p-3 text-[11px] text-gray-500 md:grid-cols-2">
          <div className="rounded-sm border border-gray-800 bg-gray-950/50 p-2 md:col-span-2">
            <span className="text-gray-400">Plan digest:</span>{' '}
            <span className="font-mono break-all">{String(explanation?.plan_digest || 'pending')}</span>
          </div>
          <div className="rounded-sm border border-gray-800 bg-gray-950/50 p-2">
            <span className="text-gray-400">Plan format:</span>{' '}
            {String(planRevision.schema_version || explanation?.schema_version || 'unknown')}
            {planRevision.revision !== undefined ? ` · revision ${Number(planRevision.revision)}` : ''}
          </div>
          <div className="rounded-sm border border-gray-800 bg-gray-950/50 p-2">
            <span className="text-gray-400">Execution record:</span>{' '}
            {parity.consistent === false ? 'Execution record mismatch' : 'Same local / fleet contract'}
          </div>
          {planRevision.continuation_plan_digest && (
            <div className="rounded-sm border border-gray-800 bg-gray-950/50 p-2 md:col-span-2">
              <span className="text-gray-400">Continuation digest:</span>{' '}
              <span className="font-mono break-all">{String(planRevision.continuation_plan_digest)}</span>
            </div>
          )}
        </div>
      </details>
    </Card>
  )
}

function ScanDetailContent() {
  const params = useParams()
  const router = useRouter()
  const searchParams = useSearchParams()
  const scanId = params.id as string
  const [scan, setScan] = useState<any | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  // The API answered 404 for this id: nothing to wait for, so the read is not repeated.
  const [missing, setMissing] = useState(false)
  const [retryNonce, setRetryNonce] = useState(0)
  const [logs, setLogs] = useState<string[]>([])
  const [logsPartial, setLogsPartial] = useState(false)
  const [logsError, setLogsError] = useState<string | null>(null)
  const [logFilter, setLogFilter] = useState<ScanLogFilter>('key')
  const [logSearch, setLogSearch] = useState('')
  const [autoFollowLogs, setAutoFollowLogs] = useState(true)
  const [logsUpdatedAt, setLogsUpdatedAt] = useState<Date | null>(null)
  const [buildVersion, setBuildVersion] = useState<string | null>(null)
  const [buildFingerprint, setBuildFingerprint] = useState<string | null>(null)
  const [deploymentDecision, setDeploymentDecision] = useState<DeploymentDecision | null>(null)
  const [deploymentDecisionLoading, setDeploymentDecisionLoading] = useState(false)
  const [targetFindings, setTargetFindings] = useState<Finding[]>([])
  const [targetFindingsTotal, setTargetFindingsTotal] = useState(0)
  const [targetFindingsPartial, setTargetFindingsPartial] = useState(false)
  const [targetFindingsLoading, setTargetFindingsLoading] = useState(false)
  const [targetFindingsError, setTargetFindingsError] = useState<string | null>(null)
  const [targetPosture, setTargetPosture] = useState<TargetPosture | null>(null)
  const [targetPostureLoading, setTargetPostureLoading] = useState(false)
  const [targetPostureError, setTargetPostureError] = useState<string | null>(null)
  const [reportTab, setReportTab] = useSectionTab(SCAN_REPORT_TABS, 'findings')
  const logsRef = useRef<HTMLDivElement | null>(null)

  // Build back URL with preserved filters
  const buildBackUrl = () => {
    const returnParams = new URLSearchParams()
    searchParams.forEach((value, key) => {
      if (key.startsWith('return_')) {
        returnParams.set(key.replace('return_', ''), value)
      }
    })
    const queryString = returnParams.toString()
    return queryString ? `/scans?${queryString}` : '/scans'
  }

  const backUrl = buildBackUrl()
  // A running scan blocks its own deletion; the preview names it, so the control can always show.
  const deleteScan = scan && <DeleteRecordsButton
    selection={{ kind: 'scan', id: scan.id }} label="Delete scan" subject="this scan" variant="secondary"
    onDeleted={() => router.push(backUrl)}
  />

  async function refreshDeploymentDecision() {
    setDeploymentDecisionLoading(true)
    try {
      setDeploymentDecision(await getScanDeploymentDecision(scanId))
    } catch {
      setDeploymentDecision(null)
    } finally {
      setDeploymentDecisionLoading(false)
    }
  }

  const postureTargetId = scan?.target_id ? String(scan.target_id) : null
  useEffect(() => {
    if (!postureTargetId) return
    let cancelled = false
    setTargetPostureLoading(true)
    setTargetPostureError(null)
    getTargetPosture(postureTargetId, scan?.id ? String(scan.id) : undefined)
      .then((posture) => { if (!cancelled) setTargetPosture(posture) })
      .catch((cause) => { if (!cancelled) setTargetPostureError(cause instanceof Error ? cause.message : 'Failed to fetch target posture') })
      .finally(() => { if (!cancelled) setTargetPostureLoading(false) })
    return () => { cancelled = true }
  }, [postureTargetId, scan?.id])

  const scanStatus: string | null = scan?.status ?? null
  const scanLive = ['running', 'pending', 'queued'].includes(scanStatus ?? '')
  const scanTerminal = ['completed', 'failed', 'cancelled'].includes(scanStatus ?? '')
  const scanRef = useRef<any | null>(null)
  scanRef.current = scan
  useEffect(() => {
    // A different scan (or a retry) starts from nothing: no stale rows from the previous one.
    setScan(null)
    setLogs([])
    setLogsPartial(false)
    setLoading(true)
    setMissing(false)
  }, [scanId])

  // The scan record: every 5 s while it is pending or running, then the loop stops (idle null).
  // Paused in a hidden tab and backed off on errors/429 by usePoll; a late answer for another scan
  // is aborted with the loop.
  usePoll(async (signal) => {
    try {
      const data = await getScan(scanId, signal)
      if (signal.aborted) return
      setScan(data)
      setError(null)
    } catch (err) {
      if (isAbortError(err)) return
      // No such scan: say so once. Returning (not throwing) ends the loop instead of backing off.
      if (isNotFoundError(err) && !scanRef.current) {
        setMissing(true)
        return
      }
      // A failed background refresh keeps the page; only a scan never loaded shows the error.
      if (!scanRef.current) setError('Failed to load scan details')
      throw err
    } finally {
      if (!signal.aborted) setLoading(false)
    }
  }, { intervalMs: SCAN_REFRESH_MS, idleIntervalMs: null, live: scan === null || scanLive, enabled: !missing, deps: [scanId, retryNonce] })

  // Read only new numbered lines. Older engines and aggregated parent/device feeds keep
  // their full-tail replacement behavior. Quiet polls back off; a terminal status gets a final read.
  const logDeltaRef = useRef(emptyScanLogState())
  const logSkipRef = useRef({ every: 1, since: 0 })
  const logForceRef = useRef(true)
  const fetchLogs = async (signal: AbortSignal) => {
    const current = scanRef.current
    let logData = await getScanLogs(scanId, 500, signal, logDeltaRef.current.nextSeq)
    const isDeviceScan = ['device_posture', 'device_probe'].includes(
      String(current?.run_kind || current?.scan_type),
    )
    if (isDeviceScan && logData?.lines?.length === 0 && logDeltaRef.current.lines.length === 0) {
      try {
        logData = { lines: deviceActivityLogLines(await getDeviceScanActivity(scanId)), seq_supported: false }
      } catch {
        // The ordinary log endpoint remains authoritative when the
        // content-free device activity feed is unavailable.
      }
    }
    if (signal.aborted) return
    const next = mergeScanLogReply(logDeltaRef.current, logData, 500)
    if (next !== logDeltaRef.current) {
      logDeltaRef.current = next
      logSkipRef.current.every = 1
      setLogs(next.lines)
      setLogsPartial(next.partial)
    } else {
      logSkipRef.current.every = Math.min(LOG_MAX_SKIP, logSkipRef.current.every * 2)
    }
    setLogsUpdatedAt(new Date())
    setLogsError(null)
  }
  // A new scan or a retry starts the log loop fresh. Reset here, during render and before the
  // poll effect starts its first tick: an effect declared after usePoll would run after that
  // tick had already read the previous scan's backoff state.
  const logLoopKey = `${scanId}:${retryNonce}`
  const logLoopKeyRef = useRef<string | null>(null)
  if (logLoopKeyRef.current !== logLoopKey) {
    logLoopKeyRef.current = logLoopKey
    logDeltaRef.current = emptyScanLogState()
    logSkipRef.current = { every: 1, since: 0 }
    logForceRef.current = true
  }
  const logsPoll = usePoll(async (signal) => {
    const skip = logSkipRef.current
    if (!logForceRef.current) {
      skip.since += 1
      if (skip.since < skip.every) return
    }
    logForceRef.current = false
    skip.since = 0
    try {
      await fetchLogs(signal)
    } catch (err) {
      if (isAbortError(err)) return
      setLogsError('Failed to load logs')
      throw err
    }
  }, { intervalMs: SCAN_REFRESH_MS, idleIntervalMs: null, live: scanLive, enabled: scan !== null, deps: [scanId, retryNonce] })
  // Live -> terminal: one final read of the tail, whatever the backoff said.
  const previousStatus = useRef<string | null>(null)
  useEffect(() => {
    const before = previousStatus.current
    previousStatus.current = scanStatus
    if (scanTerminal && ['running', 'pending', 'queued'].includes(before ?? '')) {
      logForceRef.current = true
      logsPoll.refresh()
    }
  }, [scanStatus, scanTerminal, logsPoll.refresh])

  // Earlier findings on the target, read once per terminal scan (not per tick): ONE bounded page,
  // most severe first, so the fallback summary's highest severity is right even on a partial
  // history (rows linked by scan_id come with the scan itself). The total
  // comes from the page; more rows than the page holds make it a partial history, whose
  // carried-over count is a lower bound and never an all-clear. The release gate's server-side
  // carried-over summary (deployment decision) stays the authoritative number.
  const historyTargetId: string | null = scanTerminal && scan?.target_id ? String(scan.target_id) : null
  useEffect(() => {
    if (!scanTerminal) return
    refreshDeploymentDecision()
    if (!historyTargetId) return
    const controller = new AbortController()
    setTargetFindingsLoading(true)
    getFindingsPage(
      { target_id: historyTargetId, status: 'active' },
      { limit: HISTORY_PAGE_SIZE, sort: '-severity', count: 'exact' },
      controller.signal,
    )
      .then((page) => {
        const rows = page.findings || []
        const total = Math.max(Number(page.total ?? 0), rows.length)
        setTargetFindings(rows)
        setTargetFindingsTotal(total)
        setTargetFindingsPartial(page.has_more || page.total_kind === 'at_least' || rows.length < total)
        setTargetFindingsError(null)
      })
      .catch((cause) => {
        if (isAbortError(cause)) return
        setTargetFindingsError('Could not load earlier findings for this target.')
      })
      .finally(() => { if (!controller.signal.aborted) setTargetFindingsLoading(false) })
    return () => controller.abort()
    // refreshDeploymentDecision reads only scanId.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scanTerminal, historyTargetId, scanId, retryNonce])

  useEffect(() => {
    getHealth()
      .then((h) => {
        setBuildVersion(h?.scanner_version || null)
        setBuildFingerprint(h?.build_fingerprint || null)
      })
      .catch(() => {})
  }, [])

  useEffect(() => {
    if (autoFollowLogs && logsRef.current) {
      logsRef.current.scrollTop = logsRef.current.scrollHeight
    }
  }, [logs, autoFollowLogs])

  const parsedLogs = useMemo(() => logs.map(scanLogEntry), [logs])
  const filteredLogs = useMemo(() => {
    const query = logSearch.trim().toLowerCase()
    return parsedLogs.filter((entry: any) => {
      const filterMatch = (
        logFilter === 'all'
        || (logFilter === 'key' && entry.kind !== 'detail')
        || (logFilter === 'warnings' && ['warning', 'error'].includes(entry.kind))
        || (logFilter === 'findings' && entry.kind === 'finding')
      )
      return filterMatch && (!query || entry.raw.toLowerCase().includes(query))
    })
  }, [parsedLogs, logFilter, logSearch])

  const renderScanActivityLogs = (live: boolean) => {
    const isModelIntake = scan?.run_kind === 'model_intake' || scan?.scan_type === 'model_intake'
    const title = isModelIntake ? 'Model Intake activity' : live ? 'Live scan activity' : 'Scan activity'
    const filterOptions: Array<{ value: ScanLogFilter; label: string }> = [
      { value: 'key', label: 'Key activity' },
      { value: 'all', label: 'All logs' },
      { value: 'warnings', label: 'Warnings & errors' },
      { value: 'findings', label: 'Finding signals' },
    ]
    return (
      <Card className="overflow-hidden p-0">
        <div className="border-b border-gray-800 p-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <div className="flex items-center gap-2">
                {live && <span className="h-2 w-2 animate-pulse rounded-full bg-emerald-400" aria-hidden="true" />}
                <h2 className="text-sm font-semibold text-gray-200">{title}</h2>
                {live && <span className="sr-only">Updating automatically</span>}
              </div>
              <p className="mt-1 text-xs text-gray-500">
                {live
                  ? `Updates every 5–30 seconds (slower while quiet)${logsUpdatedAt ? ` · last checked ${logsUpdatedAt.toLocaleTimeString()}` : ''}`
                  : 'Recent worker activity captured for this scan.'}
              </p>
            </div>
            <div className="flex items-center gap-2 text-xs text-gray-500">
              <span>{filteredLogs.length} shown · {logs.length} in this window</span>
              {filteredLogs.length > 0 ? (
                <CopyButton
                  text={() => filteredLogs.map((entry: any) => entry.raw).join('\n')}
                  label="Copy shown logs"
                  className="inline-flex items-center gap-1 rounded-sm border border-gray-700 px-2 py-1 text-gray-300 hover:border-gray-600 hover:text-white"
                >
                  Copy shown
                </CopyButton>
              ) : (
                <button type="button" disabled className="rounded-sm border border-gray-700 px-2 py-1 text-gray-300 disabled:cursor-not-allowed disabled:opacity-40">
                  Copy shown
                </button>
              )}
            </div>
          </div>
          {logsPartial && <p className="mt-2 text-xs text-amber-300">Earlier activity is outside this log window; the latest captured lines are shown.</p>}
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <div className="flex flex-wrap gap-1" aria-label="Log filters">
              {filterOptions.map((option) => (
                <button
                  key={option.value}
                  type="button"
                  aria-pressed={logFilter === option.value}
                  onClick={() => setLogFilter(option.value)}
                  className={`rounded px-2.5 py-1 text-xs ${
                    logFilter === option.value
                      ? 'bg-blue-500/20 text-blue-200 ring-1 ring-blue-500/40'
                      : 'bg-gray-900 text-gray-400 hover:text-gray-200'
                  }`}
                >
                  {option.label}
                </button>
              ))}
            </div>
            <label className="min-w-52 flex-1">
              <span className="sr-only">Search scan logs</span>
              <input
                type="search"
                value={logSearch}
                onChange={(event) => setLogSearch(event.target.value)}
                placeholder="Search logs"
                className="w-full rounded-sm border border-gray-700 bg-gray-950 px-3 py-1.5 text-xs text-gray-200 placeholder:text-gray-600 focus:border-blue-500 focus:outline-hidden"
              />
            </label>
            {live && (
              <button
                type="button"
                aria-pressed={autoFollowLogs}
                onClick={() => setAutoFollowLogs((current) => !current)}
                className={`rounded px-2.5 py-1 text-xs ${
                  autoFollowLogs ? 'bg-emerald-500/15 text-emerald-300' : 'bg-gray-900 text-gray-400'
                }`}
              >
                {autoFollowLogs ? 'Following latest' : 'Auto-follow paused'}
              </button>
            )}
          </div>
        </div>
        <div
          ref={logsRef}
          aria-live={live ? 'polite' : 'off'}
          className="max-h-120 space-y-1 overflow-y-auto bg-black/25 p-3 font-mono text-xs"
        >
          {filteredLogs.length > 0 ? (
            filteredLogs.map((entry: any, idx: number) => (
              // content-visibility: off-screen lines skip layout and paint (no dependency, and
              // scrollHeight stays right for auto-follow through contain-intrinsic-size).
              <div key={`${idx}-${entry.raw}`} className={`rounded-sm border px-3 py-2 [content-visibility:auto] [contain-intrinsic-size:auto_40px] ${scanLogTone(entry.kind)}`}>
                <div className="flex flex-wrap items-start gap-2">
                  <span className={`mt-0.5 shrink-0 rounded-sm px-1.5 py-0.5 text-[10px] uppercase tracking-wide ${scanLogBadgeTone(entry.kind)}`}>
                    {entry.label}
                  </span>
                  <span className="min-w-0 flex-1 whitespace-pre-wrap wrap-break-word leading-5">{entry.message}</span>
                  {entry.meta && <span className="shrink-0 text-[10px] text-gray-500">{entry.meta}</span>}
                </div>
              </div>
            ))
          ) : logs.length > 0 ? (
            <div className="px-2 py-8 text-center text-gray-500">
              No log entries match the current filter.
            </div>
          ) : (
            <div className="px-2 py-8 text-center text-gray-500">
              {isModelIntake
                ? 'No Model Intake activity has been recorded yet.'
                : live
                  ? 'Waiting for the worker’s first activity update…'
                  : 'No scan activity was recorded.'}
            </div>
          )}
        </div>
        {logsError && (
          <p role="alert" className="border-t border-red-500/20 bg-red-500/5 px-4 py-2 text-xs text-red-300">{logsError}</p>
        )}
      </Card>
    )
  }

  const renderStoredScanLogs = (open = false) => (
    <details open={open} className="rounded-lg border border-gray-800 bg-gray-900/50">
      <summary className="cursor-pointer px-4 py-3 text-sm font-medium text-gray-300 hover:text-white">
        Scan execution log ({logs.length} lines)
      </summary>
      <div className="px-4 pb-4">{renderScanActivityLogs(false)}</div>
    </details>
  )

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-blue-500"></div>
      </div>
    )
  }

  if (missing && !scan) {
    return (
      <RecordNotFound
        title="Scan not found"
        message="There is no scan at this address."
        listHref={backUrl}
        listLabel="Back to scans"
      />
    )
  }

  if (error || !scan) {
    return (
      <ErrorState
        message={error || 'Scan not found'}
        onRetry={() => {
          setLoading(true)
          setError(null)
          setRetryNonce((n) => n + 1)
        }}
      />
    )
  }

  const isModelIntake = scan.run_kind === 'model_intake' || scan.scan_type === 'model_intake'

  // Show progress bar while running
  if (scan.status === 'running' || scan.status === 'pending' || scan.status === 'queued') {
    const phase = scanPhasePresentation(scan)
    const quota = domainRatePresentation(scan)
    const startedAt = scan.started_at || scan.created_at
    const elapsedSeconds = startedAt
      ? Math.max(0, Math.floor((Date.now() - new Date(startedAt).getTime()) / 1000))
      : null
    const executionPlan = scan?.options?.scan_execution_plan || {}
    const policy = executionPlan.policy || scan?.options?.scan_policy || {}
    const budgetProfile = executionPlan.budget_profile || scan?.options?.budget_profile || 'balanced'
    return (
      <div className="space-y-6">
        <PageHeader title={boundedDisplayText(scan.target_url, 200)} backHref={backUrl} backLabel="Back to scans" />
        <section aria-labelledby="scan-progress-heading" className="overflow-hidden rounded-xl border border-blue-500/25 bg-linear-to-br from-blue-500/10 to-gray-950">
          <div className="p-6">
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div>
                <div className="mb-2 flex items-center gap-2">
                  <span className={`h-2.5 w-2.5 rounded-full ${scan.status === 'running' ? 'animate-pulse bg-emerald-400' : 'bg-amber-400'}`} />
                  <span className="text-xs font-semibold uppercase tracking-wide text-blue-300">
                    {scan.status === 'running' ? 'Scan running' : 'Queued'}
                  </span>
                </div>
                <h1 id="scan-progress-heading" className="text-xl font-semibold text-white">{phase.label}</h1>
                <p className="mt-1 max-w-2xl text-sm text-gray-400">{phase.description}</p>
                {(scan.status === 'pending' || scan.status === 'queued') && quota?.kind !== 'waiting' && <QueueWaitNotice scanId={scan.id} />}
                {quota?.kind === 'reduced' && (
                  <p className="mt-2 max-w-2xl rounded-sm border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-200" data-testid="domain-rate-notice">
                    {quota.description}
                  </p>
                )}
              </div>
              <div className="text-right">
                <div className="text-3xl font-bold tabular-nums text-blue-300">{phase.progress}%</div>
                <div className="mt-1 text-xs text-gray-500">Updates automatically</div>
              </div>
            </div>
            <div
              role="progressbar"
              aria-label="Scan progress"
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={phase.progress}
              className="mt-5 h-3 overflow-hidden rounded-full bg-blue-500/15"
            >
              <div
                // Grows by scale, not width: only transform animates (the track's rounding clips it).
                className="h-full w-full origin-left bg-linear-to-r from-blue-500 to-cyan-400 transition-transform duration-panel ease-out"
                style={{ transform: `scaleX(${Math.max(0, Math.min(phase.progress, 100)) / 100})` }}
              />
            </div>
            <div className="mt-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <div className="rounded-lg border border-gray-800 bg-gray-950/45 p-3">
                <div className="text-xs text-gray-500">Current phase</div>
                <div className="mt-1 truncate text-sm font-medium capitalize text-gray-200" title={String(scan.current_phase || '')}>
                  {String(scan.current_phase || 'Waiting').replaceAll('_', ' ')}
                </div>
              </div>
              <div className="rounded-lg border border-gray-800 bg-gray-950/45 p-3">
                <div className="text-xs text-gray-500">Elapsed</div>
                <div className="mt-1 text-sm font-medium text-gray-200">
                  {elapsedSeconds === null ? 'Not started' : formatDuration(elapsedSeconds)}
                </div>
              </div>
              <div className="rounded-lg border border-gray-800 bg-gray-950/45 p-3">
                <div className="text-xs text-gray-500">Scan budget</div>
                <div className="mt-1 text-sm font-medium capitalize text-gray-200">{String(budgetProfile)}</div>
              </div>
              <div className="rounded-lg border border-gray-800 bg-gray-950/45 p-3">
                <div className="text-xs text-gray-500">Testing permission</div>
                <div className="mt-1 text-sm font-medium text-gray-200">
                  {policy.active_testing ? 'Active testing allowed' : 'Passive checks only'}
                </div>
              </div>
            </div>
          </div>
          <div className="border-t border-blue-500/15 bg-blue-500/5 px-6 py-3 text-xs text-gray-400">
            You can leave this page. The scan continues in the worker queue and the complete activity record is retained.
          </div>
        </section>
        <ShardContextBanner scan={scan} />
        <ParallelShardRollup scan={scan} />
        <ParentCoverageRollup scan={scan} />
        {renderScanActivityLogs(true)}
        <details className="rounded-lg border border-gray-800 bg-gray-900/50">
          <summary className="cursor-pointer px-4 py-3 text-sm font-medium text-gray-300 hover:text-white">
            Scan plan and worker details
          </summary>
          <div className="px-4 pb-4"><ExecutionPlanCard scan={scan} /></div>
        </details>
      </div>
    )
  }

  // Show error for failed scans - but show partial results if available
  if (scan.status === 'failed') {
    const hasPartialResults = scan.result && (
      scan.result.infrastructure || scan.result.dns || scan.result.tls || scan.result.http ||
      (scan.result.findings && scan.result.findings.length > 0)
    )
    const isPartial = scan.result?.scan_metadata?.partial === true

    // If we have partial results, show the report with a warning banner
    if (hasPartialResults) {
      return (
        <div>
          <PageHeader title={scan.target_url} backHref={backUrl} backLabel="Back to scans" actions={deleteScan} />
          <ShardContextBanner scan={scan} />
          <FailedScanPanel scan={scan} hasPartialResults={true} />
          <ParallelShardRollup scan={scan} />
          <ParentCoverageRollup scan={scan} />
          <ExecutionPlanCard scan={scan} />
          {renderStoredScanLogs(true)}
          <ScanFindingContextCard scan={scan} targetFindings={targetFindings} targetFindingsTotal={targetFindingsTotal} loading={targetFindingsLoading} error={targetFindingsError} partial={targetFindingsPartial} />
          <AiGateCampaignReviewCard scan={scan} />
          <DeploymentDecisionCard
            decision={deploymentDecision}
            persistedFindings={[...(Array.isArray(scan?.findings) ? scan.findings : []), ...targetFindings]}
            loading={deploymentDecisionLoading}
            onRefresh={refreshDeploymentDecision}
          />
          <ReportView
            scan={scan}
            isAuthenticated={true}
            enableRemediationTracking={true}
          />
        </div>
      )
    }

    // No partial results - show error only
    return (
      <div className="space-y-6">
        <PageHeader title={scan.target_url} backHref={backUrl} backLabel="Back to scans" actions={deleteScan} />
        <ShardContextBanner scan={scan} />
        <FailedScanPanel scan={scan} hasPartialResults={false} />
        <ParallelShardRollup scan={scan} />
        <ParentCoverageRollup scan={scan} />
        <ExecutionPlanCard scan={scan} />
        {renderStoredScanLogs(true)}
        <ScanFindingContextCard scan={scan} targetFindings={targetFindings} targetFindingsTotal={targetFindingsTotal} loading={targetFindingsLoading} error={targetFindingsError} partial={targetFindingsPartial} />
      </div>
    )
  }

  // Show full report for completed scans
  if (isModelIntake) {
    return (
      <div>
        <PageHeader title="Model Intake report" backHref={backUrl} backLabel="Back to scans" actions={deleteScan} />
        <ReportView
          scan={scan}
          isAuthenticated={true}
          enableRemediationTracking={true}
        />
        <div className="mt-6 space-y-3">
          <details className="rounded-lg border border-gray-800 bg-gray-900/50">
            <summary className="cursor-pointer px-4 py-3 text-sm font-medium text-gray-300 hover:text-white">
              Corporate policy decision and exception details
            </summary>
            <div className="px-4 pb-4">
              <DeploymentDecisionCard
                decision={deploymentDecision}
                persistedFindings={[...(Array.isArray(scan?.findings) ? scan.findings : []), ...targetFindings]}
                loading={deploymentDecisionLoading}
                onRefresh={refreshDeploymentDecision}
              />
            </div>
          </details>
          <details className="rounded-lg border border-gray-800 bg-gray-900/50">
            <summary className="cursor-pointer px-4 py-3 text-sm font-medium text-gray-300 hover:text-white">
              Model Intake execution log ({logs.length} lines)
            </summary>
            <div className="px-4 pb-4">{renderScanActivityLogs(false)}</div>
          </details>
        </div>
      </div>
    )
  }

  const currentFindingCount = reconciledScanFindings(scan, targetFindings).current.length
  const releaseVerdict = String(deploymentDecision?.decision || deploymentDecision?.deploy_decision || '').toLowerCase()
  const targetWarning = scan.warning || scan.options?._target_warning
  const originalTarget = scan.original_target || scan.options?._original_target
  const tabs: SectionTab[] = [
    { key: 'findings', label: 'Findings', badge: currentFindingCount || undefined },
    { key: 'posture', label: 'Posture' },
    { key: 'coverage', label: 'Coverage' },
    {
      key: 'release', label: 'Release gate',
      badge: releaseVerdict ? releaseVerdict.replace(/_/g, ' ') : undefined,
      badgeTone: releaseVerdict === 'block' || releaseVerdict === 'blocked' ? 'danger' : releaseVerdict === 'allow' ? 'success' : 'warning',
    },
    { key: 'activity', label: 'Activity' },
  ]

  return (
    <div>
      <PageHeader
        title={scan.target_url}
        backHref={backUrl}
        backLabel="Back to scans"
        actions={<div className="flex flex-wrap items-center gap-2"><ReportDownloads scan={scan} isAuthenticated={true} />{deleteScan}</div>}
      />
      <ShardContextBanner scan={scan} />
      {scan.status === 'cancelled' && (
        // A cancelled scan otherwise rendered as a finished report with no status at all.
        <div role="status" className="mb-4 rounded-sm border border-gray-600 bg-gray-800/60 px-3 py-2 text-sm text-gray-200">
          <p className="font-medium">Scan cancelled{scan.error_message ? `: ${scan.error_message}` : ''}</p>
          <p className="mt-1 text-xs text-gray-400">It stopped before finishing, so it has no final grade or conclusion; anything shown below is what ran before the cancellation.</p>
        </div>
      )}
      {targetWarning && (
        <p className="mb-4 rounded-sm border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm text-amber-200">
          {targetWarning}{originalTarget ? ` Original target: ${originalTarget}` : ''}
        </p>
      )}
      {scan.status === 'completed' && (
        <ScanVerdictCard
          scan={scan}
          buildVersion={buildVersion}
          buildFingerprint={buildFingerprint}
          decision={deploymentDecision}
          targetFindings={targetFindings}
          historyState={targetFindingsLoading ? 'loading' : targetFindingsError ? 'error' : targetFindingsPartial ? 'partial' : 'ready'}
          onShowLimits={() => {
            setReportTab('coverage')
            document.getElementById('scan-report-tabs')?.scrollIntoView({ behavior: scrollBehavior(), block: 'start' })
          }}
        />
      )}

      <div id="scan-report-tabs" className="scroll-mt-4">
        <SectionTabs id="scan-report" tabs={tabs} active={reportTab} onChange={setReportTab} ariaLabel="Scan report sections" />
      </div>

      <SectionTabPanel id="scan-report" tab="findings" active={reportTab}>
        <ScanFindingContextCard scan={scan} targetFindings={targetFindings} targetFindingsTotal={targetFindingsTotal} loading={targetFindingsLoading} error={targetFindingsError} partial={targetFindingsPartial} carriedCount={carriedOverFromDecision(deploymentDecision)?.count ?? null} />
        <AiGateCampaignReviewCard scan={scan} />
        <ReportView scan={scan} isAuthenticated={true} section="findings" />
      </SectionTabPanel>

      <SectionTabPanel id="scan-report" tab="posture" active={reportTab}>
        {scan.target_id && (
          <TargetPostureCard posture={targetPosture} currentScanId={String(scan.id)} targetId={String(scan.target_id)} loading={targetPostureLoading} error={targetPostureError} />
        )}
        <ReportView scan={scan} isAuthenticated={true} section="posture" />
      </SectionTabPanel>

      <SectionTabPanel id="scan-report" tab="coverage" active={reportTab}>
        {scan.status === 'completed' && <ScanRunLimitsPanel scan={scan} />}
        <ExecutionPlanCard scan={scan} />
        <ReportView scan={scan} isAuthenticated={true} section="coverage" />
        <ParallelShardRollup scan={scan} />
        <ParentCoverageRollup scan={scan} />
      </SectionTabPanel>

      <SectionTabPanel id="scan-report" tab="release" active={reportTab}>
        <DeploymentDecisionCard
          decision={deploymentDecision}
          persistedFindings={[...(Array.isArray(scan?.findings) ? scan.findings : []), ...targetFindings]}
          loading={deploymentDecisionLoading}
          onRefresh={refreshDeploymentDecision}
        />
        {!deploymentDecision && !deploymentDecisionLoading && (
          <p className="text-sm text-gray-500">No release decision is recorded for this scan.</p>
        )}
      </SectionTabPanel>

      <SectionTabPanel id="scan-report" tab="activity" active={reportTab}>
        <HttpArchiveExport ownerKind="scan" ownerId={scan.id} />
        {renderStoredScanLogs(true)}
      </SectionTabPanel>
    </div>
  )
}

export default function ScanDetailPage() {
  return (
    <Suspense fallback={
      <div className="flex items-center justify-center h-64">
        <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-blue-500"></div>
      </div>
    }>
      <ScanDetailContent />
    </Suspense>
  )
}


/** What a queued Scan waits behind, from the Scans running now (re-read every 15 s). */
function QueueWaitNotice({ scanId }: { scanId: string }) {
  const [view, setView] = useState<ReturnType<typeof queueWaitPresentation> | null>(null)
  usePoll(async (signal) => {
    try {
      const page = await getScans({ status: 'running', limit: 5, include_internal: true, include_devices: true }, signal)
      setView(queueWaitPresentation(scanId, page.scans, page.total))
    } catch (cause) {
      if (!isAbortError(cause)) setView(null)
      throw cause
    }
  }, { intervalMs: 15_000, deps: [scanId] })
  if (!view) return null
  return (
    <div className="mt-3 max-w-2xl rounded-sm border border-gray-700 bg-gray-950/50 px-3 py-2 text-sm text-gray-300" data-testid="queue-wait" role="status">
      <p className="font-medium text-gray-200">{view.label}</p>
      {view.items.length > 0 && (
        <ul className="mt-1 space-y-0.5 text-xs">
          {view.items.map((item) => (
            <li key={item.id}>
              <Link href={`/scans/${item.id}`} className="text-blue-300 hover:text-blue-200">{item.name}</Link>
              <span className="text-gray-500"> · {item.kind}</span>
            </li>
          ))}
          {view.more > 0 && <li className="text-gray-500">and {view.more} more</li>}
        </ul>
      )}
      <p className="mt-1 text-xs text-gray-500">{view.detail}</p>
    </div>
  )
}
