import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import test from 'node:test'

const root = path.resolve(import.meta.dirname, '..')
const read = (file) => fs.readFileSync(path.join(root, file), 'utf8')
// The finding page renders through its own components; its guarantees hold across all of them.
const readFindingDetail = () => [
  read('src/app/findings/[id]/page.tsx'),
  ...fs.readdirSync(path.join(root, 'src/components/findings/detail'))
    .filter((name) => name.endsWith('.tsx'))
    .sort()
    .map((name) => read(`src/components/findings/detail/${name}`)),
].join('\n')

test('query filter history preserves the App Router route identity', () => {
  const source = read('src/lib/useUrlFilters.ts')
  assert.match(source, /\.\.\.\(window\.history\.state \|\| \{\}\)/)
  assert.doesNotMatch(source, /pushState\(null/)
  assert.doesNotMatch(source, /replaceState\(null/)
  assert.match(source, /setSearchString\(queryString\)/)
  assert.match(source, /addEventListener\('popstate', syncFromBrowserHistory\)/)
  assert.match(source, /new URLSearchParams\(searchString\)/)
})

test('exposure is the service view only; the removed lenses leave nothing behind', () => {
  // 2.10 removed Triage, Map and Attack paths (they restated Targets and Findings). An old ?lens=
  // link lands on the service view; no lens tabs or graph code remain.
  const page = read('src/app/exposure/page.tsx')
  assert.match(page, /<ServicesView rootDomain=/)
  assert.doesNotMatch(page, /filters\.lens|setLens|TriageTable|AttackPaths|ExposureGraph/)
  for (const removed of ['src/app/exposure/TriageTable.tsx', 'src/app/exposure/AttackPaths.tsx', 'src/components/ExposureGraph.tsx']) {
    assert.equal(fs.existsSync(path.join(root, removed)), false, removed)
  }
})

test('target groups distinguish domains from hosts and internal identities', async () => {
  // Only registrable domains form groups and offer subdomain discovery; addresses and internal
  // names gather in one network group that states where destination policy is enforced.
  const { isDomainGroup } = await import('../src/lib/targetInventoryModel.mjs')
  assert.equal(isDomainGroup('example.co.uk'), true)
  for (const value of ['192.0.2.1', '2001:db8::1', 'printer.local', 'service.internal', 'nas']) {
    assert.equal(isDomainGroup(value), false)
  }
  const groups = read('src/components/targets/inventory/TargetGroups.tsx')
  assert.match(groups, /runtime destination policy is checked before execution/)
  assert.match(groups, /TargetDomainDiscovery domain=\{group\.root_domain\}/)
  assert.doesNotMatch(read('src/components/targets/inventory/TargetGroups.tsx'), /NetworkGroup[\s\S]*TargetDomainDiscovery/)
})

test('finding copy failures and empty presentation have visible fallbacks', () => {
  const detail = readFindingDetail()
  const candidates = read('src/app/findings/candidates/page.tsx')
  // Copy goes through the shared button: it falls back to execCommand and, when the
  // browser refuses both, shows the text pre-selected instead of failing silently.
  const copyButton = read('src/components/CopyButton.tsx')
  assert.match(detail, /export \{ CopyButton \} from '@\/components\/CopyButton'/)
  assert.match(copyButton, /copyText\(text\)/)
  assert.match(copyButton, /data-testid="copy-fallback"/)
  assert.match(copyButton, /The browser blocked copying/)
  assert.match(detail, /findingLink\(finding\.id\)/)
  assert.match(detail, /Copy link/)
  assert.match(detail, /cvss_score !== null/)
  assert.match(detail, /Canonical lifecycle/)
  assert.match(detail, /summaryDescription\.trim\(\)\.toLowerCase\(\) !== String\(finding\?\.title/)
  assert.match(candidates, /candidate\.claim\.trim\(\)\.toLowerCase\(\) !== candidate\.title/)
})

test('finding evidence names original, latest-observation, and producing scans separately', () => {
  const detail = readFindingDetail()
  assert.match(detail, /Original finding scan:/)
  assert.match(detail, /Latest observation scan:/)
  assert.match(detail, /evidence-producing scan/)
  assert.doesNotMatch(detail, /<span>Scan:<\/span>/)
})

test('docs and mobile operations expose truthful accessible labels', () => {
  const docs = read('src/app/docs/page.tsx')
  const dashboard = read('src/components/DashboardPage.tsx')
  const sidebar = read('src/components/Sidebar.tsx')
  assert.match(docs, /h1: \(\{ children \}\) => \(\s*<h2/)
  assert.match(dashboard, />Emergency clear<\/span>/)
  assert.match(dashboard, /ready to scan/)
  // The row that opens the less used pages says whether it is open and names the list it opens.
  assert.match(sidebar, /aria-expanded=\{showAll\}\s+aria-controls=\{moreId\}/)
  assert.match(sidebar, /<div id=\{moreId\} ref=\{moreRef\} hidden=\{!showAll\}/)
  assert.doesNotMatch(sidebar, /Interactive Testing, Leads/)
})

test('executive posture defaults to an explicit operational cohort scope', () => {
  const dashboard = read('src/components/DashboardPage.tsx')
  const targets = read('src/components/targets/inventory/AddTargetsDialog.tsx')
  const detail = read('src/components/targets/TargetAssetDetail.tsx')
  // The scope is in the URL (?cohort=), defaulting to operational (parseCohortView).
  assert.match(dashboard, /const cohortView: CohortView = parseCohortView\(scopeFilters\.cohort\)/)
  assert.match(dashboard, /view === 'operational' \? undefined : view/)
  assert.match(dashboard, /Lab data is never silently mixed into it/)
  assert.match(dashboard, /buildCohortActions\(scopedExposure\)/)
  assert.match(targets, /<option value="calibration">Calibration<\/option>/)
  // Ownership moved from the removed Exposure triage drawer to the target page.
  assert.match(detail, /Reporting cohort/)
  assert.match(detail, /<option value="unclassified">unclassified<\/option>/)
  assert.match(detail, /updateTargetMetadata\(data\.target\.id, \{owner:/)
  const targetsApi = read('../api/targets/router.py')
  assert.match(targetsApi, /TargetUpdate[\s\S]+"unclassified"/)
})

test('scan submission titles follow the live execution status', () => {
  const timeline = read('src/app/timeline/page.tsx')
  assert.match(timeline, /completed: 'Scan completed'/)
  assert.match(timeline, /blocked: 'Scan blocked'/)
  assert.match(timeline, /effectiveEventStatus\(event\)/)
  assert.match(timeline, /if \(stored\) return stored/)
  assert.doesNotMatch(timeline, /'Scan\.submit': 'Scan queued'/)
})

test('scoped dashboard keeps install-wide activity visible and hides unattributed target work', () => {
  const dashboard = read('src/components/DashboardPage.tsx')
  const targets = read('src/components/targets/inventory/TargetRow.tsx')
  assert.match(dashboard, /rowMatchesCohort\(scan\.target_id, scan\.target_url/)
  // An event with no target link is shown in every cohort only when its kind is install-wide; a
  // command result or scan that lost its target cannot be placed in a cohort, so it is hidden there.
  assert.match(dashboard, /\|\| \(!event\.target_id && !event\.target_url && isInstallWideActivity\(event\)\)/)
  assert.doesNotMatch(dashboard, /isGlobalActivity/)
  assert.match(dashboard, /Recent changes are shown under All cohorts/)
  assert.match(dashboard, /Observed posture \{grade\.letter\}/)
  assert.match(dashboard, /assurance\.label.*assurance\.score/)
  assert.match(targets, /gradeTextColor\(grade\)/)
  // A web application's chip colours the letter of its grade, as the last-scan cell does.
  assert.match(targets, /observedGrade\(origin\.last_grade\)/)
  assert.match(targets, /gradeTextColor\(grade\.letter\)/)
  assert.match(targets, /· review coverage/)
  const scans = read('src/app/scans/page.tsx')
  assert.match(scans, />Observed posture</)
  assert.match(scans, /Examination strength \$\{assurance\.score\}\/100/)
  assert.match(scans, /scan\.status !== 'completed'/)
  assert.match(scans, /grade\.provisional \? PROVISIONAL_GRADE_TITLE : OBSERVED_GRADE_TITLE/)
  assert.doesNotMatch(dashboard, /text-lg font-semibold[^\n]+scan\.grade/)
})

test('scan failure summaries do not contradict terminal result state', () => {
  const detail = read('src/app/scans/[id]/page.tsx')
  const scans = read('src/app/scans/page.tsx')
  assert.match(detail, /split\(\/\\s\+Last logs:/)
  assert.match(detail, /Historical failure log excerpt/)
  assert.match(detail, /scanFailureRecommendation\(rawFailureMessage, isShard\)/)
  assert.match(detail, /Execution coverage is incomplete/)
  assert.match(detail, /No score or grade was produced/)
  assert.doesNotMatch(detail, />Grade is provisional</)
  assert.match(scans, /Examination strength unavailable/)
})
