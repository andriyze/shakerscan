import assert from 'node:assert/strict'
import test from 'node:test'

import { cohortScopingNote, coverageScope, isInstallWideActivity, postureState } from './dashboardScope.mjs'

test('a failed exposure read is unavailable, never an empty (all-clear) posture', () => {
  assert.equal(postureState({ enabled: true, exposure: null, failed: true }), 'unavailable')
  assert.equal(postureState({ enabled: true, exposure: null, failed: false }), 'loading')
  assert.equal(postureState({ enabled: true, exposure: { metrics: { asset_count: 0 } }, failed: false }), 'ready')
  // A later refresh failing keeps the numbers read for this cohort.
  assert.equal(postureState({ enabled: true, exposure: { metrics: {} }, failed: true }), 'ready')
  assert.equal(postureState({ enabled: true, exposure: {}, failed: true }), 'unavailable', 'a body without metrics is not data')
  assert.equal(postureState({ enabled: false, exposure: null, failed: true }), 'disabled')
})

test('coverage scope speaks when the domain page or a group member list was cut', () => {
  const full = { subdomains: [{}, {}], subdomain_count: 2 }
  assert.equal(coverageScope({ groups: [full], hasMore: false, total: '1' }).show, false)

  const cut = coverageScope({ groups: [full, { subdomains: new Array(20).fill({}), subdomain_count: 57 }], hasMore: false, total: null })
  assert.equal(cut.show, true)
  assert.equal(cut.truncatedGroups, 1)
  assert.match(cut.text, /1 domain has more subdomains than counted here/)

  const flagged = coverageScope({ groups: [{ subdomains: [], subdomains_truncated: true }], hasMore: false, total: null })
  assert.equal(flagged.truncatedGroups, 1)

  const paged = coverageScope({ groups: [full, full], hasMore: true, total: '10,000+' })
  assert.equal(paged.show, true)
  assert.match(paged.text, /Across the 2 domains with the most findings, of 10,000\+/)
})

test('cohort scoping of recent rows is labelled once the cohort outgrows the exposure page', () => {
  const assets = new Array(200).fill({})
  assert.equal(cohortScopingNote({ view: 'all', exposure: { assets, total: 5000 } }), null)
  assert.equal(cohortScopingNote({ view: 'production', exposure: { assets, total: 200 } }), null)
  assert.equal(cohortScopingNote({ view: 'production', exposure: null }), null)
  assert.match(cohortScopingNote({ view: 'production', exposure: { assets, total: 5000 } }), /200 highest-ranked of 5,000 assets/)
  assert.match(cohortScopingNote({ view: 'staging', exposure: { assets, metrics: { asset_count: 900 } } }), /of 900 assets/)
})

// UI audit 2.11 #4: with every target in the lab cohort the default scope showed zeros and the
// empty-install "Add a target" prompt. An empty scope on a populated install says where data is.
test('an empty scope with data in other cohorts says so; the scope comes from the URL', async () => {
  const { outOfScopeSummary, parseCohortView } = await import('./dashboardScope.mjs')
  assert.equal(parseCohortView(undefined), 'operational')
  assert.equal(parseCohortView('all'), 'all')
  assert.equal(parseCohortView('non_operational'), 'non_operational')
  assert.equal(parseCohortView('nonsense'), 'operational')

  const lab = { total: 0, metrics: { asset_count: 0 }, cohort_counts: { lab: 5 } }
  const summary = outOfScopeSummary({ view: 'operational', exposure: lab, installFindings: 75 })
  assert.deepEqual({ assets: summary.assets, findings: summary.findings, where: summary.where }, { assets: 5, findings: 75, where: '5 lab' })
  assert.equal(summary.text, 'Nothing in this scope yet. 5 targets and 75 open findings are in other cohorts (5 lab).')
  assert.equal(outOfScopeSummary({ view: 'production', exposure: { metrics: { asset_count: 0 }, cohort_counts: { staging: 1 } }, installFindings: 0 }).text,
    'Nothing in this scope yet. 1 target is in other cohorts (1 staging).')

  // Not for a scope with assets, an empty install, "all", or before exposure loaded.
  assert.equal(outOfScopeSummary({ view: 'operational', exposure: { metrics: { asset_count: 2 }, cohort_counts: { lab: 5, production: 2 } }, installFindings: 9 }), null)
  assert.equal(outOfScopeSummary({ view: 'operational', exposure: { metrics: { asset_count: 0 }, cohort_counts: {} }, installFindings: 0 }), null)
  assert.equal(outOfScopeSummary({ view: 'all', exposure: lab, installFindings: 75 }), null)
  assert.equal(outOfScopeSummary({ view: 'operational', exposure: null, installFindings: 75 }), null)
  // Members of the chosen scope never count as "elsewhere".
  assert.equal(outOfScopeSummary({ view: 'operational', exposure: { metrics: { asset_count: 0 }, cohort_counts: { unclassified: 0, lab: 2 } }, installFindings: 0 }).where, '2 lab')
})

test('an empty scoped result list says the cohort filter hides results, never "no results yet"', async () => {
  const { hiddenResultsNote } = await import('./dashboardScope.mjs')
  assert.deepEqual(hiddenResultsNote({ view: 'operational', total: 2, shown: 0 }), {
    hidden: 2, text: 'The Operational + unclassified filter hides 2 results.',
  })
  assert.equal(hiddenResultsNote({ view: 'production', total: 1, shown: 0 }).text, 'The Production only filter hides 1 result.')
  // Nothing hidden: the true first-run state, or a scope that shows everything.
  assert.equal(hiddenResultsNote({ view: 'operational', total: 0, shown: 0 }), null)
  assert.equal(hiddenResultsNote({ view: 'all', total: 3, shown: 0 }), null)
  assert.equal(hiddenResultsNote({ view: 'operational', total: 3, shown: 3 }), null)
  assert.equal(hiddenResultsNote({ view: 'operational', total: 3, shown: 1 }).hidden, 2)
})

test('a scope that holds every counted asset hides no row; unknown counts keep it filtering', async () => {
  const { scopeExcludes } = await import('./dashboardScope.mjs')
  // "0 non-operational · 0 unclassified": nothing outside Operational, so it can hide nothing.
  assert.equal(scopeExcludes({ view: 'operational', counts: { production: 3, staging: 1 } }), false)
  assert.equal(scopeExcludes({ view: 'operational', counts: { production: 3, lab: 0 } }), false)
  assert.equal(scopeExcludes({ view: 'operational', counts: {} }), false)
  assert.equal(scopeExcludes({ view: 'operational', counts: { production: 3, lab: 1 } }), true)
  assert.equal(scopeExcludes({ view: 'production', counts: { production: 3, unclassified: 2 } }), true)
  assert.equal(scopeExcludes({ view: 'operational', counts: null }), true)
  assert.equal(scopeExcludes({ view: 'all', counts: { lab: 4 } }), false)
})

test('Top actions follow the findings list: open critical and high findings first, most severe first', async () => {
  const { rankActions, severeFindingsAction } = await import('./dashboardScope.mjs')
  const severe = severeFindingsAction({ critical: 2, high: 120 })
  assert.equal(severe.priority, 'critical')
  assert.equal(severe.href, '/findings?status=active&severity=critical,high')
  assert.match(severe.detail, /^2 critical and 120 high open findings/)
  assert.equal(severeFindingsAction({ critical: 2, high: 0 }).href, '/findings?status=active&severity=critical')
  assert.equal(severeFindingsAction({ critical: 0, high: 1 }).href, '/findings?status=active&severity=high')
  assert.equal(severeFindingsAction({ critical: 0, high: 0 }), null)
  assert.equal(severeFindingsAction({ critical: undefined, high: null }), null)
  const ranked = rankActions([
    { id: 'stale', priority: 'medium' }, { id: 'failed', priority: 'high' }, { id: 'blockers', priority: 'critical' },
    { id: 'unverified', priority: 'high' }, { id: 'odd', priority: 'whatever' },
  ])
  assert.deepEqual(ranked.map((item) => item.id), ['blockers', 'failed', 'unverified', 'stale', 'odd'])
})

test('unattributed target work is never install-wide activity', () => {
  for (const kind of ['command_result', 'campaign_action', 'scan', 'schedule', 'evidence_instance', 'refuter_review', 'export_event']) {
    assert.equal(isInstallWideActivity({ kind }), false, kind)
  }
  assert.equal(isInstallWideActivity({ kind: 'install_notice' }), true)
})
