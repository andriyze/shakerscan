import { expect, test, type Page } from '@playwright/test'
import { MOCK_API_ORIGIN, pinMockApiOrigin } from './mock-api-origin'

// Synthetic fixture: a target whose finished Hunt left a pending retained-checks proposal and
// whose instructions have a pending change. No Hunt runs; the API is scripted.
const id = '00000000-0000-4000-8000-000000000611'
const hunt = '00000000-0000-4000-8000-000000000612'
const evidence = '00000000-0000-4000-8000-000000000613'
const target = {id,asset_id:id,name:'Living room TV',url:'host://tv.test',locator:'tv.test',environment:'lab',is_active:true,connected_device:true,origin_count:0,service_count:0,active_findings_count:0}
const steps = [
  {capability:'http.request',input:{method:'GET',origin:'https://tv.test',path:'/health'}},
  {capability:'web.crawl',input:{origin:'https://tv.test'}},
  // Untrusted text a Hunt recorded: it must appear as text, never as markup.
  {capability:'javascript.analyze',input:{origin:'https://tv.test',path:'/static/<img src=x onerror="window.__pwned=1">.js'}},
]
const recipe = {instructions:'Replay these.',name:'Checks retained from finished Hunts',parameters:{},steps}
const retained = {id:'00000000-0000-4000-8000-000000000621',target_id:id,status:'pending',kind:'saved_action',action_operation:'create',action_id:null,
  title:'Create saved action: Checks retained from finished Hunts',reason:'Steps that completed in finished Hunts on this target.',
  evidence_refs:[evidence],proposed_by:'hunt:retained-checks',hunt_id:hunt,base_revision:0,methodology_sha256:'b'.repeat(64),
  methodology:JSON.stringify(recipe,null,2),created_at:'2026-12-01T10:00:00Z',stale:false,current_revision:0,
  diff:{format:'unified',text:'--- current saved action\n+++ proposed saved action\n+{',truncated:false,added_lines:1,removed_lines:0}}
const instruction = {id:'00000000-0000-4000-8000-000000000622',target_id:id,status:'pending',kind:'instructions',
  title:'<b>Bold</b> instructions',reason:'The admin API answers on 8443.',evidence_refs:[],proposed_by:`hunt:${hunt}`,hunt_id:hunt,
  base_revision:1,methodology_sha256:'c'.repeat(64),methodology:'## Scope\nInspect port 443 and 8443.',created_at:'2026-12-01T11:00:00Z',
  stale:false,current_revision:1,
  diff:{format:'unified',text:'--- current instructions\n+++ proposed instructions\n ## Scope\n-Inspect port 443.\n+Inspect port 443 and 8443.',truncated:false,added_lines:1,removed_lines:1}}

interface Options { stepUp?: boolean; knowledge?: string }
async function mock(page: Page, options: Options = {}) {
  const decisions: Array<{path:string;body:unknown}> = []
  let pending = [retained, instruction]
  let actions: unknown[] = []
  let skillWrites = 0
  await pinMockApiOrigin(page)
  await page.route(`${MOCK_API_ORIGIN}/**`, async route => {
    const request = route.request(), url = new URL(request.url())
    const decision = url.pathname.match(/\/instruction-proposals\/([^/]+)\/(accept|reject|rebase)$/)
    if (decision && request.method() === 'POST') {
      decisions.push({path:url.pathname,body:request.postDataJSON()})
      if (decision[2] === 'accept' && options.stepUp) {
        return route.fulfill({status:403,headers:{'x-shakerscan-step-up':'required','access-control-expose-headers':'x-shakerscan-step-up'},json:{detail:'This decision needs your step-up.'}})
      }
      const chosen = pending.find(item => item.id === decision[1])
      pending = pending.filter(item => item.id !== decision[1])
      if (decision[2] === 'accept' && chosen?.kind === 'saved_action') {
        actions = [{id:'00000000-0000-4000-8000-000000000631',target_id:id,name:recipe.name,instructions:recipe.instructions,steps,parameters:{},revision:1,body_sha256:'d'.repeat(64),updated_at:'2026-12-01T12:00:00Z',written_by:'operator:saved-action-proposal',trust:'operator'}]
      }
      return route.fulfill({json:{proposal:{...chosen,status:decision[2] === 'accept' ? 'accepted' : 'rejected'}}})
    }
    if (url.pathname === `/targets/${id}/instruction-proposals`) {
      return route.fulfill({json:{proposals:pending,count:pending.length,has_more:false,total:pending.length,pending_count:pending.length,
        by_kind:{instructions:pending.filter(item => item.kind === 'instructions').length,saved_action:pending.filter(item => item.kind === 'saved_action').length}}})
    }
    if (url.pathname === '/instruction-proposals') {
      return route.fulfill({json:{proposals:pending.slice(0,Number(url.searchParams.get('limit') || 100)).map(item => ({...item,target_name:target.name,target_url:target.url})),
        count:pending.length,has_more:false,total:pending.length,pending_count:pending.length,by_kind:{}}})
    }
    if (url.pathname === `/targets/${id}/actions`) return route.fulfill({json:{target_id:id,revision:actions.length,actions,max_actions:20,authority_granted:false}})
    if (url.pathname === `/targets/${id}/skill`) {
      if (request.method() !== 'GET') skillWrites += 1
      const knowledge = options.knowledge ? {schema_version:'hunt-skill/v2',skill_id:'k',target_id:id,title:'Learned target knowledge',methodology:options.knowledge,version:'2',body_sha256:'e'.repeat(64),updated_at:'2026-12-01T09:00:00Z',written_by:`hunt:${hunt}`} : null
      return route.fulfill({json:{target_id:id,revision:1,skill:null,operator_skill:null,knowledge,trust:'none',max_characters:12000}})
    }
    if (url.pathname === '/targets/inventory') return route.fulfill({json:{targets:[target],total:1,offset:0,limit:50}})
    if (url.pathname === `/targets/${id}/asset`) return route.fulfill({json:{target,origins:[],services:[],credentials:[],request_collections:[],active_findings:{},authorization:null}})
    if (url.pathname === `/targets/${id}/history`) return route.fulfill({json:{asset_id:id,kind:'scans',items:[],total:0,offset:0,limit:25}})
    return route.fulfill({json:{status:'healthy',targets:[],workers:[],hunts:[],total:0,rows:[],has_more:false}})
  })
  return {decisions, skillWrites: () => skillWrites}
}

test('PROPOSALS-001 a finished Hunt\'s retained checks are visible, previewed as text and accepted in the browser', async ({page}) => {
  const api = await mock(page)
  await page.goto(`/targets/${id}/asset#pending-proposals`)
  const actionsCard = page.getByTestId('pending-proposals-saved_action')
  await expect(page.getByTestId('pending-badge-saved_action')).toHaveText('1 pending · 3 steps')
  await expect(page.getByTestId('pending-badge-instructions')).toHaveText('1 pending')
  await expect(page.getByText('Operator-approved replayable checks')).toBeVisible()
  await expect(page.getByText('Operator-owned · authoritative')).toBeVisible()
  // The arrival anchor opened the review; each proposed step is listed, the hostile path as text.
  await expect(actionsCard.getByTestId('proposed-steps').getByRole('listitem')).toHaveCount(3)
  await expect(actionsCard.getByText('GET https://tv.test/health')).toBeVisible()
  await expect(actionsCard.getByText('https://tv.test/static/<img src=x onerror="window.__pwned=1">.js')).toBeVisible()
  await expect(actionsCard.locator('img')).toHaveCount(0)
  expect(await page.evaluate(() => (window as unknown as {__pwned?: number}).__pwned)).toBeUndefined()
  await expect(actionsCard.getByRole('link',{name:'Source Hunt'})).toHaveAttribute('href',`/hunt?target=${id}&run=${hunt}`)
  await expect(actionsCard.getByText(evidence.slice(0,8))).toBeVisible()
  await expect(actionsCard.getByText('shakerscan knowledge review')).toBeVisible()
  // The instruction proposal's title is text too.
  await expect(page.getByTestId('pending-proposals-instructions').getByText('<b>Bold</b> instructions')).toBeVisible()

  await actionsCard.getByRole('button',{name:'Accept'}).click()
  const confirm = page.getByRole('dialog',{name:'Accept this saved action?'})
  await expect(confirm).toContainText('3 step(s)')
  expect(api.decisions).toEqual([])
  await confirm.getByRole('button',{name:'Accept'}).click()
  await expect(page.getByTestId('pending-badge-saved_action')).toHaveCount(0)
  await expect(page.getByRole('heading',{name:'Checks retained from finished Hunts'})).toBeVisible()
  // The accept named the digest of the text that was shown.
  expect(api.decisions).toEqual([{path:`/targets/${id}/instruction-proposals/${retained.id}/accept`,body:{note:null,methodology_sha256:'b'.repeat(64)}}])
})

test('PROPOSALS-002 an instruction change shows the proposed text against the current revision and rejects without writing', async ({page}) => {
  const api = await mock(page)
  await page.goto(`/targets/${id}/asset`)
  const card = page.getByTestId('pending-proposals-instructions')
  // The only pending change is shown expanded: the proposed text, as text.
  await expect(card.getByText('<b>Bold</b> instructions')).toBeVisible()
  await expect(card.locator('pre').filter({hasText:'Inspect port 443 and 8443.'}).first()).toBeVisible()
  await card.getByText(/Difference from the current instructions \(revision 1\)/).click()
  await expect(card.getByText('-Inspect port 443.',{exact:true})).toBeVisible()
  await card.getByRole('button',{name:'Reject'}).click()
  await expect(card).toHaveCount(0)
  expect(api.decisions).toEqual([{path:`/targets/${id}/instruction-proposals/${instruction.id}/reject`,body:{note:null}}])
  expect(api.skillWrites()).toBe(0)
})

test('PROPOSALS-003 an accept the gateway holds for step-up is not made and says so in the browser', async ({page}) => {
  await mock(page, {stepUp: true})
  await page.goto(`/targets/${id}/asset#pending-proposals`)
  const card = page.getByTestId('pending-proposals-saved_action')
  await card.getByRole('button',{name:'Accept'}).click()
  await page.getByRole('dialog',{name:'Accept this saved action?'}).getByRole('button',{name:'Accept'}).click()
  await expect(card.getByRole('status').filter({hasText:'needs your step-up'})).toContainText('shakerscan knowledge review')
  await expect(page.getByTestId('pending-badge-saved_action')).toHaveText('1 pending · 3 steps')
})

test('PROPOSALS-004 learned knowledge is its own advisory card', async ({page}) => {
  await mock(page, {knowledge: 'Port 8443 serves the admin API.'})
  await page.goto(`/targets/${id}/asset`)
  const card = page.getByTestId('target-learned-knowledge-card')
  await expect(card.getByRole('heading',{name:'Learned knowledge'})).toBeVisible()
  await expect(card.getByText('Advisory · never grants authority')).toBeVisible()
  await expect(card.getByText('Port 8443 serves the admin API.')).toBeVisible()
  await expect(card.getByRole('button',{name:'Edit learned knowledge'})).toBeVisible()
})

test('PROPOSALS-005 the Targets list shows how many reviews wait and links each target\'s review', async ({page}) => {
  await mock(page)
  await page.goto('/targets')
  const badge = page.getByTestId('pending-reviews-badge')
  await expect(badge).toContainText('2')
  await badge.click()
  const dialog = page.getByRole('dialog',{name:'Waiting for your review'})
  const link = dialog.getByRole('link',{name:/Living room TV/})
  await expect(link).toContainText('2 pending · 3 steps · 1 instruction change')
  await link.click()
  await expect(page).toHaveURL(new RegExp(`/targets/${id}/asset#pending-proposals$`))
  await expect(page.getByTestId('pending-proposals-instructions')).toBeVisible()
})

test('PROPOSALS-006 following a linked service review link loads and accepts that service\'s proposals, not the host\'s', async ({page}) => {
  const serviceId = '00000000-0000-4000-8000-000000000699'
  const serviceUrl = 'https://tv.test:8443'
  const serviceProposal = {
    ...instruction,
    id: '00000000-0000-4000-8000-000000000698',
    target_id: serviceId,
    title: 'Admin API scope update',
    methodology: '## Scope\nTest /admin on 8443.',
    methodology_sha256: 'f'.repeat(64),
  }
  let servicePending = [serviceProposal]
  const decisions: Array<{path: string; body: unknown}> = []
  await pinMockApiOrigin(page)
  await page.route(`${MOCK_API_ORIGIN}/**`, async route => {
    const request = route.request(), url = new URL(request.url())
    if (url.pathname === `/targets/${serviceId}/asset`) {
      return route.fulfill({json: {
        target,
        requested_target_id: serviceId,
        origins: [{id: serviceId, url: serviceUrl, name: 'TV Admin API', is_active: true, current_membership: true, authorized: true, active_findings_count: 0}],
        services: [], credentials: [], request_collections: [], active_findings: {}, authorization: null,
      }})
    }
    if (url.pathname === `/targets/${serviceId}/instruction-proposals`) {
      return route.fulfill({json: {
        proposals: servicePending, count: servicePending.length, has_more: false,
        total: servicePending.length, pending_count: servicePending.length,
        by_kind: {instructions: servicePending.length, saved_action: 0},
      }})
    }
    if (url.pathname === `/targets/${id}/instruction-proposals`) {
      return route.fulfill({json: {proposals: [], count: 0, has_more: false, total: 0, pending_count: 0, by_kind: {instructions: 0, saved_action: 0}}})
    }
    if (url.pathname === `/targets/${serviceId}/instruction-proposals/${serviceProposal.id}/accept` && request.method() === 'POST') {
      decisions.push({path: url.pathname, body: request.postDataJSON()})
      servicePending = []
      return route.fulfill({json: {proposal: {...serviceProposal, status: 'accepted'}}})
    }
    if (url.pathname === `/targets/${serviceId}/actions`) {
      return route.fulfill({json: {target_id: serviceId, revision: 0, actions: [], max_actions: 20, authority_granted: false}})
    }
    if (url.pathname === `/targets/${serviceId}/skill`) {
      return route.fulfill({json: {target_id: serviceId, revision: 1, skill: null, operator_skill: null, knowledge: null, trust: 'none', max_characters: 12000}})
    }
    if (url.pathname === `/targets/${id}/history`) {
      return route.fulfill({json: {asset_id: id, kind: 'scans', items: [], total: 0, offset: 0, limit: 25}})
    }
    return route.fulfill({json: {status: 'healthy', targets: [], workers: [], hunts: [], total: 0, rows: [], has_more: false}})
  })

  await page.goto(`/targets/${serviceId}/asset#pending-proposals`)
  await expect(page.getByTestId('service-review-scope')).toContainText(serviceUrl)
  const card = page.getByTestId('pending-proposals-instructions')
  await expect(card.getByText('Admin API scope update')).toBeVisible()
  await card.getByRole('button', {name: 'Accept'}).click()
  await page.getByRole('dialog', {name: 'Accept these instructions?'}).getByRole('button', {name: 'Accept'}).click()
  await expect(card).toHaveCount(0)
  expect(decisions).toEqual([{path: `/targets/${serviceId}/instruction-proposals/${serviceProposal.id}/accept`, body: {note: null, methodology_sha256: 'f'.repeat(64)}}])
})
