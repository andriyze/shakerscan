import { spawn, spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { readFile } from 'node:fs/promises'
import { randomInt } from 'node:crypto'
import { tmpdir } from 'node:os'
import path from 'node:path'
import readline from 'node:readline'
import { expect, test } from '@playwright/test'

const REAL_STACK = process.env.PLAYWRIGHT_REAL_STACK === '1'
const API = process.env.SHAKERSCAN_API_URL || 'http://localhost:8080'
const REPO_ROOT = path.resolve(__dirname, '../../..')
const PYTHON = process.env.SHAKERSCAN_E2E_PYTHON || 'python3'

function cleanEnv(extra: Record<string, string>): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env }
  for (const key of Object.keys(env)) {
    if (key.startsWith('SHAKERSCAN_')) delete env[key]
  }
  return { ...env, ...extra }
}

function runCli(args: string[], cfgDir: string) {
  return spawnSync(PYTHON, ['-m', 'shakerscan', ...args], {
    cwd: REPO_ROOT,
    env: cleanEnv({
      SHAKERSCAN_API_URL: API,
      SHAKERSCAN_CONFIG_DIR: cfgDir,
      PYTHONPATH: path.join(REPO_ROOT, 'client', 'src'),
    }),
    encoding: 'utf8',
    timeout: 30_000,
  })
}

class LiveMcpAgent {
  private proc: ReturnType<typeof spawn>
  private lines: AsyncIterator<string>
  private nextId = 0

  constructor() {
    this.proc = spawn(PYTHON, [path.join(REPO_ROOT, 'scripts', 'shakerscan_mcp.py')], {
      cwd: REPO_ROOT,
      env: cleanEnv({ SHAKERSCAN_API_URL: API }),
      stdio: ['pipe', 'pipe', 'pipe'],
    })
    const rl = readline.createInterface({ input: this.proc.stdout! })
    this.lines = rl[Symbol.asyncIterator]()
  }

  async request(method: string, params?: Record<string, unknown>) {
    this.nextId += 1
    const msg: Record<string, unknown> = { jsonrpc: '2.0', id: this.nextId, method }
    if (params !== undefined) msg.params = params
    this.proc.stdin!.write(`${JSON.stringify(msg)}\n`)
    const next = await this.lines.next()
    if (next.done || !next.value) throw new Error(`MCP process exited before replying to ${method}`)
    const reply = JSON.parse(next.value)
    expect(reply.id).toBe(this.nextId)
    return reply
  }

  async callTool(name: string, args: Record<string, unknown>) {
    const reply = await this.request('tools/call', { name, arguments: args })
    expect(reply.error, JSON.stringify(reply)).toBeUndefined()
    expect(reply.result?.isError, JSON.stringify(reply)).toBeFalsy()
    return reply.result.structuredContent
  }

  async close() {
    this.proc.stdin?.end()
    await new Promise<void>(resolve => {
      this.proc.once('exit', () => resolve())
      setTimeout(() => {
        this.proc.kill()
        resolve()
      }, 5000)
    })
  }
}

test('real user and agent E2E journey across UI, CLI, MCP and API on the live stack', async ({ browser, page, request, baseURL }, testInfo) => {
  test.skip(!REAL_STACK, 'real-stack user journey acceptance')
  // This test writes durable operator records. Only run where the runner owns
  // the entire database and removes its volumes, even after a failed test.
  expect(process.env.PLAYWRIGHT_DISPOSABLE_STACK, 'Use a disposable stack with volume teardown').toBe('1')
  const loopback = /^https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?\/?$/
  expect(baseURL).toMatch(loopback)
  expect(API).toMatch(loopback)
  const pageErrors: string[] = []
  page.on('pageerror', err => pageErrors.push(err.message))

  const cfgDir = mkdtempSync(path.join(tmpdir(), 'shakerscan-cli-e2e-'))
  const suffix = `${testInfo.project.name}-${Date.now()}`
  const hostIp = `198.18.${randomInt(1, 250)}.${randomInt(1, 250)}`
  const targetUrl = `https://${hostIp}`
  const targetName = `E2E Journey ${suffix}`
  let huntId = ''

  try {
    // -------------------------------------------------------------------------
    // 1. CLI operator: verify removed `ssh` command, verify catalog exposes
    //    assessment routes, and create a real lab target via `shakerscan api`.
    // -------------------------------------------------------------------------
    const removedSsh = runCli(['ssh', 'hosts'], cfgDir)
    expect(removedSsh.status).not.toBe(0)

    const cliCatalog = runCli(['catalog', 'cli', '--json'], cfgDir)
    expect(cliCatalog.status, cliCatalog.stderr).toBe(0)
    const cliCommands = (JSON.parse(cliCatalog.stdout).commands as { command: string }[]).map(c => c.command)
    expect(cliCommands).not.toContain('shakerscan ssh')
    expect(cliCommands).toContain('shakerscan api')

    const restCatalog = runCli(['catalog', 'rest', '--area', 'targets', '--search', 'assessments', '--json'], cfgDir)
    expect(restCatalog.status, restCatalog.stderr).toBe(0)
    const restRoutes = (JSON.parse(restCatalog.stdout).routes as { method: string; path: string }[])
      .map(r => `${r.method} ${r.path}`)
    expect(restRoutes).toContain('GET /targets/{target_id}/assessments')
    expect(restRoutes).toContain('PUT /targets/{target_id}/assessments/notes')
    expect(restRoutes).toContain('POST /targets/{target_id}/assessments/snapshots')
    expect(restRoutes).toContain('DELETE /targets/{target_id}/assessments/snapshots/{snapshot_id}')

    const createdTarget = runCli(
      ['api', 'POST', '/targets/hosts', JSON.stringify({ locator: hostIp, name: targetName, environment: 'lab' })],
      cfgDir,
    )
    expect(createdTarget.status, createdTarget.stderr).toBe(0)
    const targetId = JSON.parse(createdTarget.stdout).id
    expect(targetId).toBeTruthy()

    // Record a real manual finding containing both an email (standard pattern)
    // and a custom literal term (`CodenameAlpha`) for live redaction testing.
    const createdFinding = runCli(
      ['api', 'POST', '/findings/manual', JSON.stringify({
        target: targetUrl,
        title: `CodenameAlpha exposure affecting analyst@acme.example (${suffix})`,
        severity: 'high',
        description: 'Recorded via real CLI operator flow for E2E assessment verification.',
        category: 'Access Control',
        evidence: 'Observed unauthenticated metadata response.',
        notes: 'Disposable E2E finding.',
      })],
      cfgDir,
    )
    expect(createdFinding.status, createdFinding.stderr).toBe(0)
    const findingId = JSON.parse(createdFinding.stdout).id
    const findingTargetId = JSON.parse(createdFinding.stdout).target_id || targetId

    // -------------------------------------------------------------------------
    // 2. Browser operator: write target instructions, navigate to Investigations,
    //    verify no removed Command Palette opens on Ctrl+K, save notes, and
    //    resolve a real two-tab concurrent edit conflict (409).
    // -------------------------------------------------------------------------
    await page.goto(`/targets/${targetId}/asset`)
    // Let the card's initial read settle before the editor fetches its own revision.
    await expect(page.getByText('Login steps & success signals', { exact: true })).toBeVisible()
    await page.getByRole('button', { name: `Create instructions for ${targetName}` }).click()
    const instrDialog = page.getByRole('dialog', { name: 'Target instructions', exact: true })
    await instrDialog.getByLabel('Skill title').fill('Real E2E methodology')
    await instrDialog.getByLabel('Instructions', { exact: true }).fill('## Scope\nInspect /api/internal/render.')
    await instrDialog.getByRole('button', { name: 'Save instructions', exact: true }).click()
    await expect(instrDialog).toBeHidden()

    await page.goto(`/investigations?target=${findingTargetId}&tab=notes`)
    await page.keyboard.press('Control+k')
    await expect(page.getByRole('dialog', { name: 'Command palette' })).toHaveCount(0)

    const notes = page.getByLabel('Investigation notes')
    await expect(notes).toHaveValue('')
    const rev1Note = `Operator initial triage note ${suffix}`
    await notes.fill(rev1Note)
    await page.getByRole('button', { name: 'Save notes' }).click()
    await expect(page.getByText('Saved revision 1')).toBeVisible()

    // Reload Tab 1 to prove real PostgreSQL persistence.
    await page.reload()
    await expect(notes).toHaveValue(rev1Note)

    // Open a REAL second browser tab on the same target to create a genuine 409 conflict.
    const secondContext = await browser.newContext()
    const secondTab = await secondContext.newPage()
    try {
      await secondTab.goto(`/investigations?target=${findingTargetId}&tab=notes`)
      const tab2Notes = secondTab.getByLabel('Investigation notes')
      await expect(tab2Notes).toHaveValue(rev1Note)
      await tab2Notes.fill(`Second operator tab update ${suffix}`)
      await secondTab.getByRole('button', { name: 'Save notes' }).click()
      await expect(secondTab.getByText('Saved revision 2')).toBeVisible()
    } finally {
      await secondContext.close()
    }

    // Tab 1 still holds revision 1 -> saving a new draft triggers real 409 conflict recovery.
    const mergedDraft = `Tab 1 merged draft ${suffix}`
    await notes.fill(mergedDraft)
    await page.getByRole('button', { name: 'Save notes' }).click()
    await expect(page.getByText(/Someone saved a newer revision/)).toBeVisible()
    await expect(page.getByText(`Second operator tab update ${suffix}`)).toBeVisible()
    await page.getByRole('button', { name: 'Keep editing my draft' }).click()
    await page.getByRole('button', { name: 'Save notes' }).click()
    await expect(page.getByText('Saved revision 3')).toBeVisible()

    // -------------------------------------------------------------------------
    // 3. Real AI agent over MCP stdio JSON-RPC 2.0: discover tools/catalog/skills,
    //    start a real Hunt on the host target, run 4 consecutive routine reads +
    //    1 instruction proposal + 3 routine reads -> produces a real Inbox item
    //    and real folded bursts on the Hunt Timeline.
    // -------------------------------------------------------------------------
    const mcp = new LiveMcpAgent()
    const proposalTitle = `Inspect admin route (${suffix})`
    try {
      const init = await mcp.request('initialize', {
        protocolVersion: '2024-11-05',
        capabilities: {},
        clientInfo: { name: 'real-e2e-agent', version: '1.0' },
      })
      expect(init.result?.serverInfo?.name).toBeTruthy()

      const tools = await mcp.request('tools/list')
      const toolNames = (tools.result.tools as { name: string }[]).map(t => t.name)
      expect(toolNames).toContain('shakerscan_catalog')
      expect(toolNames).toContain('shakerscan_hunt_start')
      expect(toolNames).toContain('shakerscan_hunt_capability')

      const mcpCliCat = await mcp.callTool('shakerscan_catalog', { section: 'cli' })
      expect((mcpCliCat.commands as { command: string }[]).map(c => c.command)).not.toContain('shakerscan ssh')

      const mcpRestCat = await mcp.callTool('shakerscan_catalog', {
        section: 'rest', area: 'targets', search: 'assessments',
      })
      expect((mcpRestCat.routes as { path: string }[]).some(r => r.path === '/targets/{target_id}/assessments')).toBe(true)

      const skills = await mcp.callTool('shakerscan_hunt_skills', { target_kind: 'web' })
      expect(Array.isArray(skills.skills) && skills.skills.length > 0).toBe(true)

      const listedTargets = await mcp.callTool('shakerscan_targets', { limit: 100 })
      expect(listedTargets.targets.length).toBeGreaterThan(0)
      expect(listedTargets.targets.length).toBeLessThanOrEqual(100)
      expect(listedTargets.targets.every((row: { id: string }) => row.id)).toBeTruthy()
      const findingTarget = await mcp.callTool('shakerscan_target', { action: 'get', target_id: findingTargetId })
      expect(findingTarget.id).toBe(findingTargetId)

      const hostDetail = await mcp.callTool('shakerscan_target', { action: 'get', target_id: targetId })
      expect(hostDetail.id).toBe(targetId)

      const started = await mcp.callTool('shakerscan_hunt_start', {
        target_id: targetId,
        target_kind: 'network',
        goal: 'Review target instructions and propose methodology refinement without active traffic.',
        policy: { active_testing: false },
        capabilities: [],
      })
      huntId = started.hunt_id
      expect(huntId).toBeTruthy()

      for (let i = 1; i <= 4; i++) {
        await mcp.callTool('shakerscan_hunt_capability', {
          hunt_id: huntId,
          capability_name: 'targets.skill.read',
          input: {},
          idempotency_key: `e2e-read-before-${suffix}-${i}`,
          view: 'compact',
        })
      }
      await mcp.callTool('shakerscan_hunt_capability', {
        hunt_id: huntId,
        capability_name: 'targets.skill.propose',
        input: {
          title: proposalTitle,
          methodology: '## Scope\nInspect /api/internal/render and /api/hooks/notify.',
          reason: 'JS bundle exposes undocumented routes.',
          base_revision: 1,
        },
        idempotency_key: `e2e-propose-${suffix}`,
        view: 'compact',
      })
      for (let i = 1; i <= 3; i++) {
        await mcp.callTool('shakerscan_hunt_capability', {
          hunt_id: huntId,
          capability_name: 'targets.skill.read',
          input: {},
          idempotency_key: `e2e-read-after-${suffix}-${i}`,
          view: 'compact',
        })
      }

      const mcpFindings = await mcp.callTool('shakerscan_findings', { limit: 50 })
      expect(mcpFindings.findings.length).toBeGreaterThan(0)
      expect(mcpFindings.findings.length).toBeLessThanOrEqual(50)
      expect(mcpFindings.findings.every((row: { id: string }) => row.id)).toBeTruthy()
      const finding = await mcp.callTool('shakerscan_finding', { action: 'get', finding_id: findingId })
      expect(finding).toMatchObject({ id: findingId, target_id: findingTargetId })
    } finally {
      await mcp.close()
    }

    // -------------------------------------------------------------------------
    // 4. Browser operator on /inbox and /hunt: verifies cross-surface visibility
    //    of the MCP agent's proposal in Operator Inbox (with Ctrl+Shift+U focus)
    //    and routine-action work-trace folding on the real Hunt Timeline (#899+#902).
    // -------------------------------------------------------------------------
    await page.goto('/inbox')
    await expect(page.getByRole('heading', { name: 'Inbox', exact: true })).toBeVisible()
    await page.getByLabel('Filter decisions').fill(proposalTitle)
    const decisionRows = page.getByRole('list', { name: 'Decisions and follow-up' }).getByRole('listitem')
    await expect(decisionRows).toHaveCount(1)
    await expect(decisionRows.first()).toContainText(proposalTitle)
    // Focus out of the search box and use real Ctrl+Shift+U keyboard navigation.
    await page.getByRole('heading', { name: 'Inbox', exact: true }).click()
    await page.keyboard.press('Control+Shift+u')
    await expect(decisionRows.first()).toBeFocused()

    await page.goto(`/hunt?run=${huntId}`)
    await page.getByRole('button', { name: /^Timeline / }).click()
    const foldButton = page.getByRole('button', { name: /Worked for .* routine actions/ }).first()
    await expect(foldButton).toBeVisible()
    await expect(foldButton).toHaveAttribute('aria-expanded', 'false')
    await foldButton.click()
    await expect(foldButton).toHaveAttribute('aria-expanded', 'true')
    await expect(page.getByRole('list', { name: 'Expanded routine actions' }).first()).toContainText('targets.skill.read')

    // -------------------------------------------------------------------------
    // 5. Browser + CLI + API on Frozen Assessments & Redaction Workbench (#897+#898+#902):
    //    freeze v1 with the real finding, redact standard email + custom literal
    //    `CodenameAlpha`, survive Refresh, download & verify real .md file, delete
    //    the finding, freeze v2 via CLI, compare v2 vs v1 in Browser, verify masks
    //    reset on version switch, delete v1 via ConfirmDialog, and verify privacy headers.
    // -------------------------------------------------------------------------
    await page.goto(`/investigations?target=${findingTargetId}&tab=review`)
    await page.getByRole('button', { name: 'Save assessment version' }).click()
    await expect(page.getByText(/SHA-256 [a-f0-9]{64}/)).toBeVisible()
    await expect(page.getByText(`CodenameAlpha exposure affecting analyst@acme.example (${suffix})`)).toBeVisible()

    const ws1 = await (await request.get(`${API}/targets/${findingTargetId}/assessments`)).json()
    expect(ws1.snapshots).toHaveLength(1)
    const v1Id: string = ws1.snapshots[0].id

    const terms = page.getByLabel(/Custom literal terms/)
    await terms.fill('CodenameAlpha')
    await page.getByRole('tabpanel').getByRole('button', { name: 'Refresh', exact: true }).click()
    await expect(terms).toHaveValue('CodenameAlpha')

    const templateSelect = page.getByLabel('Report template')
    await templateSelect.selectOption('Evidence register')
    await templateSelect.selectOption('Executive brief')
    await page.getByText(/Preview exported Markdown/).click()
    const preview = page.getByRole('tabpanel').locator('pre')
    await expect(preview).toContainText('Findings: 1')
    await expect(preview).toContainText('█ exposure affecting')
    const previewText = await preview.innerText()
    expect(previewText).not.toContain('CodenameAlpha')
    expect(previewText).not.toContain('analyst@acme.example')

    const downloadPromise = page.waitForEvent('download')
    await page.getByRole('button', { name: 'Download .md' }).click()
    const download = await downloadPromise
    expect(download.suggestedFilename()).toMatch(/\.md$/)
    expect(await readFile(await download.path(), 'utf8')).toBe(previewText)

    // Triage the live finding to `resolved` through the real CLI and freeze v2 ->
    // v1 stays immutable (`active`), while comparing v2 against v1 shows `Changed`.
    const resolveFinding = runCli(
      ['api', 'PATCH', `/findings/${findingId}`, JSON.stringify({ status: 'resolved' })],
      cfgDir,
    )
    expect(resolveFinding.status, resolveFinding.stderr).toBe(0)

    const v2Cli = runCli(['api', 'POST', `/targets/${findingTargetId}/assessments/snapshots`, '{}'], cfgDir)
    expect(v2Cli.status, v2Cli.stderr).toBe(0)
    const v2Id: string = JSON.parse(v2Cli.stdout).id

    await page.getByRole('tabpanel').getByRole('button', { name: 'Refresh', exact: true }).click()
    await page.getByLabel('Selected version').selectOption(v2Id)
    await expect(terms).toHaveValue('')
    await terms.fill('CodenameAlpha')
    await page.getByLabel('Compare against').selectOption(v1Id)
    await expect(terms).toHaveValue('CodenameAlpha')
    await expect(page.getByText('Changed', { exact: true })).toBeVisible()

    // Switch to v1 (masks reset), verify v1 is still immutable (`active`), then delete v1 via dialog.
    await page.getByLabel('Selected version').selectOption(v1Id)
    await expect(terms).toHaveValue('')
    await expect(page.getByText(`CodenameAlpha exposure affecting analyst@acme.example (${suffix})`)).toBeVisible()

    await page.getByRole('button', { name: 'Delete version' }).click()
    const confirmDialog = page.getByRole('dialog', { name: 'Delete this assessment version?' })
    await expect(confirmDialog).toBeVisible()
    await confirmDialog.getByRole('button', { name: 'Delete version' }).click()
    await expect.poll(async () => {
      const res = runCli(['api', 'GET', `/targets/${findingTargetId}/assessments`], cfgDir)
      return JSON.parse(res.stdout).snapshots.length
    }).toBe(1)

    // Compare each gateway restriction with a populated, unrestricted workspace.
    // The passive Hunt belongs to the host, not the finding's web origin.
    const finishedId = huntId
    const finish = await request.post(`${API}/hunts/${finishedId}/finish`, {
      data: { summary: 'Passive instruction review completed.', next_actions: [] },
    })
    expect(finish.ok()).toBeTruthy()
    expect((await finish.json()).status).toBe('completed')
    huntId = ''
    const workspace = `${API}/targets/${targetId}/assessments`
    const unrestricted = await request.get(workspace)
    expect(unrestricted.ok()).toBeTruthy()
    const visible = await unrestricted.json()
    expect(visible.hunts).toContainEqual(expect.objectContaining({ id: finishedId }))
    expect(visible.providers).toContainEqual(expect.objectContaining({ id: expect.any(String) }))

    const hiddenRes = await request.get(workspace, {
      headers: { 'X-ShakerScan-Hide-Hunts': '1' },
    })
    expect(hiddenRes.ok()).toBeTruthy()
    expect(await hiddenRes.json()).toMatchObject({ hunts: [], providers: visible.providers })

    const deniedRes = await request.get(workspace, {
      headers: { 'X-ShakerScan-Model-Egress': 'deny' },
    })
    expect(deniedRes.ok()).toBeTruthy()
    expect(await deniedRes.json()).toMatchObject({ providers: [], hunts: visible.hunts })

    expect(pageErrors).toEqual([])
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true)
  } finally {
    try {
      // A failed journey can leave the fixture Hunt running. Record deletion
      // needs an operator approval, so leave the database to stack teardown.
      if (huntId) {
        const cancelled = await request.post(`${API}/hunts/${huntId}/cancel`)
        await expect(cancelled).toBeOK()
        expect(await cancelled.json()).toMatchObject({ hunt_id: huntId, status: 'cancelled' })
      }
    } finally {
      rmSync(cfgDir, { recursive: true, force: true })
    }
  }
})
