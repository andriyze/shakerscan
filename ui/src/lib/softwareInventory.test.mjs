import assert from 'node:assert/strict'
import test from 'node:test'
import { inventoryCommand, readInventoryReport } from './softwareInventory.mjs'

const target = 'f0000000-0000-4000-8000-000000000391'
const pkg = {
  name: 'Example', version: '1:2.8-ubuntu1', vendor: 'Vendor', purl: null, cpe: null,
  review_status: 'candidates', candidates_truncated: false,
  candidates: [{ id: 'CVE-2026-1234', match_type: 'heuristic_product' }],
}
const sample = {
  target_id: target, schema: 'shakerscan-software-inventory/v1', evidence_tier: 'customer_supplied',
  format: 'cyclonedx', generated_at: '2026-12-01T00:00:00.123456+00:00',
  input_sha256: 'f'.repeat(64), snapshot: { status: 'available' }, packages: [pkg],
}
const open = changes => readInventoryReport(new Blob([JSON.stringify({ ...sample, ...changes })]), target)

test('inventory instructions only interpolate canonical UUIDs', () => {
  assert.equal(inventoryCommand(target), `shakerscan intel inventory ${target} < sbom.json > inventory.json`)
  for (const invalid of [null, 'example.test', [target], target + ' && echo test', target + '\n']) {
    assert.equal(inventoryCommand(invalid), null)
  }
})

test('preserve exact versions and candidate IDs while discarding arbitrary report fields', async () => {
  const { report } = await open({
    target_id: target.toUpperCase(),
    packages: [{ ...pkg, notes: 'DO_NOT_DISPLAY', verified: true, comparison_version: '2.8', candidates_truncated: true }],
  })
  assert.deepEqual(report.packages, [{
    name: 'Example', vendor: 'Vendor', version: '1:2.8-ubuntu1', comparison: '2.8', identifiers: '',
    review: 'Review candidates', candidates: 'CVE-2026-1234 (name only) (truncated)',
  }])
  assert.ok(report.available)
})

test('an unavailable snapshot or unresolved identity is visible', async () => {
  const row = { ...pkg, version: null, candidates: [] }
  const { report } = await open({
    format: 'native', snapshot: { status: 'unavailable' }, packages: [{ ...row, review_status: 'unavailable' }],
  })
  assert.equal(report.available, false)
  assert.equal(report.packages[0].review, 'Snapshot unavailable')
  const unresolved = await open({ format: 'spdx', packages: [{ ...row, review_status: 'conflict' }] })
  assert.match(unresolved.report.packages[0].review, /Conflicting/)
})

test('wrong target, schema, trust level, or corrupt data cannot produce a preview', async () => {
  const mismatch = await open({ target_id: target.replace('391', '392') })
  assert.equal(mismatch.report, null)
  assert.match(mismatch.error, /different target/)
  for (const changes of [
    { schema: 'other' }, { evidence_tier: 'authenticated_package_inventory' }, { generated_at: 'yesterday' },
    { input_sha256: 'bad' }, { packages: Array(2001).fill(pkg) }, { packages: [null] }, { packages: [] },
    { snapshot: { status: 'unavailable' } }, { packages: [{ ...pkg, candidates: [] }] },
    ...[{ review_status: '__proto__' }, { name: 'name\u202e' }, { vendor: {} }, { version: '1'.repeat(129) },
      { candidates: Array(21).fill(pkg.candidates[0]) }, { candidates: [{ id: 'invalid' }] }]
      .map(changes => ({ packages: [{ ...pkg, ...changes }] })),
  ]) assert.equal((await open(changes)).report, null)
  for (const bytes of ['{"broken":"DO_NOT_DISPLAY"', Uint8Array.from([0xff])]) {
    const result = await readInventoryReport(new Blob([bytes]), target)
    assert.equal(result.report, null)
    assert.doesNotMatch(result.error, /DO_NOT_DISPLAY/)
  }
})

test('oversized reports are rejected before reading their contents', async () => {
  let reads = 0
  const result = await readInventoryReport({ size: 16 * 1024 * 1024 + 1, arrayBuffer() { reads++ } }, target)
  assert.equal(reads, 0)
  assert.match(result.error, /16 MiB/)
})
