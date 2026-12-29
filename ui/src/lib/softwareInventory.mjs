/** Display-only customer evidence. Keep the allowlisted fields separate from service receipts. */
const MAX_REPORT_BYTES = 16 * 1024 * 1024
const targetPattern = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i
const matchLabels = new Map([
  ['heuristic_product', 'name only'],
  ['exact_cpe_version_range', 'CPE and version range'],
  ['exact_cpe_version_unknown', 'CPE only'],
])
const reviewLabels = new Map([
  ['unavailable', 'Snapshot unavailable'],
  ['conflict', 'Conflicting identifiers'],
  ['version_unknown', 'Version unknown'],
  ['candidates', 'Review candidates'],
  ['no_match', 'No match in snapshot'],
  ['unmapped', 'No product mapping'],
  ['limit_reached', 'Review limit reached'],
])

export function inventoryCommand(targetId) {
  if (typeof targetId !== 'string' || !targetPattern.test(targetId)) return null
  return `shakerscan intel inventory ${targetId} < sbom.json > inventory.json`
}

function label(value, limit) {
  return typeof value === 'string' && value.length <= limit * 2 && Array.from(value).length <= limit && value.trim().length > 0
    && !/[\u0000-\u001f\u007f-\u009f\u2028-\u202e\u2066-\u2069\ud800-\udfff]/u.test(value)
}

function validPackage(row) {
  return label(row?.name, 256) && (row.vendor === null || label(row.vendor, 256))
    && (row.version === null || label(row.version, 128))
    && (row.comparison_version == null || label(row.comparison_version, 512))
    && (row.cpe === null || label(row.cpe, 512)) && (row.purl === null || label(row.purl, 512))
    && reviewLabels.has(row.review_status) && typeof row.candidates_truncated === 'boolean'
    && Array.isArray(row.candidates) && row.candidates.length <= 20
    && (row.review_status === 'candidates') === (row.candidates.length > 0)
    && row.candidates.every(item => typeof item?.id === 'string' && /^CVE-\d{4}-\d{4,19}$/.test(item.id)
      && matchLabels.has(item.match_type))
}

/** @param {Blob} file @param {string} targetId */
export async function readInventoryReport(file, targetId) {
  const invalid = { error: 'Choose a valid ShakerScan software inventory report.', report: null }
  if (file.size > MAX_REPORT_BYTES) return { error: 'The report exceeds 16 MiB.', report: null }
  try {
    const doc = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(await file.arrayBuffer()))
    if (doc?.schema !== 'shakerscan-software-inventory/v1' || doc.evidence_tier !== 'customer_supplied'
      || !inventoryCommand(targetId) || !inventoryCommand(doc.target_id)
      || !['cyclonedx', 'spdx', 'native'].includes(doc.format)
      || !['available', 'unavailable'].includes(doc.snapshot?.status)
      || typeof doc.input_sha256 !== 'string' || !/^[0-9a-f]{64}$/i.test(doc.input_sha256)
      || !label(doc.generated_at, 40) || !/^\d{4}-\d{2}-\d{2}T/.test(doc.generated_at)
      || !Number.isFinite(Date.parse(doc.generated_at))
      || !Array.isArray(doc.packages) || !doc.packages.length || doc.packages.length > 2000
      || !doc.packages.every(validPackage)
      || (doc.snapshot.status === 'unavailable' && doc.packages.some(row => row.candidates.length))) return invalid
    if (doc.target_id.toLowerCase() !== targetId.toLowerCase()) {
      return { error: 'This report belongs to a different target.', report: null }
    }
    return { error: null, report: {
      format: String(doc.format), generated: new Date(doc.generated_at).toLocaleString(),
      digest: String(doc.input_sha256),
      available: doc.snapshot.status === 'available',
      packages: Array.from(doc.packages, displayPackage),
    } }
  } catch {
    return invalid
  }
}

/** @param {{name: string, vendor: string | null, version: string | null, comparison_version?: string,
 * cpe: string | null, purl: string | null, review_status: string,
 * candidates: Array<{id: string, match_type: string}>, candidates_truncated: boolean}} row */
function displayPackage(row) {
  return {
    name: String(row.name), vendor: String(row.vendor || ''), version: String(row.version || ''),
    identifiers: [row.purl, row.cpe].filter(Boolean).join('\n'),
    comparison: row.comparison_version === row.version ? '' : String(row.comparison_version || ''),
    review: String(reviewLabels.get(row.review_status)),
    candidates: row.candidates.map(item => `${item.id} (${matchLabels.get(item.match_type)})`).join(', ')
      + (row.candidates_truncated ? ' (truncated)' : ''),
  }
}
