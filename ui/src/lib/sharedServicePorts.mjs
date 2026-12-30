/**
 * Classify retained service knowledge the way the API does
 * (api/exposure/service_inventory.py `presence`): only a port a probe saw
 * answer is a discovered port. An nmap `open|filtered` result means no reply
 * was received, so it is an unconfirmed probe, never a service to Hunt.
 */
export function presenceOf(service) {
  if (typeof service?.presence === 'string' && service.presence) return service.presence
  const state = String(service?.state || 'unknown').toLowerCase()
  if (state === 'open') return 'observed_open'
  if (state === 'open|filtered' || state === 'unknown') return 'inconclusive'
  return 'not_observed'
}

function portKey(record) {
  return `${String(record.transport || '').toLowerCase()}/${record.port}`
}

function groupBy(records, keyFor) {
  const groups = new Map()
  for (const record of records) {
    const key = keyFor(record)
    if (!groups.has(key)) groups.set(key, [])
    groups.get(key).push(record)
  }
  return groups
}

// Scan and Hunt receipts can omit a binding field. Fill it only when unambiguous
// within the same locator, never from a previous address or another virtual host.
function byField(records, field) {
  const values = [...new Set(records.map(record => record[field]).filter(Boolean))]
  return groupBy(records, record => record[field] || (values.length === 1 ? values[0] : ''))
}

function mergeRows(rows, group) {
  const best = group.reduce((a, b) => identityRank(b) > identityRank(a) ? b : a)
  const address = group.find(item => item.address)?.address || best.address
  const historical = best.binding_status === 'historical_locator'
  const origin = group.find(item => item.application_origin)?.application_origin
  const key = JSON.stringify([portKey(best), address, origin, !address && historical])
  const existing = rows.get(key)
  const evidence = existing?.evidence || []
  for (const item of group) evidence.push(...(item.evidence || []))
  // The same explicit endpoint may span locator changes. Keep the current
  // observation intact even if the historical one has a more specific name.
  if (!existing || !historical) {
    rows.set(key, { ...best, address, evidence })
  }
}

function identityRank(record) {
  const named = !['', 'unknown', 'tcpwrapped'].includes(String(record.service || '').trim().toLowerCase())
  if (named) return record.application_origin ? 3 : 2
  return record.application_origin ? 1 : 0
}

/** Split records into confirmed ports, unconfirmed probes and a count of closed/filtered ones. */
export function partitionSharedServices(services) {
  const confirmed = new Map()
  const unconfirmed = new Map()
  let notObservedCount = 0
  const observed = []
  for (const service of Array.isArray(services) ? services : []) {
    const presence = presenceOf(service)
    if (presence === 'observed_open' || presence === 'inconclusive') observed.push(service)
    else notObservedCount += 1
  }
  const ports = groupBy(observed, item => `${portKey(item)}/${item.binding_status === 'historical_locator'}`)
  for (const port of ports.values()) {
    for (const address of byField(port, 'address').values()) {
      for (const group of byField(address, 'application_origin').values()) {
        const open = group.filter(item => presenceOf(item) === 'observed_open')
        if (open.length) mergeRows(confirmed, open)
        // An open receipt without an address or origin cannot confirm a specific one.
        const pending = group.filter(item => presenceOf(item) === 'inconclusive' &&
          !open.some(row => (!item.address || item.address === row.address) &&
            (!item.application_origin || item.application_origin === row.application_origin)))
        if (pending.length) mergeRows(unconfirmed, pending)
      }
    }
  }
  return { confirmed: [...confirmed.values()], unconfirmed: [...unconfirmed.values()], notObservedCount }
}

/** Hunt link for a confirmed open port at a current address; null otherwise. */
export function sharedServiceHuntHref(service, targetId) {
  if (presenceOf(service) !== 'observed_open' || service?.binding_status === 'historical_locator') return null
  const params = new URLSearchParams({
    target: targetId,
    objective: `Investigate observed ${service.transport}/${service.port} on this target. Query existing service evidence before executing capabilities.`,
  })
  return `/hunt?${params}`
}

/**
 * One label per distinct source of a port's evidence, with how often it was seen: a Hunt that
 * probed a port twelve times is "Hunt 79d5443a · succeeded ×12", not the same text twelve times.
 */
export function summarizeEvidence(evidence, fallbackStatus) {
  const counts = new Map()
  for (const item of evidence || []) {
    const source = item?.hunt_id ? `Hunt ${String(item.hunt_id).slice(0, 8)}` : item?.scan_id ? `Scan ${String(item.scan_id).slice(0, 8)}` : 'Observation'
    const label = `${source} · ${item?.status || fallbackStatus || 'observed'}`
    counts.set(label, (counts.get(label) || 0) + 1)
  }
  return [...counts.entries()].map(([label, count]) => ({ label, count }))
}
