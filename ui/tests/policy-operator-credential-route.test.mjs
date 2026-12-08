import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import test from 'node:test'

import { internalApiBaseUrl, localOperatorRequestAllowed } from '../src/lib/localOperatorRequest.ts'

const root = path.resolve(import.meta.dirname, '..')
const route = fs.readFileSync(path.join(root, 'src/app/api/policy-profiles/operator-credential/route.ts'), 'utf8')

function headers(values) {
  const map = new Map(Object.entries(values).map(([key, value]) => [key.toLowerCase(), value]))
  return { get: (name) => (map.has(name.toLowerCase()) ? map.get(name.toLowerCase()) : null) }
}

// What Next.js hands the route for the operator panel's same-origin fetch from a
// browser on the host, through the container's published loopback port.
const browser = {
  host: 'localhost:3000',
  'sec-fetch-site': 'same-origin',
  'x-forwarded-host': 'localhost:3000',
  'x-forwarded-for': '172.18.0.1',
}

test('same-origin loopback browser fetch is allowed', () => {
  assert.equal(localOperatorRequestAllowed('GET', headers(browser)), true)
  for (const host of ['127.0.0.1:3000', '[::1]:3000', 'localhost']) {
    assert.equal(localOperatorRequestAllowed('GET', headers({ ...browser, host, 'x-forwarded-host': host })), true, host)
  }
  assert.equal(localOperatorRequestAllowed('GET', headers({ ...browser, origin: 'http://localhost:3000' })), true)
  assert.equal(localOperatorRequestAllowed('GET', headers({ ...browser, 'x-forwarded-for': '::ffff:127.0.0.1' })), true)
})

test('non-GET, non-loopback hosts and DNS-rebound names are refused', () => {
  assert.equal(localOperatorRequestAllowed('POST', headers(browser)), false)
  for (const host of ['scanner.example.com', 'localhost.attacker.example', '10.0.0.5:3000', 'ui:3000', '', '127.0.0.1@evil']) {
    assert.equal(localOperatorRequestAllowed('GET', headers({ ...browser, host, 'x-forwarded-host': host })), false, host)
  }
  assert.equal(localOperatorRequestAllowed('GET', headers({ 'sec-fetch-site': 'same-origin' })), false)
})

test('cross-site, missing Sec-Fetch-Site and foreign Origin are refused', () => {
  const { 'sec-fetch-site': _ignored, ...withoutFetchSite } = browser
  assert.equal(localOperatorRequestAllowed('GET', headers(withoutFetchSite)), false)
  for (const site of ['cross-site', 'same-site', 'none']) {
    assert.equal(localOperatorRequestAllowed('GET', headers({ ...browser, 'sec-fetch-site': site })), false, site)
  }
  for (const origin of ['https://evil.example', 'http://localhost:4000', 'http://127.0.0.1:3000', 'null', 'file://']) {
    assert.equal(localOperatorRequestAllowed('GET', headers({ ...browser, origin })), false, origin)
  }
})

test('requests relayed by a reverse proxy are refused', () => {
  assert.equal(localOperatorRequestAllowed('GET', headers({ ...browser, forwarded: 'for=100.64.1.2' })), false)
  assert.equal(localOperatorRequestAllowed('GET', headers({ ...browser, 'x-real-ip': '203.0.113.9' })), false)
  assert.equal(localOperatorRequestAllowed('GET', headers({ ...browser, 'x-forwarded-host': 'scanner.tailnet.ts.net' })), false)
  for (const peer of ['203.0.113.9', '100.64.1.2', '172.18.0.1, 127.0.0.1', '2001:db8::1', 'garbage']) {
    assert.equal(localOperatorRequestAllowed('GET', headers({ ...browser, 'x-forwarded-for': peer })), false, peer)
  }
})

test('internal API base comes from server configuration with a safe fallback', () => {
  assert.equal(internalApiBaseUrl(undefined), 'http://api:8080')
  assert.equal(internalApiBaseUrl(''), 'http://api:8080')
  assert.equal(internalApiBaseUrl('http://shakerscan-api:9090/'), 'http://shakerscan-api:9090')
  for (const bad of ['ftp://api:21', 'http://user:pw@api:8080', 'http://api:8080/x', 'not a url']) {
    assert.equal(internalApiBaseUrl(bad), 'http://api:8080', bad)
  }
})

test('route gates on the request checks before using the bootstrap secret', () => {
  assert.match(route, /export async function GET\(request: NextRequest\)/)
  const gate = route.indexOf('localOperatorRequestAllowed(request.method, request.headers)')
  const secret = route.indexOf('MODEL_INTAKE_LOCAL_SESSION_SECRET')
  assert.ok(gate > 0 && secret > gate)
  assert.match(route, /status: 403/)
  assert.match(route, /\$\{internalApiBaseUrl\(\)\}\/policy-profiles\/operator-session/)
  assert.doesNotMatch(route, /http:\/\/api:8080/)
})
