// Request checks for UI server routes that hand a browser a loopback-only
// operator session (for example the policy operator credential). They keep a
// cross-site page, a DNS-rebound hostname or a reverse proxy in front of a
// loopback UI from obtaining the session. They are browser-facing checks: a
// local process that can reach the UI port can forge headers, which is why the
// API additionally binds each session to a loopback Origin.

export interface HeaderSource {
  get(name: string): string | null
}

const LOOPBACK_HOSTNAMES = new Set(['localhost', '127.0.0.1', '[::1]'])
const DEFAULT_INTERNAL_API_URL = 'http://api:8080'

function hostnameOf(hostHeader: string): string | null {
  const value = hostHeader.trim()
  if (!value || /[\s/@?#\\]/.test(value)) return null
  try {
    const parsed = new URL(`http://${value}`)
    return parsed.hostname.toLowerCase()
  } catch {
    return null
  }
}

function ipv4Octets(value: string): number[] | null {
  const parts = value.split('.')
  if (parts.length !== 4) return null
  const octets = parts.map((part) => (/^\d{1,3}$/.test(part) ? Number(part) : NaN))
  return octets.every((octet) => Number.isInteger(octet) && octet <= 255) ? octets : null
}

// Next.js fills X-Forwarded-For with the socket peer when no proxy set it. Inside
// a container that peer is the bridge gateway (private), or loopback when the UI
// runs on the host. A proxy relaying a tailnet or internet client puts that
// client's address here instead, which this rejects.
function isLocalPeerAddress(raw: string): boolean {
  let value = raw.trim().toLowerCase()
  if (value.startsWith('[') && value.endsWith(']')) value = value.slice(1, -1)
  if (value.startsWith('::ffff:')) value = value.slice('::ffff:'.length)
  const v4 = ipv4Octets(value)
  if (v4) {
    const [a, b] = v4
    return a === 127 || a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)
  }
  if (!value.includes(':') || !/^[0-9a-f:]+$/.test(value)) return false
  if (value === '::1') return true
  // Unique local addresses (fc00::/7), used by IPv6 container networks.
  return /^f[cd][0-9a-f]{0,2}:/.test(value)
}

export function localOperatorRequestAllowed(method: string, headers: HeaderSource): boolean {
  if (method.toUpperCase() !== 'GET') return false

  const host = hostnameOf(headers.get('host') || '')
  if (!host || !LOOPBACK_HOSTNAMES.has(host)) return false

  // Browsers send Sec-Fetch-Site on every fetch; the operator panel fetches this
  // route from its own page, so anything else is cross-site or not a browser.
  if ((headers.get('sec-fetch-site') || '').trim().toLowerCase() !== 'same-origin') return false

  const origin = headers.get('origin')
  if (origin !== null) {
    try {
      const parsed = new URL(origin)
      if (!['http:', 'https:'].includes(parsed.protocol)) return false
      if (parsed.host.toLowerCase() !== (headers.get('host') || '').trim().toLowerCase()) return false
    } catch {
      return false
    }
  }

  // A reverse proxy in front of the UI announces itself with these headers. Next.js
  // itself sets X-Forwarded-Host to the Host and X-Forwarded-For to the socket
  // peer, so only values a proxy would add are refused.
  if (headers.get('forwarded') !== null || headers.get('x-real-ip') !== null) return false
  const forwardedHost = headers.get('x-forwarded-host')
  if (forwardedHost !== null && forwardedHost.trim().toLowerCase() !== (headers.get('host') || '').trim().toLowerCase()) {
    return false
  }
  const forwardedFor = headers.get('x-forwarded-for')
  if (forwardedFor !== null) {
    const hops = forwardedFor.split(',')
    if (hops.length !== 1 || !isLocalPeerAddress(hops[0])) return false
  }
  return true
}

// Server-side base URL of the API inside the deployment network. It is never the
// browser-facing NEXT_PUBLIC_API_URL, which points at the host's published port.
export function internalApiBaseUrl(value: string | undefined = process.env.SHAKERSCAN_INTERNAL_API_URL): string {
  const raw = String(value || '').trim()
  if (!raw) return DEFAULT_INTERNAL_API_URL
  try {
    const parsed = new URL(raw)
    if (!['http:', 'https:'].includes(parsed.protocol)) return DEFAULT_INTERNAL_API_URL
    if (parsed.username || parsed.password || parsed.search || parsed.hash) return DEFAULT_INTERNAL_API_URL
    if (parsed.pathname !== '/') return DEFAULT_INTERNAL_API_URL
    return parsed.origin
  } catch {
    return DEFAULT_INTERNAL_API_URL
  }
}
