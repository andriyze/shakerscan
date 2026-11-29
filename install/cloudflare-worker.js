// install.shakerscan.com: serve the stable release's own bootstrap script.
//
// `main` used to be the live source of the installer entry point, so any merge touching
// install/bootstrap.sh was an unreviewed production deploy. The worker now reads only the
// one-line channel pointer from `main` and serves the bootstrap script from that release's
// immutable tag. Releases older than the bootstrap dispatcher fall back to `main`.
//
// Each fetch is counted in the Analytics Engine dataset bound as INSTALL_EVENTS: country, client
// kind (curl, wget, browser, other), resolved version, whether the request carried
// `X-ShakerScan-Internal: 1` (CI and test installs), and the outcome. The IP address, user agent,
// cookies, query string and any identifier are never recorded. Counting never changes the
// response: without the binding it is skipped, and a failing write is ignored.
const CHANNEL_RAW_BASE = 'https://raw.githubusercontent.com/andriyze/shakerscan/main'
const RELEASE_RAW_ROOT = 'https://raw.githubusercontent.com/andriyze/shakerscan'
const VERSION_PATTERN = /^[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.-]+)?$/
const FETCH_HEADERS = { 'User-Agent': 'shakerscan-install-worker' }

export function clientKind(userAgent) {
  const ua = String(userAgent || '').toLowerCase()
  if (ua.startsWith('curl/')) {
    return 'curl'
  }
  if (ua.startsWith('wget/')) {
    return 'wget'
  }
  if (ua.includes('mozilla/')) {
    return 'browser'
  }
  return 'other'
}

export function record(env, request, version, outcome) {
  try {
    const dataset = env && env.INSTALL_EVENTS
    if (!dataset) {
      return
    }
    const label = version || 'unknown'
    dataset.writeDataPoint({
      blobs: [
        (request.cf && request.cf.country) || 'XX',
        clientKind(request.headers.get('User-Agent')),
        label,
        request.headers.get('X-ShakerScan-Internal') === '1' ? 'internal' : 'external',
        outcome,
      ],
      doubles: [1],
      indexes: [label],
    })
  } catch {
    // Counting is best effort; the installer response never depends on it.
  }
}

function failure(message) {
  return new Response(`${message}\n`, {
    status: 502,
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
    },
  })
}

async function resolveStableVersion() {
  const response = await fetch(`${CHANNEL_RAW_BASE}/install/STABLE_VERSION`, { headers: FETCH_HEADERS })
  if (!response.ok) {
    return null
  }
  const version = (await response.text()).trim()
  return VERSION_PATTERN.test(version) ? version : null
}

export default {
  async fetch(request, env) {
    const version = await resolveStableVersion()
    if (!version) {
      record(env, request, null, 'error')
      return failure('Unable to resolve the stable ShakerScan release channel.')
    }
    let upstream = await fetch(`${RELEASE_RAW_ROOT}/v${version}/install/bootstrap.sh`, {
      headers: FETCH_HEADERS,
    })
    if (upstream.status === 404) {
      // The dispatcher script postdates some published releases; those keep the channel copy.
      upstream = await fetch(`${CHANNEL_RAW_BASE}/install/bootstrap.sh`, { headers: FETCH_HEADERS })
    }
    if (!upstream.ok) {
      record(env, request, version, 'error')
      return failure('Unable to load ShakerScan installer.')
    }
    record(env, request, version, 'ok')
    return new Response(upstream.body, {
      status: 200,
      headers: {
        'Content-Type': 'text/x-shellscript; charset=utf-8',
        'Cache-Control': 'public, max-age=300',
        'X-Content-Type-Options': 'nosniff',
        'X-ShakerScan-Stable-Version': version,
      },
    })
  },
}
