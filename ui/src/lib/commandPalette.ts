import { overlayStack } from './overlayStack.mjs'

/**
 * Filtering, route catalog, and shortcut matching for the global Command Palette (⌘K / Ctrl+K)
 * and global next-decision hotkey (⌘⇧U / Ctrl+Shift+U).
 */

export interface PaletteRoute {
  id: string
  title: string
  href: string
  section: string
  keywords: string[]
  shortcut?: string
}

export const PALETTE_ROUTES: readonly PaletteRoute[] = [
  { id: 'route:inbox', title: 'Operator Inbox', href: '/inbox', section: 'Workspace', keywords: ['decisions', 'approvals', 'pending', 'queue', 'unread'], shortcut: '⌘⇧U' },
  { id: 'route:investigations', title: 'Investigations', href: '/investigations', section: 'Workspace', keywords: ['workspace', 'notes', 'assessment', 'second opinion', 'report'] },
  { id: 'route:dashboard', title: 'Dashboard', href: '/', section: 'Workspace', keywords: ['home', 'overview', 'summary'] },
  { id: 'route:new-scan', title: 'New DAST Scan', href: '/scan/new', section: 'Testing', keywords: ['start', 'launch', 'assess', 'web', 'api'] },
  { id: 'route:hunt', title: 'Hunts', href: '/hunt', section: 'Testing', keywords: ['agent', 'ai', 'investigate', 'autonomous', 'red'] },
  { id: 'route:targets', title: 'Targets', href: '/targets', section: 'Testing', keywords: ['assets', 'hosts', 'domains', 'scope', 'authorize'] },
  { id: 'route:scans', title: 'DAST Scans', href: '/scans', section: 'Testing', keywords: ['history', 'reports', 'sarif', 'gate'] },
  { id: 'route:findings', title: 'Findings', href: '/findings', section: 'Testing', keywords: ['vulnerabilities', 'triage', 'retest', 'verify', 'proof'] },
  { id: 'route:credentials', title: 'Credentials', href: '/credentials', section: 'Testing', keywords: ['auth', 'login', 'ssh', 'tokens', 'principals'] },
  { id: 'route:collections', title: 'Request Collections', href: '/request-collections', section: 'Testing', keywords: ['har', 'postman', 'openapi', 'capture', 'replay'] },
  { id: 'route:devices', title: 'Connected Devices', href: '/devices', section: 'Testing', keywords: ['iot', 'network', 'appliance', 'ports'] },
  { id: 'route:schedules', title: 'Schedules', href: '/schedules', section: 'Testing', keywords: ['cron', 'recurring', 'timers'] },
  { id: 'route:exposure', title: 'Exposure', href: '/exposure', section: 'Attack surface', keywords: ['cve', 'kev', 'epss', 'services', 'listeners', 'intel'] },
  { id: 'route:asm', title: 'Coverage (Continuous ASM)', href: '/asm', section: 'Attack surface', keywords: ['endpoints', 'gaps', 'gungnir', 'ct'] },
  { id: 'route:ai-gate', title: 'AI Gate', href: '/ai-gate', section: 'AI security', keywords: ['llm', 'rag', 'mcp', 'promptfoo', 'pyrit', 'garak'] },
  { id: 'route:evidence', title: 'Evidence & Retention', href: '/evidence', section: 'Records', keywords: ['artifacts', 'export', 'retention'] },
  { id: 'route:timeline', title: 'Recent Activity Timeline', href: '/timeline', section: 'Records', keywords: ['audit', 'events', 'activity'] },
  { id: 'route:workers', title: 'Worker Pools', href: '/workers', section: 'Operations', keywords: ['queue', 'capacity', 'health'] },
  { id: 'route:fleet', title: 'Fleet Nodes', href: '/fleet', section: 'Operations', keywords: ['nodes', 'multi-node', 'broker', 'workers'] },
  { id: 'route:settings', title: 'Settings', href: '/settings', section: 'Operations', keywords: ['config', 'preferences', 'intel', 'policy'] },
]

export function isCommandOnlyQuery(rawInput: string): boolean {
  return String(rawInput || '').trimStart().startsWith('>')
}

export function normalizePaletteQuery(rawInput: string): string {
  return String(rawInput || '').trim().replace(/^>\s*/, '').trim()
}

export function filterPaletteRoutes(
  routes: readonly PaletteRoute[],
  rawInput: string,
  isAllowed: (href: string) => boolean = () => true,
): PaletteRoute[] {
  const query = normalizePaletteQuery(rawInput).toLowerCase()
  const words = query ? query.split(/\s+/).filter(Boolean) : []
  return routes.filter(route => {
    if (!isAllowed(route.href)) return false
    if (!words.length) return true
    const haystack = [route.title, route.section, route.href, ...route.keywords].join(' ').toLowerCase()
    return words.every(word => haystack.includes(word))
  })
}

export function shouldTriggerGlobalInboxShortcut(pathname: string | null, queueMounted: boolean): boolean {
  return pathname !== '/inbox' && !queueMounted
}

// Both shortcut handlers yield to the active layer, including the mobile navigation drawer.
export function hasOpenOverlay(): boolean {
  return overlayStack.size() > 0 || Boolean(document.querySelector('dialog[open], [aria-modal="true"]'))
}

export const BEFORE_PALETTE_NAVIGATION = 'shakerscan:before-palette-navigation'

export function allowPaletteNavigation(href: string): boolean {
  return window.dispatchEvent(new CustomEvent(BEFORE_PALETTE_NAVIGATION, { detail: href, cancelable: true }))
}
