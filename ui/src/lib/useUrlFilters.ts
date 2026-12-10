'use client'

import { useSearchParams, usePathname } from 'next/navigation'
import { useCallback, useMemo, useEffect, useState } from 'react'
import { parseFilterParams, parseReturnParams } from './urlFilterParams.mjs'

export type FilterValue = string | number | undefined

export interface FilterState {
  [key: string]: FilterValue
}

export interface UseUrlFiltersOptions<T extends FilterState> {
  defaults?: Partial<T>
}

const URL_FILTERS_SYNC_EVENT = 'shakerscan:url-filters'

function currentBrowserSearch(fallback: string): string {
  return typeof window !== 'undefined' ? window.location.search.replace(/^\?/, '') : fallback
}

// Filter changes are shallow client-side updates: native history.pushState /
// replaceState (which useSearchParams syncs with) instead of router.push.
// router.push re-renders through the App Router cache, and on a statically
// prerendered page that was hard-loaded WITH query params it reconciles the
// push against the prerendered entry and silently reverts it — breaking every
// filter interaction after opening a deep link.
function shallowNavigate(url: string, mode: 'push' | 'replace') {
  // Preserve the App Router's private history payload. Replacing it with null
  // can leave popstate showing a new URL while React keeps the previous page.
  const state = { ...(window.history.state || {}), __shakerscanFilterEntry: true }
  if (mode === 'push') window.history.pushState(state, '', url)
  else window.history.replaceState(state, '', url)
  window.dispatchEvent(new CustomEvent(URL_FILTERS_SYNC_EVENT))
}

export function useUrlFilters<T extends FilterState = FilterState>(options: UseUrlFiltersOptions<T> = {}) {
  const searchParams = useSearchParams()
  const pathname = usePathname()
  const { defaults = {} as Partial<T> } = options
  // Memoize defaults to prevent infinite re-renders
  // Empty deps is intentional - we capture initial defaults only
  const defaultsRecord = useMemo(() => defaults as FilterState, [])
  // Next's useSearchParams can lag behind native history.pushState/replaceState
  // in a production App Router build. Keep an optimistic local copy so controls
  // update in the same interaction, and always reconcile against live
  // window.location.search so a lagging Next snapshot never reverts rapid clicks.
  const nextSearchString = searchParams.toString()
  const [searchString, setSearchString] = useState(() => currentBrowserSearch(nextSearchString))

  useEffect(() => {
    setSearchString(currentBrowserSearch(nextSearchString))
  }, [nextSearchString])

  useEffect(() => {
    const syncFromBrowserHistory = () => {
      setSearchString(window.location.search.replace(/^\?/, ''))
    }
    window.addEventListener('popstate', syncFromBrowserHistory)
    window.addEventListener(URL_FILTERS_SYNC_EVENT, syncFromBrowserHistory)
    return () => {
      window.removeEventListener('popstate', syncFromBrowserHistory)
      window.removeEventListener(URL_FILTERS_SYNC_EVENT, syncFromBrowserHistory)
    }
  }, [])

  const activeSearchParams = useMemo(() => new URLSearchParams(searchString), [searchString])

  // Parse filters from URL with defaults
  const filters = useMemo(() => {
    return parseFilterParams(activeSearchParams, defaultsRecord) as T
  }, [activeSearchParams, defaultsRecord])

  // Normalize invalid page values in URL (e.g., ?page=0 -> remove page param)
  useEffect(() => {
    const urlPage = activeSearchParams.get('page')
    if (urlPage !== null) {
      const parsed = parseInt(urlPage, 10)
      // If page is invalid (0, negative, NaN) or equals the default, remove it from URL
      if (isNaN(parsed) || parsed < 1 || parsed === defaultsRecord['page']) {
        const params = new URLSearchParams(searchString)
        params.delete('page')
        const queryString = params.toString()
        shallowNavigate(queryString ? `${pathname}?${queryString}` : pathname, 'replace')
        setSearchString(queryString)
      }
    }
  }, [activeSearchParams, searchString, pathname, defaultsRecord])

  // Update a single filter
  const setFilter = useCallback((key: string, value: string | number | undefined) => {
    const params = new URLSearchParams(currentBrowserSearch(searchString))

    if (value === undefined || value === '' || value === defaultsRecord[key]) {
      params.delete(key)
    } else {
      params.set(key, String(value))
    }

    // Reset page when changing other filters
    if (key !== 'page') {
      params.delete('page')
    }

    const queryString = params.toString()
    shallowNavigate(queryString ? `${pathname}?${queryString}` : pathname, 'push')
    setSearchString(queryString)
  }, [searchString, pathname, defaultsRecord])

  // Update multiple filters at once
  const setFilters = useCallback((updates: FilterState) => {
    const params = new URLSearchParams(currentBrowserSearch(searchString))

    Object.entries(updates).forEach(([key, value]) => {
      if (value === undefined || value === '' || value === defaultsRecord[key]) {
        params.delete(key)
      } else {
        params.set(key, String(value))
      }
    })

    // Reset page when filters change (unless page is being updated)
    if (!('page' in updates)) {
      params.delete('page')
    }

    const queryString = params.toString()
    shallowNavigate(queryString ? `${pathname}?${queryString}` : pathname, 'push')
    setSearchString(queryString)
  }, [searchString, pathname, defaultsRecord])

  // Build a URL with given filters, preserving current context
  const buildUrl = useCallback((path: string, overrides: FilterState = {}) => {
    const params = new URLSearchParams()

    // Include current filters as "return" params if we're linking to a detail page
    const isDetailPage = path.includes('[id]') || /\/[a-f0-9-]{36}$/.test(path)
    if (isDetailPage) {
      activeSearchParams.forEach((value, key) => {
        params.set(`return_${key}`, value)
      })
    }

    // Add overrides
    Object.entries(overrides).forEach(([key, value]) => {
      if (value !== undefined && value !== '') {
        params.set(key, String(value))
      }
    })

    const queryString = params.toString()
    return queryString ? `${path}?${queryString}` : path
  }, [activeSearchParams])

  // Build return URL from detail page back to list
  const buildReturnUrl = useCallback((basePath: string) => {
    const params = new URLSearchParams()

    // Extract return params and restore them
    activeSearchParams.forEach((value, key) => {
      if (key.startsWith('return_')) {
        params.set(key.replace('return_', ''), value)
      }
    })

    const queryString = params.toString()
    return queryString ? `${basePath}?${queryString}` : basePath
  }, [activeSearchParams])

  // Get all return params as an object
  const returnParams = useMemo(() => {
    return parseReturnParams(activeSearchParams) as FilterState
  }, [activeSearchParams])

  return {
    filters,
    setFilter,
    setFilters,
    buildUrl,
    buildReturnUrl,
    returnParams,
    searchParams: activeSearchParams
  }
}
