'use client'

import { useEffect } from 'react'

export default function GlobalRouteError({
  error,
  reset,
}: {
  error: Error & { digest?: string }
  reset: () => void
}) {
  useEffect(() => {
    console.error('Unhandled route error:', error)
  }, [error])

  return (
    <div className="min-h-[60vh] flex items-center justify-center p-6">
      <div className="max-w-md w-full rounded-lg border border-red-500/30 bg-gray-900/80 p-6 text-gray-200 space-y-4">
        <h2 className="text-lg font-semibold text-red-300">Something went wrong</h2>
        <p className="text-sm text-gray-400">
          This view encountered an unexpected error. You can retry rendering the page or reload.
        </p>
        {/* Never the raw message: it can carry server paths, query text or response bodies. The
            digest matches the server log entry for this error without revealing it. */}
        {error?.digest && (
          <p className="text-xs text-gray-500">
            Error reference: <code className="font-mono text-gray-300 select-all">{error.digest}</code>
          </p>
        )}
        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={() => reset()}
            className="px-3 py-1.5 rounded-sm bg-blue-600 hover:bg-blue-500 text-sm font-medium text-white transition-colors"
          >
            Try again
          </button>
          <button
            type="button"
            onClick={() => window.location.reload()}
            className="px-3 py-1.5 rounded-sm border border-gray-700 hover:bg-gray-800 text-sm text-gray-300 transition-colors"
          >
            Reload page
          </button>
        </div>
      </div>
    </div>
  )
}
