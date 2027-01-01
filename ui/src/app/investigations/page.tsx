import { Suspense } from 'react'
import type { Metadata } from 'next'
import { segmentTitle } from '@/lib/pageTitle'
import { InvestigationWorkspace } from '@/components/investigations/InvestigationWorkspace'

export const metadata: Metadata = segmentTitle('Investigations')

export default function InvestigationsPage() {
  return <Suspense fallback={<p role="status">Loading investigations…</p>}><InvestigationWorkspace /></Suspense>
}
