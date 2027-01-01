import { Suspense } from 'react'
import type { Metadata } from 'next'
import { segmentTitle } from '@/lib/pageTitle'
import { OperatorInbox } from '@/components/investigations/OperatorInbox'

export const metadata: Metadata = segmentTitle('Inbox')

export default function InboxPage() {
  return <Suspense fallback={<p role="status">Loading inbox…</p>}><OperatorInbox /></Suspense>
}
