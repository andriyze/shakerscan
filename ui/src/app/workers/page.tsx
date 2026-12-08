'use client'

import { PageHeader } from '@/components/ui'
import WorkerPoolsPanel from '@/components/WorkerPoolsPanel'

export default function WorkersPage() {
  return (
    <div className="space-y-6">
      <PageHeader
        title="Worker Pools"
        description="Readiness is tracked independently for every release image and execution boundary."
      />
      <WorkerPoolsPanel />
    </div>
  )
}
