'use client'

import { ShieldCheck } from 'lucide-react'
import { PageHeader } from '@/components/ui'
import PolicyProfilesPanel from '@/components/PolicyProfilesPanel'

export default function PolicyProfilesPage() {
  return (
    <div className="space-y-6">
      <PageHeader
        title="Policy Profiles"
        description="Deployment gate policies used by AI Gate and CI/CD decisions."
        icon={<ShieldCheck className="h-6 w-6" />}
      />
      <PolicyProfilesPanel />
    </div>
  )
}
