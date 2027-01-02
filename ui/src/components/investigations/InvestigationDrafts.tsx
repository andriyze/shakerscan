'use client'

import { createContext, useContext, useEffect, useState, type ReactNode } from 'react'

export interface Note { notes: string; revision: number }
export interface Draft extends Note { text: string }
interface Drafts {
  get(targetId: string): Draft | undefined
  update(targetId: string, draft: Draft): void
}
const DraftContext = createContext<Drafts | null>(null)

// Keep drafts within this tab's mounted workspace. No browser storage or shared module state.
export function InvestigationDraftsProvider({ children }: { children: ReactNode }) {
  const [dirty, setDirty] = useState(false)
  const [drafts] = useState<Drafts>(() => {
    const byTarget = new Map<string, Draft>()
    return {
      get: id => byTarget.get(id),
      update(id, draft) {
        if (draft.text === draft.notes) byTarget.delete(id)
        else byTarget.set(id, draft)
        setDirty(byTarget.size > 0)
      },
    }
  })
  useEffect(() => {
    if (!dirty) return
    const warn = (event: BeforeUnloadEvent) => {
      event.preventDefault()
      event.returnValue = true
    }
    window.addEventListener('beforeunload', warn)
    return () => window.removeEventListener('beforeunload', warn)
  }, [dirty])
  return <DraftContext.Provider value={drafts}>{children}</DraftContext.Provider>
}

export function useInvestigationDrafts() {
  const drafts = useContext(DraftContext)
  if (!drafts) throw new Error('Investigation notes require a workspace.')
  return drafts
}
