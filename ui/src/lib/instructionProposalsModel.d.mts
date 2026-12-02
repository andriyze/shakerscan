export type ProposalKind = 'instructions' | 'saved_action'
export interface ProposalDiff { format: 'unified'; text: string; truncated: boolean; added_lines: number; removed_lines: number }
export interface InstructionProposal {
  id: string
  target_id: string
  status: 'pending' | 'accepted' | 'rejected' | 'superseded'
  kind: ProposalKind
  title: string
  reason: string
  evidence_refs: string[]
  proposed_by: string
  hunt_id: string | null
  base_revision: number
  methodology_sha256: string
  methodology?: string
  action_operation?: 'create' | 'update' | 'delete'
  action_id?: string | null
  created_at: string | null
  stale?: boolean
  current_revision?: number
  diff?: ProposalDiff
  target_name?: string | null
  target_url?: string | null
}
export interface ProposedStep { capability: string; input: Record<string, unknown> }
export interface ProposedRecipe { name: string; instructions: string; steps: ProposedStep[] }
export interface PendingTargetGroup { targetId: string; name: string; count: number; steps: number; instructions: number }
export interface ReviewTargetScope { id: string; name: string; isServiceOrigin: boolean; originUrl: string | null }
export const RETAINED_PROPOSER: 'hunt:retained-checks'
export const REVIEW_ANCHOR: 'pending-proposals'
export const REVIEW_COMMAND: 'shakerscan knowledge review'
export function pendingOfKind(proposals: readonly InstructionProposal[] | null | undefined, kind: ProposalKind): InstructionProposal[]
export function proposedRecipe(proposal: InstructionProposal | null | undefined): ProposedRecipe | null
export function stepSummary(step: ProposedStep): string
export function proposedStepCount(proposals: readonly InstructionProposal[] | null | undefined): number
export function pendingBadgeText(proposals: readonly InstructionProposal[] | null | undefined, kind: ProposalKind): string
export function proposerLabel(proposal: InstructionProposal | null | undefined): string
export function sourceHuntId(proposal: InstructionProposal | null | undefined): string | null
export function evidenceRefs(proposal: InstructionProposal | null | undefined): string[]
export function anchorKind(proposals: readonly InstructionProposal[] | null | undefined): ProposalKind | null
export function acceptBody(proposal: InstructionProposal): { note: null; methodology_sha256: string }
export function pendingByTarget(proposals: readonly InstructionProposal[] | null | undefined): PendingTargetGroup[]
export function reviewHref(targetId: string): string
export function safeReviewUrl(value: unknown): string | null
export function reviewTarget(
  routeId: string | null | undefined,
  data: {
    target?: { id: string; name?: string | null; locator?: string | null } | null
    requested_target_id?: string | null
    origins?: readonly { id: string; name?: string | null; url?: string | null }[] | null
  } | null | undefined,
): ReviewTargetScope | null
