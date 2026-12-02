import { pathSegment, queryString } from './apiPath.mjs'
import { API_URL, getApiErrorMessage } from './apiConfig'
import { StepUpRequired } from './discoveredSecretsApi'
import { acceptBody, type InstructionProposal, type ProposalKind } from './instructionProposalsModel.mjs'

export { StepUpRequired }

export interface ProposalList {
  proposals: InstructionProposal[]
  count: number
  has_more: boolean
  /** Absent from engines before these counts existed. */
  total?: number
  pending_count?: number
  by_kind?: Partial<Record<ProposalKind, number>>
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_URL}${path}`, { cache: 'no-store', ...init })
  // On Enterprise the gateway asks for the person's step-up for an accept.
  if (response.status === 403 && response.headers.get('x-shakerscan-step-up') === 'required') {
    throw new StepUpRequired(await getApiErrorMessage(response, 'This decision needs your step-up'))
  }
  if (!response.ok) throw new Error(await getApiErrorMessage(response, 'Proposal request failed'))
  return response.json() as Promise<T>
}

function list(value: ProposalList): ProposalList {
  return { ...value, proposals: Array.isArray(value?.proposals) ? value.proposals : [] }
}

/** A target's pending proposals of both kinds, with their text and diff. */
export const getTargetProposals = async (targetId: string, signal?: AbortSignal) =>
  list(await request<ProposalList>(`/targets/${pathSegment(targetId)}/instruction-proposals${queryString(new URLSearchParams({ status: 'pending' }))}`, { signal }))

/** Pending proposals on every target (the first `limit`), and the counts over all of them. */
export const getPendingProposals = async (limit: number, signal?: AbortSignal) =>
  list(await request<ProposalList>(`/instruction-proposals${queryString(new URLSearchParams({ status: 'pending', limit: String(limit) }))}`, { signal }))

const post = (body: unknown): RequestInit => ({ method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })

/** Accept exactly the text that was shown: the request names its digest. */
export const acceptProposal = (proposal: InstructionProposal) =>
  request(`/targets/${pathSegment(proposal.target_id)}/instruction-proposals/${pathSegment(proposal.id)}/accept`, post(acceptBody(proposal)))

export const rejectProposal = (proposal: InstructionProposal) =>
  request(`/targets/${pathSegment(proposal.target_id)}/instruction-proposals/${pathSegment(proposal.id)}/reject`, post({ note: null }))

/** Re-file an out-of-date proposal against the current version, for a fresh review. */
export const rebaseProposal = (proposal: InstructionProposal) =>
  request(`/targets/${pathSegment(proposal.target_id)}/instruction-proposals/${pathSegment(proposal.id)}/rebase`, post({}))
