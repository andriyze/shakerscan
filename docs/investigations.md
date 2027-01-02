# Investigations and Inbox

**Status** — Operator guide for the investigation workspace.

Open **Investigations** or follow the link on a target. Choose the exact application or host you want to review. The workspace links the existing timeline, Scan reports, Hunt history, decisions and findings without starting another run. Some panels require permission. In a managed deployment, use a gateway that supports these pages.

Use **Inbox** to find pending decisions, findings needing attention, interrupted work and, where available, reports awaiting approval or delivery. Filter the loaded items, or press Ctrl/Command + Shift + U to move to the next decision. A partial or unavailable feed is labelled. The existing decision screen or terminal still enforces the applicable permissions.

## Save evidence and check a retest

1. Save analyst notes in **Notes**. These are private operator records and are excluded from model inputs. Avoid credentials and customer secrets. If another operator changes the note first, reconcile the new revision before retrying.
2. Open **Report preview** and save a version. The target's current findings, proof states, observed facts, evidence digests and object references are frozen together. Use **Export & redaction workbench** to render an Investigation, Executive brief, or Evidence register Markdown report with optional standard and custom literal-term masking before copying or downloading. This view is for internal review. Current evidence and findings remain available through the original screens.
3. After a retest, save a new version and compare it with the earlier capture. Expand a changed row to compare observations, proof sources and evidence references side by side. A corrected classification or a change in which run verified a finding can mark a row as changed even if the evidence bytes are identical. Missing findings require investigation. Only a valid retest can establish a fix.

The usual installation key protects notes, snapshots and reviews at rest. Snapshots do not duplicate raw exchanges. They stay available after an original evidence object expires, without restoring that object. Remove a version to delete its opinions too. Deleting a target cascades to its workspace records. History lists the latest 100 versions and completed runs. The API refuses to freeze an incomplete inventory above 2,000 findings or 5,000 references.

## Export a Markdown draft

The workbench masks standard patterns by default. Add up to 64 distinct, case-sensitive terms, one per line. Masking runs on the original field values before Markdown formatting. Check the full preview, including advisory reviews, before copying or downloading. Invalid settings or an incomplete finding list disable preview, copy and download. Changing masking settings cannot recall earlier clipboard contents or files.

While you keep the same version open, custom masks survive a history refresh, a baseline change and a new advisory review. The workbench keeps them in memory. Re-enter them after switching versions, leaving the review or reloading the browser tab. It checks the current and baseline finding counts against saved history before enabling export.

Managed workspaces label these downloads as internal drafts. Use an approved campaign report for client delivery.

## Compare Scan and Hunt

Pair two completed runs of the same target when saving a version. Source labels credit a Scan only for its run-local proof and a Hunt only for recorded verification actions. Counts are distinct finding fingerprints. A later retest cannot credit the earlier Scan. The register also includes target findings outside the pair.

If a deletion removes verification records, the affected Hunt can no longer be used for a new comparison. You can still open a previously saved version or save the current target without selecting a pair. This check covers deletions made after the database upgrade. It cannot recover proof that was already erased.

Only confirm comparable conditions after checking the application revision, starting state, principal access, policy, worker versions and budgets. Without confirmation, or with degraded Scan coverage, the UI withholds the incremental result. Missing or ambiguous run proof blocks the comparison. Internal shards are excluded. Scan runtime and Hunt elapsed time measure different intervals. Hunt time can include waiting for an operator. Use the [controlled evaluation](hunt-investigation-evaluation.md) for attribution to an AI planner, pre-existing issues and negative controls.

## Independent review

The engine supports two explicit OpenAI-compatible chat-completions destinations. The primary uses the API process's existing `AI_URL`, `AI_MODEL` and optional `AI_API_KEY`. The independent provider uses `REVIEW_AI_URL`, `REVIEW_AI_MODEL` and optional `REVIEW_AI_API_KEY`. Configure the full chat-completions URL or an API base ending in `/v1` on the server. Prefer HTTPS. Local deployments may use loopback or a private HTTP endpoint. Each request uses the selected provider directly with redirects and automatic fallback disabled.

Select a reviewer, expand one finding and check the exact input before confirming. The model gets a fixed question, structured observations, an evidence count and run proof flags. It receives no target address, titles, raw exchanges, credentials, previous drafts, severity judgements or tools. It may report insufficient evidence. Compare the opinions attached to this exact version. Differences stay visible for human review and cannot alter a finding, proof or authorization.

One completed opinion is stored per finding, version and provider route. The API rejects changed destinations and stale digests. Under a managed policy a review can also need a separate approval. Preserve the same version, finding and destination when retrying after approval.
