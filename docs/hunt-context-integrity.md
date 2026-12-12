# Hunt context integrity

**Status** Current operator guide for Hunt admission and retention.

## Workspace upgrades

The client records file digests outside the workspace. On older workspaces it checks
for both the generated guide header and prior client configuration, then saves
different files in a private backup directory before refreshing them. A conflict
with an edited managed file or unrelated guide stops setup and preserves the file.

## Customer restrictions

An operator can add a standalone line to target instructions, for example

    Hunt-Restrictions: no-mutations, no-credentials

The API validates the following comma-separated rules when instructions are saved
and checks the saved revision under a target lock before a new Hunt is inserted.

| Rule | Effect |
| --- | --- |
| hold | Refuse new Hunts on the target |
| passive-only | Reject privileged start policies and credential requests |
| no-mutations | Reject state-changing HTTP and account creation permissions |
| no-credentials | Reject credential references, saved logins and identity headers |
| freeze-grants | Freeze permissions at admission |

Every rule also rejects launch preauthorizations and later grants. Only an operator
can change restricted instructions. Removing the line lifts the limits for future
Hunts. Existing runs retain their original limits. Stop existing runs separately
if the customer withdraws consent. Free text remains advisory. Use hold when a
contract has conditions the server cannot express.

## Client identity

For a trusted client and API, provision the same random 32-byte key in hexadecimal
in a private file on each side. Use a dedicated key per deployment. Set
`SHAKERSCAN_KIT_KEY_FILE` to each local file and, on the client, set
`SHAKERSCAN_KIT_SERVER` to the exact HTTPS API base URL. Keep key material outside
the workspace and out of logs. Rotate both copies together.

The packaged Hunt CLI and local MCP adapter sign the client version, packaged kit
version, file digest, timestamp, nonce and exact start body. The server accepts a
two-minute clock difference and rejects replay of a committed start. The signature
authenticates a key holder's claim. It cannot attest the running process or the
contents of a user-edited workspace. It grants no permissions. Browser starts,
older clients and unconfigured installations have a null client identity.

## Historical records

Inspect `context_pack.start_manifest` for initial revisions and source settings.
The current briefing includes live data separately. For authorized database
auditors, `hunt_skill_archive` holds the verified Markdown of each revision read
or bound during an active Hunt. Join to `hunt_skill_events` on hunt_run_id,
skill_id, skill_version and body_sha256. The archive is for audit only, remains
outside agent responses and is removed with the Hunt. Older runs cannot be
backfilled reliably from current files.
