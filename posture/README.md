# ShakerScan posture engine

Bounded DNS, email, HTTP and TLS posture observations for a hostname or IP address. The same
engine answers `POST /v1/check` on the hosted service (`https://pub.shakerscan.com`) and
`POST /public/check` on a self-hosted OSS instance, so both return identical
schema-2 documents: factual `observations` with measured fields and probe scope, no pass/fail
judgments.

| | Hosted service | Self-hosted instance |
|---|---|---|
| Targets | Public DNS names and global IP addresses only | Any hostname or address the operator chooses, including internal ones |
| Government/military targets | Refused (`target_restricted`) | Not restricted |
| Quotas and cache | Per-caller limits; 10-minute cache | None |
| Resolver | DNS over HTTPS | DNS over HTTPS, or the system resolver with `SHAKERSCAN_POSTURE_RESOLVER=system` |
| IP ownership (IPinfo) | Always | With `SHAKERSCAN_POSTURE_IPINFO_TOKEN` |

`src/instance.ts` is the self-hosted entry point: the API image bundles it to
`/opt/shakerscan/posture/instance.cjs` with a pinned Node runtime, and `api/public_check.py`
runs one process per check with the JSON request on stdin. The hosted service wraps
`src/checks/service.ts` in its own Lambda handler with persistent stores.

The TLS observation pairs each `negotiated_groups` entry with a `key_exchange_kinds` value.
Only the three RFC 10024 groups count as hybrid in `post_quantum_key_exchange`. Standalone
ML-KEM, draft Kyber, classical groups and unknown names remain distinct. The optional
`hybrid_probe_group` identifies a group seen only on the bounded follow-up handshake.
`certificate_key_review` lists sampled leaf and issuer keys requiring migration or review,
including unidentified keys. Trust verification remains a separate measurement. DNSSEC
`transition_algorithms` records published IDs 13 and 15 independently of local validation.
DKIM `transition_algorithm` identifies a correctly sized Ed25519 key at the requested selector.
These observations do not establish what other clients negotiate or whether any message was signed.

```sh
npm ci
npm run typecheck
npm test
npm run build
echo '{"target":"example.com"}' | node dist/instance.cjs
```
