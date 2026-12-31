/** Classify only explicit identifiers. A size or cipher suite does not name a curve. */
export const HYBRID_GROUPS = ['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024'] as const;
const hybrids = new Set(HYBRID_GROUPS.map(name => name.toLowerCase()));
const curves = new Map([
  ['prime256v1', 'P-256'], ['secp256r1', 'P-256'], ['p-256', 'P-256'],
  ['secp224r1', 'P-224'], ['p-224', 'P-224'], ['secp256k1', 'secp256k1'],
  ['sect233r1', 'B-233'], ['sect233k1', 'K-233'], ['sect283r1', 'B-283'], ['sect283k1', 'K-283'],
  ['b-233', 'B-233'], ['k-233', 'K-233'], ['b-283', 'B-283'], ['k-283', 'K-283']
]);
const interim = /^(?:secp384r1|secp521r1|p-384|p-521)$/;

export function groupKind(group: string): string {
  const name = group.toLowerCase();
  if (hybrids.has(name)) return 'rfc10024_hybrid';
  if (/^(?:x25519|secp256r1)kyber768draft00$/.test(name)) return 'draft_kyber';
  if (/^ml-?kem-?(?:512|768|1024)$/.test(name)) return 'standalone_mlkem';
  if (curves.has(name) || name === 'x25519' || name === 'x448') return 'transition_curve';
  if (interim.test(name) || /^ffdhe(?:2048|3072|4096|6144|8192)$/.test(name)) return 'classical';
  return 'unknown';
}

export interface CertificateKey {
  public_key_type?: string; public_key_bits?: number; public_key_curve?: string; signature_algorithm?: string;
}

function keyConcern(key: CertificateKey): string | undefined {
  const kind = key.public_key_type?.toLowerCase();
  const curve = key.public_key_curve?.toLowerCase();
  if (curve) return interim.test(curve) ? undefined : curves.get(curve) ?? 'unknown';
  if (kind === 'ed25519') return 'Ed25519';
  if (kind === 'dsa') return 'DSA';
  if (kind === 'rsa' || kind === 'rsa-pss') {
    if (!key.public_key_bits) return 'unknown';
    return key.public_key_bits < 2048 ? 'small-RSA' : undefined;
  }
  if (kind === 'ed448' || /^ml-dsa-(?:44|65|87)$/.test(kind ?? '')) return undefined;
  return 'unknown';
}

/** The chain starts with the leaf. A certificate's signature belongs to its issuer,
 *  and is distinct from both the subject key and the TLS CertificateVerify message. */
export function certificateConcerns(cert?: CertificateKey & { chain?: CertificateKey[] }): string[] {
  const observations = new Set<string>();
  const chain = [cert ?? {}, ...(cert?.chain?.slice(1, 4) ?? [])];
  for (const [depth, key] of chain.entries()) {
    const concern = keyConcern(key);
    if (concern) observations.add(`${depth === 0 ? 'leaf' : 'issuer'}:${concern}`);
    if (/^(?:ed25519|1\.3\.101\.112)$/i.test(key.signature_algorithm ?? '')) {
      observations.add('issuer-signature:Ed25519');
    }
  }
  return [...observations];
}
