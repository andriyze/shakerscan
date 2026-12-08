"""Guidance keyed by the canonical TLS check, with exact legacy-title compatibility."""

_VERIFY = ('openssl s_client -connect HOST:PORT -servername HOST '
           '-verify_hostname HOST -verify_return_error < /dev/null')

_CHECKS = {
    'tls_certificate_hostname_mismatch': ('TLS certificate hostname mismatch', [
        'Compare the requested host with the DNS names or IP addresses recorded in the certificate.',
        'Issue a certificate whose subjectAltName covers the actual service name. An IP address needs an IP SAN; a DNS SAN containing an address does not match it.',
        'Install that certificate on the TLS terminator for this host, including the correct SNI virtual host. Test each recorded service and address after reloading it.',
    ]),
    'tls_certificate_untrusted': ('TLS certificate chain is not trusted', [
        'Use the recorded verifier code, reason, issuer and presented chain to distinguish a missing intermediate, an untrusted CA, invalid validity dates or a certificate with the wrong purpose.',
        'Serve the leaf certificate followed by its required intermediates. For a private CA, provision the approved trust anchor to the intended clients; do not disable verification.',
        'Reload the TLS terminator and verify with the same trust store clients use. A hostname mismatch is a separate check.',
    ]),
    'tls_certificate_expired': ('TLS certificate is expired', [
        'Compare the recorded expiry with the current UTC time and check the server clock.',
        'Renew and install the certificate and its intermediates on every terminator serving this origin.',
        'Repair automated renewal and reload hooks, then check the served serial, fingerprint and validity dates.',
    ]),
    'tls_certificate_not_yet_valid': ('TLS certificate is not yet valid', [
        'Compare the recorded valid-from date with UTC and check clock synchronization.',
        'Install a currently valid certificate, or correct the deployment clock if it is wrong.',
        'Reload the terminator and verify the certificate clients actually receive.',
    ]),
    'tls_certificate_expiring': ('TLS certificate expires within 30 days', [
        'Renew before the recorded expiry date and confirm automated renewal is enabled.',
        'Test the deploy/reload hook so the renewed certificate is served, rather than only written to disk.',
        'Check each recorded address after renewal and monitor the served expiry date.',
    ]),
    'tls_legacy_protocol': ('Legacy TLS protocol negotiated', [
        'Enable TLS 1.2 and TLS 1.3 on the recorded service and update clients that require older versions.',
        'Disable TLS 1.0 and TLS 1.1 after checking client compatibility.',
        'Re-test the protocol versions recorded in the finding; one successful modern handshake does not prove legacy versions are disabled.',
    ]),
    'tls_weak_cipher': ('Weak TLS cipher negotiated', [
        'Use the recorded negotiated suite to identify the weak cipher or anonymous authentication.',
        'Remove NULL, EXPORT, anonymous, RC4 and 3DES suites; use the maintained TLS configuration for your server version.',
        'Check both modern-client negotiation and refusal of the previously observed weak suite.',
    ]),
    'tls_certificate_weak_signature': ('TLS certificate uses a weak signature', [
        'Identify the certificate and recorded signature hash in the presented chain.',
        'Reissue affected certificates with a current signature algorithm and replace affected intermediates through the issuing CA.',
        'Verify the complete served chain after reloading the terminator.',
    ]),
    'tls_certificate_weak_public_key': ('TLS certificate uses a weak public key', [
        'Use the recorded key type and size to identify the weak certificate.',
        'Generate a new key using the issuing CA and server current requirements, then reissue the certificate; renewing with the same weak key is insufficient.',
        'Deploy the new key/certificate securely, reload the terminator, and confirm the served key size and fingerprint.',
    ]),
    'tls_no_forward_secrecy': ('TLS accepts ciphers without forward secrecy (static RSA)', [
        'Disable all static RSA (TLS_RSA_*) cipher suites on the TLS terminator so every connection uses ephemeral key exchange (ECDHE or TLS 1.3).',
        'Enable TLS 1.3 and restrict TLS 1.2 to ECDHE AEAD suites (AES-GCM and ChaCha20-Poly1305).',
        'Re-test with a static-RSA-only ClientHello and verify the server refuses it with a handshake alert.',
    ]),
    'tls_weak_dh_params': ('TLS uses weak Diffie-Hellman parameters', [
        'Prefer ECDHE-only cipher suites and disable DHE suites where legacy compatibility is not required.',
        'If DHE must remain enabled, replace custom or 1024-bit DH parameters with RFC 7919 2048-bit or 3072-bit parameters.',
        'Reload the TLS terminator and confirm Server Temp Key reports at least 2048 bits (or DHE is refused).',
    ]),
    'tls_cbc_cipher': ('TLS accepts deprecated CBC/SHA-1 cipher suites', [
        'Remove CBC-mode and SHA-1 HMAC cipher suites from the TLS 1.2 cipher list.',
        'Restrict TLS 1.2 to AEAD ECDHE suites (ECDHE-ECDSA/RSA with AES-GCM or ChaCha20-Poly1305) and enable TLS 1.3.',
        'Verify that a CBC/SHA-1-only ClientHello is refused.',
    ]),
    'tls_13_not_supported': ('TLS 1.3 is not supported', [
        'Enable TLS 1.3 alongside TLS 1.2 on the TLS terminator (nginx, Apache, HAProxy, CDN, or load balancer).',
        'Upgrade the underlying TLS library (OpenSSL 3.5+, BoringSSL, AWS-LC, or Go 1.24+) so the endpoint can also negotiate RFC 10024 post-quantum hybrid key exchange.',
        'Verify with openssl s_client -tls1_3 that TLSv1.3 negotiates cleanly.',
    ]),
    'tls_pqc_not_supported': ('TLS 1.3 lacks post-quantum hybrid key exchange (NIST FIPS 203)', [
        'Upgrade the TLS terminator or edge proxy to a library supporting NIST FIPS 203 / RFC 10024 hybrid ML-KEM key exchange (OpenSSL 3.5+, BoringSSL, AWS-LC, Go 1.24+).',
        'Enable X25519MLKEM768 as the preferred TLS 1.3 group (or SecP256r1MLKEM768 for FIPS curves) and retire deprecated X25519Kyber768Draft00 draft groups.',
        'Verify with OpenSSL 3.5+ (openssl s_client -tls1_3 -groups X25519MLKEM768) or re-scan in ShakerScan to confirm Negotiated TLS1.3 group: X25519MLKEM768.',
    ]),
    'tls_cleartext_http': ('Application served over unencrypted HTTP', [
        'Provision a publicly trusted TLS certificate covering this hostname and enable HTTPS with TLS 1.2 and TLS 1.3 (preferring X25519MLKEM768).',
        'Configure port 80 to return a 301/308 redirect to https:// instead of serving application content in cleartext.',
        'Enable Strict-Transport-Security (HSTS) on HTTPS responses after verifying HTTPS works across all endpoints.',
    ]),
}

TLS_REMEDIATIONS = {
    check: {
        'title': title, 'description': title, 'severity_base': 'medium', 'cwe': 'CWE-295',
        'business_impact': 'TLS clients may reject the connection or lose the protection this check examines. Use the recorded facts and severity rationale to assess the affected service.',
        'remediation_steps': steps, 'code_examples': {}, 'effort': 'hours',
        'verification': _VERIFY,
        'documentation_links': ['https://www.rfc-editor.org/rfc/rfc9525.html',
                                'https://docs.openssl.org/3.5/man1/openssl-s_client/'],
    } for check, (title, steps) in _CHECKS.items()
}
TLS_TITLE_CHECKS = {title.lower(): check for check, (title, _steps) in _CHECKS.items()}
