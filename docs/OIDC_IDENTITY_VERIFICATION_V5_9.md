# OIDC Identity Provider Verification v5.9

## Scope

v5.9 adds a standards-oriented OpenID Connect ID-token verification adapter for RS256 tokens. It verifies tokens against locally pinned RSA JSON Web Keys (JWKS), binds the OIDC `sub` to a predeclared issuer identity, and issues a short-lived identity receipt consumed by the existing execution-authorization credential path.

It does **not** implement an OAuth login page, authorization-code exchange, redirect endpoint, PKCE client, MFA, account recovery, provider discovery, or automatic JWKS retrieval. The external OIDC client/flow must obtain an ID token and deliver it to the local verifier. No provider has been selected, configured, or connected in the current MacBook registry.

## Trust requirements

- The provider issuer URL and client ID must be exact and explicitly registered.
- Provider signing keys must be supplied as a JWKS and pinned by an explicit operator action.
- RSA signing keys must be at least 2048 bits; only RS256 is accepted.
- Remote key references (`jku`, `x5u`) and token-specified algorithms are not accepted.
- Registration requires a registered evidence digest and checks the source bytes and JWKS digest.
- OIDC `iss`, `aud`, `azp` (when applicable), `sub`, `nonce`, `iat`, `exp`, and optional `nbf` are checked.
- The OIDC subject must be pre-bound to the reviewed enrollment using a separate registered evidence digest. The verifier never auto-binds the first login to a person or role.
- Provider trust and subject binding remain operator-declared; neither is independently certified by this code.
- The nonce is one-use and challenge-bound to the enrolled issuer key fingerprint.
- The local identity receipt expires within five minutes even when the provider's ID token has a longer lifetime.
- Provider revocation invalidates active identity receipts and blocks credential issuance.
- Exact per-action human approval remains a separate mandatory gate.

## CLI workflow

1. Obtain the provider's issuer URL, client ID, and current signing JWKS from its official administrative/developer documentation. Independently verify the source and trust basis before registering anything.
2. Register the JWKS file and evidence reference:

```bash
python3 -m darztech agent oidc register-provider PROVIDER_ID ISSUER_URL CLIENT_ID /path/to/jwks.json EVIDENCE_SHA256 --registered-by OPERATOR_ID
```

3. Bind the provider's stable opaque `sub` value to the exact issuer enrollment using registered evidence documenting the identity mapping:

```bash
python3 -m darztech agent oidc bind-subject PROVIDER_ID ENROLLMENT_ID OIDC_SUBJECT_ID EVIDENCE_SHA256 --declared-by OPERATOR_ID
```

This is an operator declaration, not independent identity proof. The binding must exist before a challenge can be created.

4. Create a one-use nonce challenge:

```bash
python3 -m darztech agent oidc challenge PROVIDER_ID ENROLLMENT_ID
```

5. Complete the external OIDC login flow using the exact issuer/client configuration and returned nonce. Save the returned ID token as a compact JWT string in a local file. The provider's signed token must contain the exact nonce.

6. Verify and consume the ID token:

```bash
python3 -m darztech agent oidc verify PROVIDER_ID ENROLLMENT_ID NONCE /path/to/id-token.txt
```

7. Revoke the provider trust anchor if necessary:

```bash
python3 -m darztech agent oidc revoke-provider PROVIDER_ID --actor OPERATOR_ID --note "reason"
```

List configured providers:

```bash
python3 -m darztech agent oidc list-providers
```

## Supported token profile

- Compact JWT with three base64url parts.
- Header `alg=RS256` and a `kid` present in pinned JWKS; optional `typ` only.
- `iss` exact match.
- `aud` includes the configured client ID; multiple audiences require matching `azp`.
- `sub` matches the pre-bound stable provider subject.
- `nonce` matches the active, unconsumed challenge.
- `iat` is no more than five minutes old and not more than 30 seconds in the future.
- `exp` is in the future and later than `iat`.
- If present, `nbf` must not be more than 30 seconds in the future.
- Provider token lifetime can exceed five minutes, but the local authorization identity receipt is capped at five minutes.

## Limitations and operational cautions

- No provider registration, subject binding, or real identity assertion was created during development or tests.
- Provider discovery, TLS, login, MFA, user-consent, and code-exchange security are outside this offline verifier and must be implemented by a separately reviewed OIDC client.
- JWKS are statically pinned. Key rotation requires a deliberate reviewed provider configuration change; this version does not fetch or refresh JWKS automatically.
- The operator must verify the provider and the evidence backing the `sub`-to-person mapping. A valid signature proves the token was signed by the holder of the pinned key; it does not independently prove the human identity or institutional role.
- Only RS256 is supported. ES256, PS256, encrypted ID tokens, and signed UserInfo responses are not supported.
- The verifier uses Python standard library code for RSA PKCS#1 v1.5/SHA-256 signature verification and has no third-party runtime dependency.
