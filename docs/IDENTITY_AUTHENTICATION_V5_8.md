# Identity Authentication & Issuer Verification v5.8

## Purpose

v5.8 adds a local verification boundary for externally signed identity assertions. It does not provide an identity provider, enroll an institution, or independently certify a provider.

## Trust model

- Provider public keys are Ed25519 and are pinned locally by an explicit operator action.
- Provider-key registration requires a registered evidence digest and records the operator declaration.
- Provider trust remains **operator-pinned, not independently validated**. A key pin does not prove the provider is a legitimate identity service.
- The external provider must sign the exact canonical JSON claims with Ed25519.
- The challenge is bound to one enrolled issuer, provider, issuer-key fingerprint, audience, nonce, and short expiry.
- The first verified subject ID is permanently bound to that enrollment. Subsequent assertions must match the same provider, subject, person, and role.
- Assertions and provider state are audited and checked against their event receipts.
- Provider revocation invalidates current identity receipts and blocks further credential issuance.
- Identity receipts expire after at most five minutes.
- Credential issuance and verification both require a current identity receipt.
- Existing exact-action human approval remains separately required.

## CLI

List pinned provider metadata:

```bash
python3 -m darztech agent identity-auth list-providers
```

Register an externally supplied Ed25519 public key. The evidence digest must identify registered evidence that documents the provider/key trust basis:

```bash
python3 -m darztech agent identity-auth register-provider PROVIDER_ID PUBLIC_KEY_HEX EVIDENCE_SHA256 --registered-by OPERATOR_ID
```

Create a short-lived challenge for an already enrolled issuer:

```bash
python3 -m darztech agent identity-auth challenge ENROLLMENT_ID PROVIDER_ID
```

The provider must return a JSON assertion containing exactly `claims` and `signature`. The signature is a 64-byte Ed25519 signature, hex encoded, over UTF-8 `canonical(claims)`. Required claims are:

- `version`: `1.0`
- `provider_id`
- `subject_id`: stable opaque provider subject identifier
- `person`: provider-asserted name matching the reviewed authority declaration
- `role`: provider-asserted role matching the reviewed authority declaration
- `audience`: `DARZ-ISSUER-ENROLLMENT`
- `nonce`: exact challenge nonce
- `enrollment_id`: exact challenge enrollment ID
- `issuer_key_fingerprint`: exact enrolled issuer key fingerprint
- `issued_at`, `expires_at`: timezone-aware ISO-8601 timestamps; maximum assertion lifetime 300 seconds

Verify an assertion JSON file:

```bash
python3 -m darztech agent identity-auth verify /path/to/assertion.json
```

Revoke a provider trust anchor:

```bash
python3 -m darztech agent identity-auth revoke-provider PROVIDER_ID --actor OPERATOR_ID --note "reason"
```

## Security limits

- No identity provider is currently connected or registered.
- No identity assertion has been issued for a real person.
- The code verifies Ed25519 signatures with the system OpenSSL `libcrypto`; it does not implement provider login, MFA, account recovery, identity proofing, or provider discovery.
- A provider's assertion that a subject corresponds to a name/role is only as trustworthy as the provider and the operator's pinned public key.
- Provider registration and evidence selection are operator actions; they are not independently authenticated.
- This does not prove legal identity, institutional authority, or employment status.
- No real issuer key, provider, enrollment, or identity binding is created during tests.
- No network call or paid service is required by the local verifier.
- An authenticated identity assertion is not execution approval. Exact per-action human approval remains mandatory.
