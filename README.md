# DAR-Z Technologies — Evidence & Assurance Workbench

**Founder / original work:** Darz' Morris
**Intellectual signature:** RECONSTRUCT BEFORE CONCLUDING.
**Version:** 0.1.0 — founder workstation MVP

DAR-Z Technologies is building an evidence-first institutional assurance system. This repository is the first operational workbench: a local Mac deployment that records evidence by SHA-256, appends hash-linked events, evaluates explicit authorization boundaries, and exposes a browser dashboard.

## Live surfaces

- **Public product & synthetic demo:** https://dmorris0509-afk.github.io/darz-technologies/
- **Local Mac workstation:** http://127.0.0.1:8767 (runs locally; starts at login when LaunchAgent is installed)
- **GitHub repository:** https://github.com/dmorris0509-afk/darz-technologies
- **Existing deterministic proof gate:** https://github.com/dmorris0509-afk/DUCS

The public site contains synthetic browser-only demo data. It does not expose the Mac's local registry or machine profile.

## Run on the Mac

~~~bash
cd ~/Projects/darz-technologies
python3 -m darztech init
python3 -m darztech capture-host
python3 -m darztech verify
python3 -m darztech serve --host 127.0.0.1 --port 8767
~~~

Open http://127.0.0.1:8767.

To make the local workstation start at login and restart on unexpected exit:

~~~bash
bash scripts/install-launch-agent.sh
~~~

To remove auto-start without deleting evidence:

~~~bash
bash scripts/uninstall-launch-agent.sh
~~~

Local registry: ~/Library/Application Support/DARZ-Technologies/. The host profile excludes username, hostname, serial number, IP address, home-directory path, and secret values. It is classified PRIVATE_LOCAL and is not part of this repository.

## MVP capabilities

1. Content-addressed evidence storage and SHA-256 integrity checks.
2. Append-only event sequence with hash linkage.
3. Explicit HOLD when authorization is absent.
4. Re-verification of event and evidence integrity.
5. Privacy-filtered local Mac profile capture.
6. Browser dashboard with local and public synthetic demo modes.

## Tests

~~~bash
python3 -m unittest discover -s tests -v
python3 scripts/check_site.py
~~~

No third-party Python runtime dependencies are required.

## Commercial direction

The initial offer is a founder-led paid Evidence & Decision Assurance Pilot. It maps one consequential workflow, reconstructs evidence and authority boundaries, tests fail-closed controls, and delivers an executive gap report and prioritized remediation plan. See docs/PAID_PILOT_OFFER.md.

## Limitations

This is an MVP and proof surface, not a certified compliance product, legal opinion, independent institutional attestation, or production multi-tenant SaaS. The local HTTP service binds only to loopback and has no authentication. Do not expose it to a network or store regulated/sensitive case records until access control, encryption, backup, retention, and security review are implemented.

## Licensing

Source is publicly viewable for inspection. No open-source license is granted at this stage. See LICENSE-STATUS.md.

## Agent runtime v0.1

A first offline agent-runtime slice is available in `darztech/agent/`. It provides a deterministic scripted model adapter, explicit tool allow-list, argument validation, bounded execution loop, fail-closed approval checks, and hash-linked run receipts. It also supports local SQLite memory notes with keyword retrieval, hashed execution traces, and deterministic policy evaluation. It has no third-party dependencies and does not call an external model provider. See [Agent Runtime v0.1](docs/AGENT_RUNTIME_V0_1.md) for usage and limitations.

## Independent identity assertion verification v5.8

The issuer authorization boundary can verify externally signed Ed25519 identity assertions against explicitly pinned provider public keys, one-use challenges, enrollment bindings, and short-lived receipts. No provider is currently connected or trusted. See [Identity Authentication v5.8](docs/IDENTITY_AUTHENTICATION_V5_8.md) for the trust model, CLI, assertion schema, and limitations.

## OpenID Connect identity verification v5.9

The local issuer identity boundary supports verification of externally obtained RS256 OIDC ID tokens against explicitly pinned JWKS, issuer/client configuration, one-use nonces, and pre-bound provider subjects. This does not implement the external login/authorization-code flow, and no identity provider is currently configured. See [OIDC Identity Verification v5.9](docs/OIDC_IDENTITY_VERIFICATION_V5_9.md) for the trust model, setup workflow, supported token profile, and limitations.
