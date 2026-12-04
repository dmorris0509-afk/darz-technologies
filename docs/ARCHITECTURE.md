# DAR-Z Workbench Architecture v0.1

## Normative separation

ASSERTION → EVIDENCE → EVALUATION → AUTHORITY CHECK → DECISION → EXECUTION GATE → RECEIPT → REVIEW → RECONSTRUCTION.

The current local MVP implements a narrow subset:
- Evidence bytes are stored locally at content-addressed paths.
- SHA-256 digests bind metadata to exact bytes.
- Events are appended to SQLite with a previous-event hash.
- The verifier checks every event hash and every stored evidence digest.
- A synthetic decision without authorization remains HOLD.

## Trust boundaries

- Hashes demonstrate integrity relative to stored bytes; they do not prove truth.
- Local SQLite is not independently tamper-proof against a privileged host operator.
- The chain is tamper-evident when records are retained; it is not externally witnessed or anchored.
- No real institutional credentials or legal authority are embedded.
- The Mac profile is private local evidence and is never sent to the public site.

## Deployment split

- Local Mac: durable personal demonstration registry under macOS Application Support.
- Public GitHub Pages: static product overview and synthetic browser-only demo.
- Future paid deployment: authenticated backend, persistent database, key custody, monitoring, backup/restore, and threat model before handling client evidence.
