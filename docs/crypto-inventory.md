# Cryptographic inventory

Every place this system relies on cryptography, and what a quantum adversary changes.
This is a lightweight cryptographic bill of materials (CBOM). The CycloneDX CBOM format is
the machine-readable equivalent.

**Threat model in one line:** Shor's algorithm breaks RSA and elliptic-curve cryptography
(ECDSA, ECDH). Grover's algorithm roughly halves the security of hashes and symmetric
ciphers against key or preimage search. Data or signatures that must stay trustworthy for
years are exposed today ("harvest now, decrypt / forge later").

## Inventory

| # | Use | Algorithm | Where | Quantum exposure | Status |
|---|---|---|---|---|---|
| C1 | **Release-record attestation** | **ML-DSA-65** (NIST FIPS 204, category 3). KMS `ML_DSA_65` with `ML_DSA_SHAKE_256`, `RAW` | [pq.tf](../infra/terraform/pq.tf), [pq.py](../engine/release_engine/pq.py) | None known (module lattices) | ✅ Post-quantum |
| C2 | Attestation subject digests | SHA-256 **and SHA3-512** | [pq.py](../engine/release_engine/pq.py) | Grover: SHA3-512 keeps ~256-bit preimage security | ✅ |
| C3 | Release-record signature (Sigstore) | ECDSA P-256, Fulcio certificate, Rekor log | [release.yml](../.github/workflows/release.yml) | Shor: forgeable by a future CRQC | ⚠️ Kept for identity binding. Hybrid with C1, so a forgery must break both |
| C4 | Manifest sidecar digest | SHA-256 | [manifest.py](../engine/release_engine/manifest.py) | Grover: ~128-bit preimage | ✅ Adequate |
| C5 | **EVM deployment transactions** | ECDSA secp256k1 (KMS `ECC_SECG_P256K1`), keccak-256 digests | [kms.tf](../infra/terraform/kms.tf), `forge --aws` | Shor: private key recoverable from the public key, which is exposed after the first transaction | ⚠️ **Protocol-bound.** No EVM chain accepts PQ transaction signatures yet. Limited by design: the deployer owns nothing, holds only gas money and is rotatable |
| C6 | Contract ownership (Safe multisig owners) | ECDSA secp256k1 | on-chain | Shor | ⚠️ Protocol-bound, outside this system. Track the Ethereum PQ roadmap |
| C7 | CREATE2 addresses, EVM hashing | keccak-256 | protocol | Grover: ~128-bit preimage | ✅ Adequate |
| C8 | Secrets and ledger at rest (Secrets Manager, S3 SSE-KMS, SNS) | AES-256-GCM (KMS symmetric CMK, rotated every 90 days) | [kms.tf](../infra/terraform/kms.tf) | Grover: ~128-bit | ✅ Adequate (256-bit symmetric) |
| C9 | TLS from the **runner image** to AWS KMS, Secrets Manager, STS | **X25519MLKEM768** hybrid key exchange (OpenSSL 3.5) | [runner.Dockerfile](../docker/runner.Dockerfile) | Protected against "harvest now, decrypt later" | ✅ Verified for the OpenSSL CLI, Python `urllib` and botocore |
| C10 | TLS from the **GitHub-hosted release job** to AWS | X25519 / ECDHE (Ubuntu 24.04, OpenSSL 3.0) | [release.yml](../.github/workflows/release.yml) | HNDL: recorded traffic includes short-lived STS credentials and RPC/API keys | ⚠️ Next step: run the release job in the runner image |
| C11 | TLS to RPC providers and Etherscan | Whatever the provider offers; the runner image offers ML-KEM first | provider | HNDL on API keys (low long-term value, rotatable) | ➖ Provider-dependent |
| C12 | GitHub OIDC → AWS STS federation | RS256-signed JWT | GitHub / AWS | Shor, but a forgery needs a live CRQC; tokens last minutes | ➖ External, short-lived |
| C13 | Local demo attestation key | ML-DSA-65 software key (OpenSSL, `0600`, gitignored) | `.pq-keys/` | None known | ✅ Dev only. Guardrails and OPA forbid it for production |

## Where the cryptographic policy is enforced

Algorithms are chosen in code, not by convention, so a change happens in one reviewed place:

- **Engine** ([pq.py](../engine/release_engine/pq.py)): the `ALGORITHMS` table (ML-DSA-44/65/87
  with their FIPS 204 key and signature sizes). A public key's algorithm is read from its DER
  encoding, never from a label.
- **Release policy** ([release.rego](../policy/release/release.rego),
  [guardrails.py](../engine/release_engine/guardrails.py)): production requires a KMS-held,
  pinned ML-DSA key of NIST category ≥ 3.
- **Infrastructure policy** ([key_management.rego](../policy/terraform/key_management.rego)):
  KMS signing keys must be `ECC_SECG_P256K1` or `ML_DSA_65/87`. Each signing algorithm is
  bound to its one correct message type (`ECDSA_SHA_256` → `DIGEST`,
  `ML_DSA_SHAKE_256` → `RAW`).

## Migration priorities

1. **Long-lived integrity (records):** done (C1, C2), hybrid with C3.
2. **Secrets in transit:** done in the runner image (C9). Next, move the GitHub-hosted release
   job into that image (C10).
3. **On-chain signatures (C5, C6):** depends on the protocol. Keep the exposure small
   (deployer owns nothing, multisig ownership, rotation runbook) and re-assess as Ethereum
   adopts post-quantum accounts.
4. **Sigstore (C3):** upstream. Adopt PQ certificates when Fulcio offers them.
