# Multi-Chain Smart Contract Release & Key Management Engine

A secure, automated pipeline that deploys the same smart contract to **Ethereum, Arbitrum and
Optimism** at **one deterministic address**. Signing happens inside an **AWS KMS HSM**, so the
key never exists in a file, env var, CI log or developer laptop. Every release is
policy-gated, verified on-chain and on Etherscan, recorded in a signed manifest, and
appended to a tamper-proof ledger. The records also carry a **quantum-safe ML-DSA signature
(NIST FIPS 204)**, so they stay unforgeable after classical ECDSA is broken.

> **Zero long-lived secrets in GitHub.** CI authenticates to AWS with OIDC, signs through KMS,
> and reads RPC/API keys from Secrets Manager at runtime. The repository's GitHub Environments
> hold only non-secret identifiers.

---

## What it does

| Capability | How |
|---|---|
| **HSM-backed signing** | secp256k1 key generated in AWS KMS (non-exportable). Foundry signs via `forge script --aws`. Ledger and a Secrets Manager break-glass path are supported too. |
| **Keyless CI auth** | GitHub OIDC → STS, with a role trusted **only** for a specific GitHub Environment (required reviewers, tag-only). 1 h sessions. |
| **Secure secret delivery** | RPC URLs and Etherscan key fetched from Secrets Manager into memory, masked (`::add-mask::` plus a redactor), and passed to child processes via env, never argv. |
| **Multi-chain, deterministic** | CREATE2 via the canonical deployer, giving the same address on every chain. Idempotent: re-runs only finish what is missing. |
| **Pre-flight safety** | RPC chain-id check, gas-price ceiling, signer pinning (`EXPECTED_DEPLOYER`), balance check and simulation before signing. |
| **Post-deploy verification** | Waits N confirmations with a reorg check. Live runtime bytecode must match the compiled artifact, `owner()` must equal the configured multisig, and source is verified via the **Etherscan V2** API. |
| **Deployment logs** | `manifest.json` + `sha256` + Markdown summary + JSONL audit log, signed keyless with **cosign** and stored in an **S3 Object Lock (WORM)** ledger. A PR records each release in git. |
| **Quantum-safe records** | Each manifest is attested with **ML-DSA-65** (FIPS 204) by a dedicated, non-exportable **KMS ML-DSA key**, and verified against a public key pinned in the repo. Together with cosign this is **hybrid** signing (classical + post-quantum). [Details below](#quantum-safe-release-attestation). |
| **Policy-as-code** | **OPA** gates the release plan *before* credentials are issued, and the Terraform before it merges. The same rules are built into the engine. |
| **Drift detection** | A daily job re-checks code hash, owner and pause state on every chain and opens an incident issue on drift. |
| **Detection** | EventBridge → SNS alerts on every `kms:Sign`, on key tampering (`PutKeyPolicy`, `CreateGrant`, `DisableKey`…), on secret changes and on release-role IAM changes. |

## Architecture

```mermaid
flowchart LR
    dev([Developer]) -- PR --> ci
    tag([git tag vX.Y.Z]) --> ci

    subgraph GH["GitHub Actions"]
        ci["CI gate<br/>gitleaks · trufflehog · forge fmt/lint/test<br/>slither · pytest · OPA · checkov · zizmor<br/>3-chain e2e release"]
        env{{"GitHub Environment<br/>reviewers · tag-only"}}
        plan["release-engine plan"]
        opa["OPA policy gate"]
        oidc["OIDC → STS<br/>1 h session"]
        ci --> env --> plan --> opa --> oidc
    end

    subgraph AWS["AWS"]
        role["release role<br/>trust = repo + environment"]
        kms[("KMS secp256k1<br/>non-exportable")]
        pq[("KMS ML-DSA-65<br/>PQ attestation key")]
        sm[("Secrets Manager<br/>RPC + Etherscan keys")]
        s3[("S3 Object Lock<br/>deployment ledger")]
        eb["EventBridge → SNS<br/>sign / tamper alerts"]
    end

    oidc --> role
    role -- GetSecretValue --> sm
    role -- "kms:Sign (digest)" --> kms
    role -- "kms:Sign (ML-DSA, raw)" --> pq
    kms -. CloudTrail .-> eb

    engine["release engine<br/>preflight → simulate → broadcast<br/>→ confirm → verify"]
    role --> engine
    engine --> eth[Ethereum] & arb[Arbitrum] & op[Optimism]
    engine --> es[Etherscan V2]
    engine --> manifest["manifest.json<br/>+ ML-DSA attestation<br/>+ cosign signature"] --> s3
```

Per chain, the engine runs:

```
resolve RPC (secret) → eth_chainId == expected → gas ≤ ceiling → simulate (forge)
  → deployer == pinned KMS address → balance ≥ min → broadcast (KMS signs)
  → N confirmations + reorg check → runtime bytecode == artifact → owner() == multisig
  → Etherscan source verification → record
```

## Quick start (no cloud account needed)

The local demo spins up **three independent EVM chains** and runs the real engine against
them. The only requirement is Docker.

```bash
git clone --recurse-submodules <this repo> && cd <repo>
docker compose up --build --exit-code-from release      # or: make demo
```

Real output:

```
INFO    release safe-vault v1.0.0 -> profile 'local' (local-l1, local-arb, local-op) signer=anvil
INFO    [local-l1] preflight ok: chain id 31337, gas 2.000 gwei
INFO    [local-l1] simulation ok: CREATE2 -> 0xC84Fc5207886EadAF688730a7A7c0c1F16e37710
INFO    [local-l1] deployed in block 1 tx 0x6e78b46f… (702483 gas, 1 confirmations)
INFO    [local-l1] on-chain verification ok: runtime bytecode + owner match
...
INFO    post-quantum attestation: ML-DSA-65 (NIST category 3) via openssl, key sha256:45ba6a8eba203f78
## ✅ Release succeeded: `safe-vault` v1.0.0 → `local`
| Chain             | Status   | Address                                      | Bytecode | Owner |
| local-l1 (31337)  | deployed | `0xC84Fc5207886EadAF688730a7A7c0c1F16e37710` | ✅       | ✅    |
| local-arb (31338) | deployed | `0xC84Fc5207886EadAF688730a7A7c0c1F16e37710` | ✅       | ✅    |
| local-op (31339)  | deployed | `0xC84Fc5207886EadAF688730a7A7c0c1F16e37710` | ✅       | ✅    |
- **Post-quantum attestation:** ML-DSA-65 (NIST FIPS 204, security category 3) via `openssl`, key `sha256:45ba6a8eba203f78…`
```

Records are written to `deployments/local/1.0.0/`: `manifest.json`, `manifest.json.sha256`,
`manifest.attestation.json` + `.sig` (ML-DSA), `summary.md`, `plan.json` and
`logs/<run>.jsonl`.

The safety checks also fire live. Point the "Arbitrum" RPC at the L1 node:

```
$ docker compose run --rm -e LOCAL_ARB_RPC=http://anvil-l1:8545 release release --profile local --chain local-arb
ERROR   [local-arb] PreflightError: RPC reports chain id 31337, expected 31338: refusing to sign
```

Hijack ownership on one chain, then run the drift audit:

```
ERROR   [local-arb] OWNER DRIFT: 0x3c44…93bc != released owner 0x7099…79C8
```

Rewrite the audit baseline (`latest.json`) to hide something. Every on-chain check still
passes, but the post-quantum attestation does not:

```
ERROR   baseline attestation: latest.json does not match the attested digests: modified after signing
INFO    [local-l1] no drift
```

## Quantum-safe release attestation

> **Skills applied:** IBM *Quantum-Safe Encryption Essentials*
> ([Credly badge](https://www.credly.com/badges/68e57298-e844-43d2-92e9-104ae443266a/public_url)).

**The problem.** Deployment records are long-lived evidence: which bytecode went on-chain,
from which commit, signed by whom. They are signed with ECDSA (cosign), and Ethereum itself
uses secp256k1. A cryptographically relevant quantum computer running Shor's algorithm breaks
both, so an attacker could later forge records that still verify ("harvest now, forge later").

**What the engine does.** After writing the manifest, the engine signs a small JSON
statement with **ML-DSA-65** (NIST FIPS 204, lattice-based, security category 3):

| The statement binds | Why |
|---|---|
| manifest **SHA-256 and SHA3-512** | Grover's algorithm halves preimage security, so SHA3-512 keeps a 256-bit margin |
| release, profile, CREATE2 address, chain ids, runtime-code hash, git commit | the facts can be read and checked without trusting the manifest |
| algorithm, NIST category, public-key fingerprint | **crypto-agility**: the format names its algorithm, so moving to ML-DSA-87 is a config change and a new algorithm is one table entry |

| | Production (`testnet`, `mainnet`) | Local demo |
|---|---|---|
| Key | `ML_DSA_65` key in **AWS KMS**, non-exportable ([pq.tf](infra/terraform/pq.tf)) | OpenSSL 3.5 key, `0600`, gitignored |
| Signing | `kms:Sign` with `ML_DSA_SHAKE_256`, `MessageType=RAW`, pinned by IAM, key policy and OPA | `openssl pkeyutl -sign -rawin` |
| Trust anchor | public key **pinned in the repo** ([keys/](keys/)); the engine refuses to attest if KMS returns a different key | the local key |
| Verification | OpenSSL 3.5 in a pinned image, `--network none`, no AWS access | same |

Controls around it:

- **Hybrid signing.** The cosign (ECDSA) signature stays in place, so a forged record must
  break *both* schemes. This is the standard migration pattern.
- **Policy enforced** in the engine guardrails *and* OPA: production must attest with a KMS
  key of category ≥ 3 and a pinned public key. Terraform policy allows only
  `ECC_SECG_P256K1` or `ML_DSA_65/87` signing keys, each with its one correct message type.
- **Authenticated audit baseline.** The daily drift audit verifies `latest.json` against its
  attestation first, so editing the baseline cannot hide an ownership takeover.
- **Verify-after-sign.** The engine re-verifies each fresh signature wherever OpenSSL 3.5 is
  available, and the release workflow verifies it again in a separate, network-less
  container before cosign and the WORM ledger.
- **Quantum-safe transport (ML-KEM).** In the runner image (OpenSSL 3.5), TLS to AWS
  KMS, Secrets Manager and STS negotiates hybrid **X25519MLKEM768**, verified for the
  OpenSSL CLI, Python `urllib` and botocore. That protects RPC and API keys in transit
  against "harvest now, decrypt later".

Anyone can verify a release with stock OpenSSL ≥ 3.5, without this engine:

```bash
openssl pkeyutl -verify -pubin -inkey keys/testnet-attestation.pub.pem -rawin \
  -in deployments/testnet/1.0.0/manifest.attestation.json \
  -sigfile deployments/testnet/1.0.0/manifest.attestation.sig       # Signature Verified Successfully
sha256sum deployments/testnet/1.0.0/manifest.json                   # == subject.digest.sha256
# or, all checks in one go:
python -m release_engine verify-attestation \
  --manifest deployments/testnet/1.0.0/manifest.json --public-key keys/testnet-attestation.pub.pem
```

**Honest limits.** Ethereum *transactions* are still secp256k1: no EVM chain accepts
post-quantum transaction signatures yet, so that part can only migrate at protocol level.
The design keeps that exposure small: the deployer owns nothing and holds only gas money.
Every algorithm in the system, and its quantum status, is listed in the
[cryptographic inventory](docs/crypto-inventory.md).

## Repository layout

```
contracts/            Foundry project
  src/SafeVault.sol     release artifact (pausable deposits, never-pausable withdrawals, 2-step owner)
  script/Deploy.s.sol   deterministic CREATE2 deploy, env-driven, idempotent, signer pinning
  test/                 unit + fuzz (10k runs in CI) + stateful invariants + deploy-script tests
engine/               Python release engine (stdlib-only core)
  release_engine/       config · signers · secret_store · redact · rpc · foundry · guardrails
                        bytecode · explorer · manifest · pq (ML-DSA attestation) · engine · cli
  tests/                100 tests with fake chain / forge / explorer / KMS doubles + real ML-DSA
infra/terraform/      KMS keys (secp256k1 + ML-DSA-65) · GitHub OIDC roles · Secrets Manager
                      S3 WORM ledger · alerts
policy/               OPA policies + unit tests (release plan, Terraform)
keys/                 pinned ML-DSA public keys (trust anchors for record verification)
.github/workflows/    ci.yml · release.yml · drift.yml
docker/               hermetic runner image (pinned Foundry + solc + OpenSSL 3.5 + hash-locked deps, non-root)
release.toml          chains, profiles, gas ceilings, confirmations, attestation: no secrets
docs/                 threat-model.md · runbook.md · crypto-inventory.md
```

## Security controls

| Threat | Control |
|---|---|
| Key theft | Key generated in a KMS HSM, never exportable. Engine never touches key material. |
| Rogue workflow / PR signs a tx | OIDC `sub` pinned to `repo:…:environment:<env>`. Environment reviewers + tag-only. Key policy **denies `kms:Sign` to everyone but the release role**. |
| Signing for the wrong chain | RPC `eth_chainId` check, script `block.chainid` check, EIP-155, `http://` refused for public chains. |
| Deployed code ≠ reviewed code | Clean tagged tree only. On-chain runtime bytecode diffed against artifact. Etherscan verification. LF-enforced deterministic builds. |
| Supply chain | Actions pinned by SHA, images by digest, `pip --require-hashes`, Terraform lockfile, pinned submodule, Dependabot, zizmor, harden-runner. |
| Secret leakage | Redactor + `::add-mask::`, env-not-argv, scrubbed child env. Tests assert no secret reaches logs or artifacts. |
| Admin/insider abuse | Key admins can't sign. Secrets are write-only for humans. Alerts on key, secret and role changes. |
| Record tampering | sha256 + cosign keyless signature (bound to workflow identity) + ML-DSA attestation + S3 Object Lock + PR-recorded history. |
| Quantum adversary ("harvest now, forge later") | Hybrid ECDSA + **ML-DSA-65** signatures over the records, SHA3-512 digests, KMS-held PQ key, pinned public key. Hybrid **ML-KEM** TLS to AWS from the runner image. |
| Post-deploy takeover | Daily drift audit of code, owner and pause state, against a PQ-authenticated baseline, opening an incident issue. |

Full analysis, including accepted residual risks: [docs/threat-model.md](docs/threat-model.md).

## CI/CD

| Workflow | Trigger | What it does |
|---|---|---|
| [`ci.yml`](.github/workflows/ci.yml) | PR, push, reused by release | gitleaks (custom EVM key / mnemonic / RPC-key rules) + TruffleHog · `forge fmt/lint/test` (fuzz 10k, invariants) · Slither → code scanning · ruff + pytest (real ML-DSA, never skipped) · OPA unit tests + Terraform policy · terraform validate + Checkov · actionlint + zizmor · **real 3-chain e2e release** with idempotency, drift, PQ-attestation and negative tests |
| [`release.yml`](.github/workflows/release.yml) | tag `v*` → testnet; dispatch → testnet/mainnet | CI gate → Environment approval → plan → **OPA gate before credentials exist** → OIDC → release (KMS) + ML-DSA attestation (KMS) → independent PQ verify → cosign → S3 WORM → records PR (separate job, no AWS access) |
| [`drift.yml`](.github/workflows/drift.yml) | daily | verify the baseline's ML-DSA attestation, audit live state with read-only RPC keys → incident issue on drift |

## Using it for real

1. `terraform apply` in [`infra/terraform`](infra/terraform) to create KMS keys, OIDC roles,
   secrets, the ledger and alerts.
2. Derive the deployer address: `AWS_KMS_KEY_ID=<alias-arn> cast wallet address --aws`, then fund it with gas.
3. Pin the ML-DSA attestation public key: run the `attestation_key_pin_command` Terraform
   output and commit `keys/<env>-attestation.pub.pem` through a reviewed PR.
4. Write RPC URLs + Etherscan key to the secret (`aws secretsmanager put-secret-value`).
5. Create GitHub Environments `testnet` / `mainnet` with the Terraform outputs as
   **variables**, plus `RELEASE_OWNER` (Safe multisig) and `EXPECTED_DEPLOYER`.
6. Tag `v1.0.0`.

Step-by-step instructions, key rotation and incident response are in
[docs/runbook.md](docs/runbook.md).

### Engine CLI

```bash
python -m release_engine profiles
python -m release_engine plan    --profile testnet --out plan.json   # no secrets, no network
python -m release_engine release --profile testnet [--dry-run] [--chain sepolia] [--fail-fast]
python -m release_engine audit   --profile testnet [--secrets env]   # drift detection
python -m release_engine verify-attestation --profile testnet        # ML-DSA, uses the pinned key
python -m release_engine verify-attestation --manifest m.json --public-key k.pub.pem
```

Exit codes: `0` success, `1` release/audit/verification failure, `2` config or policy refusal.

## Testing

| Suite | Count | Run |
|---|---|---|
| Solidity unit + fuzz + deploy-script | 28 | `make test-contracts` |
| Solidity stateful invariants | 4 invariants × 512 runs × depth 128 (CI profile) | `make test-contracts` |
| Python engine (incl. CLI) | 100, of which 27 post-quantum (real ML-DSA via OpenSSL 3.5) | `make test-engine` |
| OPA policy unit tests | 45 | `make test-policy` |
| Terraform policy checks / Checkov | 170 / 128 passed, 0 failed | `make test-policy` / `make scan` |
| End-to-end (3 chains) | release, idempotent re-run, drift audit, ML-DSA verify, forged-baseline and wrong-chain refusal | CI `e2e` job (`make demo` runs the happy path) |

## Design decisions

- **The deployer is not the owner.** CREATE2 through the deterministic deployer means the
  constructor's `msg.sender` is the factory, so the owner is an explicit constructor argument
  and should be a multisig. Rotating or losing the deployer key never affects live contracts,
  and the address doesn't depend on the deployer either.
- **Owner in the init code means no address squatting.** Anyone can replay the init code, but
  they can only deploy *our* contract owned by *our* multisig.
- **Stdlib-only engine.** A tool holding signing authority should have the smallest possible
  dependency surface. boto3 is optional and hash-pinned.
- **Two policy layers.** Python guardrails protect manual runs; OPA protects the pipeline and
  is reviewable as code. Both run *before* any secret is read.
- **Exact OIDC subject, not wildcards.** Binding trust to a GitHub *Environment* moves approval
  and ref restrictions into a place auditors already review.
- **Post-quantum where it is possible today.** The chains only accept secp256k1, so the PQ
  signature goes where the project controls verification: its own records. It uses a
  separate KMS key (different algorithm, purpose and blast radius), and verification depends
  only on a pinned public key and stock OpenSSL, not on AWS or this engine.

## Tech

Solidity 0.8.28 · Foundry 1.9 · Python 3.12 · Terraform / AWS (KMS incl. ML-DSA, IAM OIDC,
Secrets Manager, S3 Object Lock, EventBridge, SNS) · OPA / conftest · Slither · gitleaks ·
TruffleHog · Checkov · zizmor · actionlint · cosign / Sigstore · ML-DSA (FIPS 204) / ML-KEM
hybrid TLS via OpenSSL 3.5 · Docker

## License

[MIT](LICENSE)
