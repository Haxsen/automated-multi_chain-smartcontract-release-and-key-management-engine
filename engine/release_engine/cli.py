"""Command line interface.

    release-engine profiles                       list profiles
    release-engine plan    --profile testnet      emit the policy-checkable plan (no secrets)
    release-engine release --profile testnet      deploy + verify across every chain in the profile
    release-engine audit   --profile testnet      drift detection against the last release
    release-engine verify-attestation --profile testnet
                                                  verify the ML-DSA (post-quantum) attestation

Exit codes: 0 success, 1 release/audit/verification failure, 2 config or policy refusal,
130 interrupted.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import sys
from pathlib import Path
from typing import Any

from release_engine import __version__, gitinfo, guardrails
from release_engine.config import Config, Profile, load_config
from release_engine.engine import ReleaseEngine, ReleaseOptions
from release_engine.errors import ConfigError, PolicyViolation, ReleaseError
from release_engine.foundry import Foundry
from release_engine.logger import ReleaseLogger, utcnow
from release_engine.pq import OpenSsl, build_attestor, pem_to_der, verify_attestation
from release_engine.redact import Redactor
from release_engine.secret_store import build_secret_store
from release_engine.signers import build_signer


def build_engine(
    config: Config, profile: Profile, redactor: Redactor, log: ReleaseLogger
) -> ReleaseEngine:
    store = build_secret_store(profile.secrets, redactor)
    return ReleaseEngine(
        config,
        profile,
        redactor=redactor,
        log=log,
        foundry=Foundry(
            config.foundry_root,
            redactor,
            log,
            forge=os.environ.get("FORGE_BIN", "forge"),
            cast=os.environ.get("CAST_BIN", "cast"),
        ),
        store=store,
        signer=build_signer(profile.signer, store),
        git=gitinfo.collect(config.root),
        attestor=(
            build_attestor(profile.attestation, config.root, clock=utcnow)
            if profile.attestation
            else None
        ),
    )


def verify_command(args: argparse.Namespace, config: Config) -> dict[str, Any]:
    """Verify against an explicit key (no profile, no env) or the profile's pinned key."""
    openssl = OpenSsl()
    manifest: Path | None = args.manifest
    if args.profile:
        profile = config.load_profile(args.profile)
        if profile.attestation is None:
            raise ConfigError(f"profile {profile.name!r} has no [attestation] table")
        attestor = build_attestor(
            profile.attestation, config.root, clock=utcnow, openssl=openssl, generate_keys=False
        )
        manifest = manifest or (
            config.deployments_dir / profile.name / config.release.version / "manifest.json"
        )
        trusted = (
            pem_to_der(args.public_key.read_bytes())
            if args.public_key
            else attestor.trusted_public_key()
        )
    elif manifest and args.public_key:
        trusted = pem_to_der(args.public_key.read_bytes())
    else:
        raise ConfigError("give --profile, or both --manifest and --public-key")
    return verify_attestation(manifest, trusted, openssl)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="release-engine",
        description="Secure multi-chain smart contract release & key management engine.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--config",
        default=os.environ.get("RELEASE_CONFIG", "release.toml"),
        help="path to release.toml (default: ./release.toml or $RELEASE_CONFIG)",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="stream forge/cast output")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("profiles", help="list release profiles")

    plan = sub.add_parser("plan", help="emit the release plan JSON for policy evaluation")
    plan.add_argument("--profile", required=True)
    plan.add_argument("--out", type=Path, help="write the plan here instead of stdout")

    rel = sub.add_parser("release", help="deploy and verify across all chains of a profile")
    rel.add_argument("--profile", required=True)
    rel.add_argument(
        "--chain", action="append", dest="chains", help="limit to chain(s); repeatable"
    )
    rel.add_argument("--dry-run", action="store_true", help="simulate only; broadcast nothing")
    rel.add_argument("--skip-explorer", action="store_true", help="skip Etherscan verification")
    rel.add_argument("--fail-fast", action="store_true", help="stop at the first failing chain")
    rel.add_argument("--skip-build", action="store_true", help="reuse existing forge artifacts")

    audit = sub.add_parser("audit", help="detect drift between live contracts and the last release")
    audit.add_argument("--profile", required=True)
    audit.add_argument("--out", type=Path, help="write the audit report JSON here")
    audit.add_argument(
        "--secrets",
        help="override the profile's secret source (e.g. 'env'). Audit only reads public chain "
        "state, so it can use low-privilege read-only RPC keys instead of the release secret. "
        "Deliberately not available for `release`.",
    )

    verify = sub.add_parser(
        "verify-attestation",
        help="verify a release's post-quantum (ML-DSA, FIPS 204) attestation",
        description="Checks the ML-DSA signature with OpenSSL >= 3.5 against a pinned public "
        "key, then the manifest's SHA-256 and SHA3-512 digests. Needs no AWS access.",
    )
    verify.add_argument("--profile", help="use this profile's pinned key and latest records")
    verify.add_argument(
        "--manifest", type=Path, help="manifest to check (default: the profile's current version)"
    )
    verify.add_argument("--public-key", type=Path, help="trusted ML-DSA public key (PEM)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    redactor = Redactor()
    log = ReleaseLogger(redactor, verbose=args.verbose)

    try:
        config = load_config(args.config)
        if args.command == "profiles":
            for name in config.profile_names():
                desc = config.raw_profiles[name].get("description", "")
                print(f"{name:<18} {desc}")
            return 0

        if args.command == "verify-attestation":
            statement = verify_command(args, config)
            sig, pred = statement["signature"], statement["predicate"]
            print(
                f"OK  {sig['algorithm']} attestation verified ({sig['standard']}, "
                f"security category {sig['nist_security_category']})\n"
                f"    release   {pred['release']} -> {pred['profile']} "
                f"at {pred['deterministic_address']}\n"
                f"    subject   {statement['subject']['name']} "
                f"sha3-512 {statement['subject']['digest']['sha3_512'][:32]}...\n"
                f"    key       sha256:{sig['public_key_sha256']} ({sig['backend']})\n"
                f"    issued    {statement['issued_at']}"
            )
            return 0

        profile = config.load_profile(args.profile)
        if args.command == "audit" and args.secrets:
            profile = dataclasses.replace(profile, secrets=args.secrets)
        engine = build_engine(config, profile, redactor, log)

        if args.command == "plan":
            plan = engine.plan()
            plan["guardrail_violations"] = guardrails.evaluate(plan)
            text = json.dumps(plan, indent=2) + "\n"
            if args.out:
                args.out.parent.mkdir(parents=True, exist_ok=True)
                args.out.write_text(text, encoding="utf-8")
                log.info(f"plan written to {args.out}")
            else:
                sys.stdout.write(text)
            if plan["guardrail_violations"]:
                raise PolicyViolation(plan["guardrail_violations"])
            return 0

        if args.command == "release":
            manifest, paths = engine.release(
                ReleaseOptions(
                    chains=args.chains,
                    dry_run=args.dry_run,
                    skip_explorer=args.skip_explorer,
                    fail_fast=args.fail_fast,
                    skip_build=args.skip_build,
                )
            )
            sys.stdout.write("\n" + paths["summary"].read_text(encoding="utf-8"))
            sys.stdout.write(f"\nmanifest: {paths['manifest']}\n")
            return 0 if manifest["success"] else 1

        if args.command == "audit":
            report = engine.audit()
            text = json.dumps(report, indent=2) + "\n"
            if args.out:
                args.out.parent.mkdir(parents=True, exist_ok=True)
                args.out.write_text(text, encoding="utf-8")
            else:
                sys.stdout.write(text)
            return 0 if report["ok"] else 1

    except PolicyViolation as exc:
        log.error("guardrails refused the release plan:")
        for violation in exc.violations:
            log.error(f"  - {violation}")
        return 2
    except ConfigError as exc:
        log.error(f"configuration error: {exc}")
        return 2
    except ReleaseError as exc:
        log.error(redactor(f"{type(exc).__name__}: {exc}"))
        return 1
    except OSError as exc:
        log.error(redactor(f"filesystem error: {exc}"))
        return 1
    except KeyboardInterrupt:
        log.error("interrupted")
        return 130
    return 1
