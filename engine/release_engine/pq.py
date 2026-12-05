"""Quantum-safe release attestation: NIST FIPS 204 ML-DSA signatures over deployment records.

Why
---
Deployment records are long-lived evidence of what was put on-chain, from which commit, by
which key. Classical signatures (ECDSA in Sigstore/cosign, secp256k1 in Ethereum itself) fall
to Shor's algorithm on a cryptographically relevant quantum computer, so an adversary could
later forge records that still verify ("harvest now, forge later"). ML-DSA (FIPS 204,
module-lattice based, formerly CRYSTALS-Dilithium) has no known quantum attack.

What is signed
--------------
A small JSON *statement* that binds:

* the manifest's SHA-256 **and SHA3-512** digests. Grover's algorithm square-roots the cost of
  a preimage search, so the 512-bit digest keeps a 256-bit post-quantum margin;
* release, profile, CREATE2 address, chain ids, runtime-code hash and git commit;
* the algorithm, its NIST security category and the public-key fingerprint. Recording the
  algorithm is what makes the format crypto-agile: verifiers know exactly what to expect, and
  a future algorithm only needs a new table entry.

The statement file *is* the signed message, byte for byte, so anyone can check it with stock
OpenSSL >= 3.5, without this engine and without AWS::

    openssl pkeyutl -verify -pubin -inkey keys/testnet-attestation.pub.pem \\
        -rawin -in manifest.attestation.json -sigfile manifest.attestation.sig

Backends
--------
=========  ==============================================  ===============================
type       where the ML-DSA private key lives              signing call
=========  ==============================================  ===============================
kms        AWS KMS HSM (FIPS 140-3), non-exportable        kms:Sign ML_DSA_SHAKE_256, RAW
openssl    local PEM file, mode 0600, gitignored (dev)     openssl pkeyutl -sign -rawin
=========  ==============================================  ===============================

Verification always goes through OpenSSL against a public key that is *pinned in the
repository*, so it is independent of the signer.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from release_engine.errors import AttestationError

if TYPE_CHECKING:
    from release_engine.config import AttestationConfig

STATEMENT_SCHEMA = "release-engine/pq-attestation/v1"
STANDARD = "NIST FIPS 204"
KMS_SIGNING_ALGORITHM = "ML_DSA_SHAKE_256"
KMS_MESSAGE_TYPE = "RAW"  # KMS hashes the message itself; larger inputs would need EXTERNAL_MU
KMS_MAX_RAW_MESSAGE = 4096
MIN_OPENSSL = (3, 5)  # first OpenSSL release with native ML-DSA
DEFAULT_ALGORITHM = "ML-DSA-65"


@dataclass(frozen=True)
class Algorithm:
    name: str  # FIPS 204 / OpenSSL name
    kms_key_spec: str
    nist_category: int  # 2 ~ SHA-256 collisions, 3 ~ AES-192, 5 ~ AES-256
    oid_arc: int  # id-ml-dsa-*: 2.16.840.1.101.3.4.3.<arc>
    public_key_bytes: int
    signature_bytes: int

    def spki_prefix(self) -> bytes:
        """DER SubjectPublicKeyInfo header: OID without parameters, raw key in a BIT STRING."""
        alg_id = bytes.fromhex("300b06096086480165030403") + bytes([self.oid_arc])
        bit_string = b"\x03\x82" + (self.public_key_bytes + 1).to_bytes(2, "big") + b"\x00"
        body = len(alg_id) + len(bit_string) + self.public_key_bytes
        return b"\x30\x82" + body.to_bytes(2, "big") + alg_id + bit_string


ALGORITHMS: dict[str, Algorithm] = {
    a.name: a
    for a in (
        Algorithm("ML-DSA-44", "ML_DSA_44", 2, 17, 1312, 2420),
        Algorithm("ML-DSA-65", "ML_DSA_65", 3, 18, 1952, 3309),
        Algorithm("ML-DSA-87", "ML_DSA_87", 5, 19, 2592, 4627),
    )
}


# ─────────────────────────────── key and digest helpers ───────────────────────────────


def identify_public_key(der: bytes) -> Algorithm:
    """Which ML-DSA parameter set a DER public key belongs to. Never trust a label for this."""
    for alg in ALGORITHMS.values():
        prefix = alg.spki_prefix()
        if len(der) == len(prefix) + alg.public_key_bytes and der.startswith(prefix):
            return alg
    raise AttestationError("public key is not an ML-DSA (FIPS 204) SubjectPublicKeyInfo")


def fingerprint(der: bytes) -> str:
    """SHA-256 of the DER SubjectPublicKeyInfo (same as `openssl pkey -outform DER | sha256sum`)."""
    return hashlib.sha256(der).hexdigest()


_PEM_RE = re.compile(rb"-----BEGIN PUBLIC KEY-----(.+?)-----END PUBLIC KEY-----", re.S)


def pem_to_der(pem: bytes) -> bytes:
    match = _PEM_RE.search(pem)
    if not match:
        raise AttestationError("expected a PEM 'PUBLIC KEY' block")
    try:
        return base64.b64decode(b"".join(match.group(1).split()), validate=True)
    except binascii.Error:
        raise AttestationError("PEM public key is not valid base64") from None


def der_to_pem(der: bytes) -> bytes:
    b64 = base64.b64encode(der)
    body = b"\n".join(b64[i : i + 64] for i in range(0, len(b64), 64))
    return b"-----BEGIN PUBLIC KEY-----\n" + body + b"\n-----END PUBLIC KEY-----\n"


def digests(data: bytes) -> dict[str, str]:
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha3_512": hashlib.sha3_512(data).hexdigest(),
    }


def attestation_paths(subject: Path) -> tuple[Path, Path]:
    """``manifest.json`` -> ``manifest.attestation.json`` + ``manifest.attestation.sig``."""
    return (
        subject.with_name(f"{subject.stem}.attestation.json"),
        subject.with_name(f"{subject.stem}.attestation.sig"),
    )


# ─────────────────────────────── OpenSSL ──────────────────────────────────────────────


class OpenSsl:
    """The OpenSSL >= 3.5 CLI, which implements FIPS 204 natively.

    Private keys stay in files that only OpenSSL reads: key material never passes through
    Python memory, argv or logs.
    """

    def __init__(self, binary: str | None = None, timeout: float = 60.0):
        self.binary = binary or os.environ.get("OPENSSL_BIN", "openssl")
        self.timeout = timeout

    def _run(self, *args: str, check: bool = True) -> subprocess.CompletedProcess[bytes]:
        try:
            proc = subprocess.run(
                [self.binary, *args], capture_output=True, timeout=self.timeout, check=False
            )
        except FileNotFoundError:
            raise AttestationError(f"OpenSSL binary {self.binary!r} not found") from None
        except subprocess.TimeoutExpired:
            raise AttestationError(f"openssl {args[0]} timed out") from None
        if check and proc.returncode != 0:
            lines = proc.stderr.decode(errors="replace").strip().splitlines()
            raise AttestationError(
                f"openssl {args[0]} failed: {lines[0] if lines else proc.returncode}"
            )
        return proc

    @cached_property
    def version(self) -> tuple[int, int] | None:
        try:
            out = self._run("version").stdout.decode(errors="replace")
        except AttestationError:
            return None
        match = re.match(r"OpenSSL (\d+)\.(\d+)", out)
        return (int(match.group(1)), int(match.group(2))) if match else None

    def supports_ml_dsa(self) -> bool:
        return self.version is not None and self.version >= MIN_OPENSSL

    def require_ml_dsa(self) -> None:
        if not self.supports_ml_dsa():
            found = ".".join(map(str, self.version)) if self.version else "not found"
            raise AttestationError(
                f"ML-DSA needs OpenSSL >= 3.5 (found {found}); use the release runner image"
            )

    def generate_key(self, alg: Algorithm, path: Path) -> None:
        self.require_ml_dsa()
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        # Create the file 0600 *before* OpenSSL writes key material into it (fopen keeps the mode).
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        try:
            self._run("genpkey", "-algorithm", alg.name, "-out", str(path))
        except AttestationError:
            path.unlink(missing_ok=True)
            raise

    def public_key_der(self, private_key: Path) -> bytes:
        self.require_ml_dsa()
        return self._run("pkey", "-in", str(private_key), "-pubout", "-outform", "DER").stdout

    def sign(self, private_key: Path, message: bytes) -> bytes:
        self.require_ml_dsa()
        with tempfile.TemporaryDirectory() as tmp:
            msg, sig = Path(tmp) / "msg", Path(tmp) / "sig"
            msg.write_bytes(message)
            self._run(
                "pkeyutl",
                "-sign",
                "-rawin",
                "-inkey",
                str(private_key),
                "-in",
                str(msg),
                "-out",
                str(sig),
            )
            return sig.read_bytes()

    def verify(self, public_key_der: bytes, message: bytes, signature: bytes) -> bool:
        self.require_ml_dsa()
        with tempfile.TemporaryDirectory() as tmp:
            pub, msg, sig = Path(tmp) / "pub.pem", Path(tmp) / "msg", Path(tmp) / "sig"
            pub.write_bytes(der_to_pem(public_key_der))
            msg.write_bytes(message)
            sig.write_bytes(signature)
            proc = self._run(
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                str(pub),
                "-rawin",
                "-in",
                str(msg),
                "-sigfile",
                str(sig),
                check=False,
            )
            return proc.returncode == 0


# ─────────────────────────────── signing backends ─────────────────────────────────────


class AttestationSigner(ABC):
    backend: ClassVar[str]
    #: True when the private key cannot be exported (HSM).
    hardware_backed: ClassVar[bool] = False

    def __init__(self, algorithm: Algorithm):
        self.algorithm = algorithm

    @abstractmethod
    def key_ref(self) -> str:
        """Non-secret identifier recorded in the plan and the statement."""

    @abstractmethod
    def public_key_der(self) -> bytes: ...

    @abstractmethod
    def sign(self, message: bytes) -> bytes: ...


class OpenSslSigner(AttestationSigner):
    """Development backend: a software key, generated on first use and never committed."""

    backend = "openssl"

    def __init__(self, algorithm: Algorithm, key_path: Path, openssl: OpenSsl, generate: bool):
        super().__init__(algorithm)
        self.key_path = key_path
        self.openssl = openssl
        self.generate = generate

    def key_ref(self) -> str:
        return self.key_path.name  # never an absolute path

    def _ensure_key(self) -> None:
        if self.key_path.exists():
            return
        if not self.generate:
            raise AttestationError(f"attestation key {self.key_path.name} does not exist")
        self.openssl.generate_key(self.algorithm, self.key_path)

    def public_key_der(self) -> bytes:
        self._ensure_key()
        return self.openssl.public_key_der(self.key_path)

    def sign(self, message: bytes) -> bytes:
        self._ensure_key()
        return self.openssl.sign(self.key_path, message)


class KmsSigner(AttestationSigner):
    """Production backend: an ML-DSA key generated and kept inside AWS KMS."""

    backend = "kms"
    hardware_backed = True

    def __init__(
        self, algorithm: Algorithm, key_id: str, client_factory: Callable[[], Any] | None = None
    ):
        super().__init__(algorithm)
        self.key_id = key_id
        self._client_factory = client_factory or _default_kms_client
        self._client: Any = None

    def key_ref(self) -> str:
        return self.key_id

    def _call(self, operation: str, fn: Callable[[Any], dict[str, Any]]) -> dict[str, Any]:
        try:
            if self._client is None:
                self._client = self._client_factory()
            return fn(self._client)
        except AttestationError:
            raise
        except Exception as exc:  # botocore raises many types; never echo request details
            code = getattr(exc, "response", {}).get("Error", {}).get("Code", type(exc).__name__)
            raise AttestationError(f"kms:{operation} on {self.key_id} failed: {code}") from None

    def public_key_der(self) -> bytes:
        resp = self._call("GetPublicKey", lambda kms: kms.get_public_key(KeyId=self.key_id))
        if resp.get("KeySpec") != self.algorithm.kms_key_spec:
            raise AttestationError(
                f"KMS key {self.key_id} is {resp.get('KeySpec')}, "
                f"expected {self.algorithm.kms_key_spec}"
            )
        if KMS_SIGNING_ALGORITHM not in resp.get("SigningAlgorithms", []):
            raise AttestationError(
                f"KMS key {self.key_id} cannot sign with {KMS_SIGNING_ALGORITHM}"
            )
        return resp["PublicKey"]

    def sign(self, message: bytes) -> bytes:
        if len(message) > KMS_MAX_RAW_MESSAGE:
            raise AttestationError(f"statement exceeds the {KMS_MAX_RAW_MESSAGE}-byte RAW limit")
        resp = self._call(
            "Sign",
            lambda kms: kms.sign(
                KeyId=self.key_id,
                Message=message,
                MessageType=KMS_MESSAGE_TYPE,
                SigningAlgorithm=KMS_SIGNING_ALGORITHM,
            ),
        )
        return resp["Signature"]


def _default_kms_client() -> Any:
    try:
        import boto3
    except ImportError:
        raise AttestationError(
            "boto3 is required for KMS attestation: pip install 'release-engine[aws]'"
        ) from None
    return boto3.client("kms")


# ─────────────────────────────── statements ───────────────────────────────────────────


def build_statement(
    manifest_bytes: bytes,
    manifest: dict[str, Any],
    *,
    signer: AttestationSigner,
    public_key_der: bytes,
    issued_at: str,
) -> dict[str, Any]:
    rel = manifest["release"]
    return {
        "schema": STATEMENT_SCHEMA,
        "subject": {"name": "manifest.json", "digest": digests(manifest_bytes)},
        "predicate": {
            "release": f"{rel['name']}@{rel['version']}",
            "profile": manifest["profile"],
            "production": manifest["production"],
            "success": manifest["success"],
            "deterministic_address": manifest["deterministic_address"],
            "chain_ids": sorted(d["chain_id"] for d in manifest["deployments"]),
            "runtime_code_sha256": manifest["artifact"].get("runtime_code_sha256"),
            "git_commit": manifest["git"].get("commit"),
        },
        "signature": {
            "algorithm": signer.algorithm.name,
            "standard": STANDARD,
            "nist_security_category": signer.algorithm.nist_category,
            "backend": signer.backend,
            "key": signer.key_ref(),
            "public_key_sha256": fingerprint(public_key_der),
        },
        "issued_at": issued_at,
    }


def canonical_bytes(statement: dict[str, Any]) -> bytes:
    return (json.dumps(statement, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def verify_attestation(
    subject_path: Path, trusted_public_key_der: bytes, openssl: OpenSsl
) -> dict[str, Any]:
    """Verify ``<subject>.attestation.{json,sig}`` against a *pinned* key. Returns the statement."""
    alg = identify_public_key(trusted_public_key_der)
    statement_path, signature_path = attestation_paths(subject_path)
    try:
        message = statement_path.read_bytes()
        signature = signature_path.read_bytes()
        subject = subject_path.read_bytes()
    except FileNotFoundError as exc:
        raise AttestationError(f"missing {Path(exc.filename).name}") from None

    if len(signature) != alg.signature_bytes:
        raise AttestationError(
            f"signature is {len(signature)} bytes; {alg.name} signatures are {alg.signature_bytes}"
        )
    if not openssl.verify(trusted_public_key_der, message, signature):
        raise AttestationError(f"{alg.name} signature is INVALID for the pinned public key")

    # Only now is the statement authentic enough to parse and act on.
    statement = json.loads(message)
    if statement.get("schema") != STATEMENT_SCHEMA:
        raise AttestationError(f"unsupported statement schema {statement.get('schema')!r}")
    sig = statement.get("signature", {})
    if sig.get("algorithm") != alg.name or sig.get("public_key_sha256") != fingerprint(
        trusted_public_key_der
    ):
        raise AttestationError("statement names a different algorithm or key than the pinned one")
    if statement.get("subject", {}).get("digest") != digests(subject):
        raise AttestationError(
            f"{subject_path.name} does not match the attested digests: modified after signing"
        )
    return statement


def summary_line(statement: dict[str, Any]) -> str:
    sig = statement["signature"]
    return (
        f"- **Post-quantum attestation:** {sig['algorithm']} ({sig['standard']}, security category "
        f"{sig['nist_security_category']}) via `{sig['backend']}`, "
        f"key `sha256:{sig['public_key_sha256'][:16]}…`\n"
    )


# ─────────────────────────────── attestor ─────────────────────────────────────────────


@dataclass
class Attestation:
    statement: dict[str, Any]
    paths: dict[str, Path]
    self_verified: bool


class Attestor:
    """Signs release statements and verifies them against the pinned public key."""

    def __init__(
        self,
        signer: AttestationSigner,
        *,
        openssl: OpenSsl,
        pinned_public_key: Path | None,
        clock: Callable[[], str],
    ):
        self.signer = signer
        self.openssl = openssl
        self.pinned_public_key = pinned_public_key
        self._clock = clock

    def describe(self) -> dict[str, Any]:
        """Policy-relevant facts for the release plan (no network, no key access)."""
        alg = self.signer.algorithm
        pinned = self.pinned_public_key
        return {
            "type": self.signer.backend,
            "algorithm": alg.name,
            "standard": STANDARD,
            "nist_security_category": alg.nist_category,
            "key": self.signer.key_ref(),
            "hardware_backed": self.signer.hardware_backed,
            "public_key_pinned": pinned is not None and pinned.is_file(),
        }

    def trusted_public_key(self) -> bytes:
        """The pinned (committed) key, or for the dev backend the local key itself."""
        if self.pinned_public_key is not None:
            try:
                der = pem_to_der(self.pinned_public_key.read_bytes())
            except FileNotFoundError:
                raise AttestationError(
                    f"pinned public key {self.pinned_public_key.name} not found "
                    "(see docs/runbook.md, 'Pin the attestation key')"
                ) from None
        elif isinstance(self.signer, OpenSslSigner):
            der = self.signer.public_key_der()
        else:
            raise AttestationError("no pinned public key configured for this attestation key")
        found = identify_public_key(der)
        if found != self.signer.algorithm:
            raise AttestationError(
                f"pinned key is {found.name}, profile expects {self.signer.algorithm.name}"
            )
        return der

    def attest(
        self, manifest_path: Path, manifest: dict[str, Any], *, latest: Path | None = None
    ) -> Attestation:
        trusted = self.trusted_public_key()
        live = self.signer.public_key_der()
        if live != trusted:
            raise AttestationError(
                f"signing key sha256:{fingerprint(live)[:16]} is not the pinned key "
                f"sha256:{fingerprint(trusted)[:16]}: refusing to attest"
            )
        statement = build_statement(
            manifest_path.read_bytes(),
            manifest,
            signer=self.signer,
            public_key_der=live,
            issued_at=self._clock(),
        )
        message = canonical_bytes(statement)
        if len(message) > KMS_MAX_RAW_MESSAGE:
            raise AttestationError("attestation statement is unexpectedly large")
        signature = self.signer.sign(message)
        if len(signature) != self.signer.algorithm.signature_bytes:
            raise AttestationError(f"signer returned a malformed {len(signature)}-byte signature")

        # Verify-after-sign whenever this host can (catches a misconfigured or faulty signer).
        self_verified = False
        if self.openssl.supports_ml_dsa():
            if not self.openssl.verify(trusted, message, signature):
                raise AttestationError("fresh ML-DSA signature does not verify: not recording it")
            self_verified = True

        statement_path, signature_path = attestation_paths(manifest_path)
        statement_path.write_bytes(message)
        signature_path.write_bytes(signature)
        paths = {"attestation": statement_path, "attestation_signature": signature_path}
        if latest is not None:  # latest.json is a byte-identical copy of the manifest
            for src, dst in zip(
                (statement_path, signature_path), attestation_paths(latest), strict=True
            ):
                shutil.copyfile(src, dst)
        return Attestation(statement, paths, self_verified)

    def verify(self, subject_path: Path) -> dict[str, Any]:
        return verify_attestation(subject_path, self.trusted_public_key(), self.openssl)


def build_attestor(
    cfg: AttestationConfig,
    root: Path,
    *,
    clock: Callable[[], str],
    openssl: OpenSsl | None = None,
    kms_client_factory: Callable[[], Any] | None = None,
    generate_keys: bool = True,
) -> Attestor:
    openssl = openssl or OpenSsl()
    alg = ALGORITHMS[cfg.algorithm]
    signer: AttestationSigner
    if cfg.type == "kms":
        signer = KmsSigner(alg, cfg.key_id or "", kms_client_factory)
    else:
        signer = OpenSslSigner(alg, root / (cfg.key or ""), openssl, generate_keys)
    pinned = root / cfg.public_key if cfg.public_key else None
    return Attestor(signer, openssl=openssl, pinned_public_key=pinned, clock=clock)
