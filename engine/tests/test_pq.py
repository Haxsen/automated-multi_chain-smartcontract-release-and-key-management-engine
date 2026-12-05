"""Post-quantum release attestation (NIST FIPS 204 ML-DSA).

Structural checks run everywhere. Tests marked ``needs_ml_dsa`` use real ML-DSA via
OpenSSL >= 3.5 (the release runner and CI image) and are skipped on older hosts.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import textwrap
from pathlib import Path

import pytest

from release_engine import guardrails
from release_engine.cli import main
from release_engine.config import load_config
from release_engine.engine import ReleaseOptions
from release_engine.errors import AttestationError, ConfigError
from release_engine.pq import (
    ALGORITHMS,
    KMS_MESSAGE_TYPE,
    KMS_SIGNING_ALGORITHM,
    Attestor,
    KmsSigner,
    OpenSsl,
    OpenSslSigner,
    attestation_paths,
    build_attestor,
    der_to_pem,
    digests,
    fingerprint,
    identify_public_key,
    pem_to_der,
    verify_attestation,
)

from .conftest import VAULT

OPENSSL = OpenSsl()
# CI sets REQUIRE_ML_DSA=1 so these tests can never be silently skipped there.
needs_ml_dsa = pytest.mark.skipif(
    not OPENSSL.supports_ml_dsa() and not os.environ.get("REQUIRE_ML_DSA"),
    reason="needs OpenSSL >= 3.5 (native ML-DSA)",
)
ML_DSA_65 = ALGORITHMS["ML-DSA-65"]
NOW = "2026-12-06T12:00:00Z"


def fake_spki(alg=ML_DSA_65, fill: int = 0x42) -> bytes:
    """Structurally valid ML-DSA SubjectPublicKeyInfo (not a usable key)."""
    return alg.spki_prefix() + bytes([fill]) * alg.public_key_bytes


class FakeKms:
    """boto3 KMS client double. With ``backing_key`` it signs for real through OpenSSL."""

    def __init__(self, public_key: bytes, backing_key: Path | None = None, spec="ML_DSA_65"):
        self.public_key, self.backing_key, self.spec = public_key, backing_key, spec
        self.sign_calls: list[dict] = []

    def get_public_key(self, KeyId):  # boto3 casing
        return {
            "KeyId": KeyId,
            "KeySpec": self.spec,
            "KeyUsage": "SIGN_VERIFY",
            "SigningAlgorithms": [KMS_SIGNING_ALGORITHM],
            "PublicKey": self.public_key,
        }

    def sign(self, **kwargs):
        self.sign_calls.append(kwargs)
        if self.backing_key is None:
            raise AssertionError("this fake cannot sign")
        return {"Signature": OPENSSL.sign(self.backing_key, kwargs["Message"])}


class RecordingSigner(OpenSslSigner):
    def __init__(self, der: bytes):
        super().__init__(ML_DSA_65, Path("unused.pem"), OPENSSL, generate=False)
        self.der, self.signed = der, False

    def public_key_der(self) -> bytes:
        return self.der

    def sign(self, message: bytes) -> bytes:
        self.signed = True
        return b"\x00" * ML_DSA_65.signature_bytes


# ─────────────────────────────── structure (no OpenSSL needed) ────────────────────────


@pytest.mark.parametrize(
    ("name", "der_len"), [("ML-DSA-44", 1334), ("ML-DSA-65", 1974), ("ML-DSA-87", 2614)]
)
def test_spki_layout_matches_fips_204_key_sizes(name, der_len):
    alg = ALGORITHMS[name]
    assert len(alg.spki_prefix()) + alg.public_key_bytes == der_len
    assert identify_public_key(fake_spki(alg)) is alg


def test_non_ml_dsa_keys_are_rejected():
    for bogus in (b"", b"\x30\x59" + b"\x00" * 89, fake_spki()[:-1], b"\x00" + fake_spki()[1:]):
        with pytest.raises(AttestationError, match="not an ML-DSA"):
            identify_public_key(bogus)


def test_pem_round_trip_and_fingerprint():
    der = fake_spki()
    pem = der_to_pem(der)
    assert pem.startswith(b"-----BEGIN PUBLIC KEY-----\n")
    assert max(len(line) for line in pem.splitlines()) == 64
    assert pem_to_der(pem) == der
    assert len(fingerprint(der)) == 64
    with pytest.raises(AttestationError):
        pem_to_der(b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")


def test_digests_include_sha3_512():
    d = digests(b"abc")
    assert d["sha256"].startswith("ba7816bf")
    assert len(d["sha3_512"]) == 128


def test_sidecar_names():
    assert [p.name for p in attestation_paths(Path("d/manifest.json"))] == [
        "manifest.attestation.json",
        "manifest.attestation.sig",
    ]
    assert attestation_paths(Path("d/latest.json"))[1].name == "latest.attestation.sig"


def test_kms_signer_pins_algorithm_and_message_type():
    kms = FakeKms(fake_spki())
    signer = KmsSigner(ML_DSA_65, "alias/pq", client_factory=lambda: kms)
    assert signer.public_key_der() == fake_spki()
    with pytest.raises(AttestationError, match="kms:Sign on alias/pq failed"):
        signer.sign(b"statement")
    assert kms.sign_calls == [
        {
            "KeyId": "alias/pq",
            "Message": b"statement",
            "MessageType": KMS_MESSAGE_TYPE,
            "SigningAlgorithm": KMS_SIGNING_ALGORITHM,
        }
    ]
    assert (KMS_MESSAGE_TYPE, KMS_SIGNING_ALGORITHM) == ("RAW", "ML_DSA_SHAKE_256")


def test_kms_key_of_the_wrong_type_is_refused():
    signer = KmsSigner(ML_DSA_65, "alias/pq", client_factory=lambda: FakeKms(b"", spec="ML_DSA_44"))
    with pytest.raises(AttestationError, match="is ML_DSA_44, expected ML_DSA_65"):
        signer.public_key_der()


def test_kms_errors_are_reported_without_request_details():
    class Denied(Exception):
        def __init__(self, msg: str):
            super().__init__(msg)
            self.response = {"Error": {"Code": "AccessDeniedException", "Message": msg}}

    class Client:
        def get_public_key(self, **_):
            raise Denied("User arn:aws:sts::123:assumed-role/x is not authorized")

    signer = KmsSigner(ML_DSA_65, "alias/pq", client_factory=Client)
    with pytest.raises(AttestationError) as err:
        signer.public_key_der()
    assert str(err.value) == "kms:GetPublicKey on alias/pq failed: AccessDeniedException"


def test_signing_key_that_does_not_match_the_pin_is_refused_before_signing(tmp_path):
    pinned = tmp_path / "pinned.pub.pem"
    pinned.write_bytes(der_to_pem(fake_spki(fill=0x01)))
    signer = RecordingSigner(fake_spki(fill=0x02))
    attestor = Attestor(signer, openssl=OPENSSL, pinned_public_key=pinned, clock=lambda: NOW)
    manifest = tmp_path / "manifest.json"
    manifest.write_text("{}")

    with pytest.raises(AttestationError, match="is not the pinned key"):
        attestor.attest(manifest, {})
    assert signer.signed is False


def test_missing_pinned_key_explains_the_fix(tmp_path):
    attestor = Attestor(
        RecordingSigner(fake_spki()),
        openssl=OPENSSL,
        pinned_public_key=tmp_path / "keys" / "testnet-attestation.pub.pem",
        clock=lambda: NOW,
    )
    assert attestor.describe()["public_key_pinned"] is False
    with pytest.raises(AttestationError, match="runbook"):
        attestor.trusted_public_key()


@pytest.mark.parametrize(
    ("table", "error"),
    [
        ('type = "kms"\nkey_id = "alias/pq"', "public_key is required for kms"),
        ('type = "kms"\npublic_key = "k.pub.pem"', "key_id is required"),
        ('type = "openssl"', "key (private key path) is required"),
        ('type = "openssl"\nkey = "k.pem"\nalgorithm = "Dilithium2"', "algorithm must be one of"),
        ('type = "hsm"', "type must be one of"),
        ('type = "openssl"\nkey = "k.pem"\nprivate_key = "x"', "unknown keys"),
    ],
)
def test_invalid_attestation_config_is_rejected(tmp_path, table, error):
    config = tmp_path / "release.toml"
    config.write_text(
        textwrap.dedent(
            """
            [release]
            name = "v"
            version = "1.0.0"
            contract = "src/V.sol:V"
            script = "script/D.s.sol:D"
            salt = "v/1.0.0"
            [chains.l]
            chain_id = 31337
            rpc = "http://127.0.0.1:8545"
            max_gas_price_gwei = 1
            [profiles.p]
            chains = ["l"]
            owner = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
            [profiles.p.signer]
            type = "anvil"
            address = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
            [profiles.p.attestation]
            """
        )
        + table
        + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match=re.escape(error)):
        load_config(config, env={}).load_profile("p", env={})


# ─────────────────────────────── real ML-DSA (OpenSSL >= 3.5) ─────────────────────────


@pytest.fixture
def openssl_attestor(harness):
    attestor = Attestor(
        OpenSslSigner(ML_DSA_65, harness.workspace / ".pq-keys" / "k.pem", OPENSSL, generate=True),
        openssl=OPENSSL,
        pinned_public_key=None,
        clock=lambda: NOW,
    )
    harness.engine.attestor = attestor
    return attestor


@needs_ml_dsa
def test_dev_key_is_generated_private(openssl_attestor):
    key = openssl_attestor.signer.key_path
    der = openssl_attestor.signer.public_key_der()
    assert identify_public_key(der) is ML_DSA_65
    if os.name == "posix":
        assert key.stat().st_mode & 0o777 == 0o600
    assert b"PRIVATE KEY" in key.read_bytes()


@needs_ml_dsa
def test_release_writes_a_verifiable_attestation(harness, openssl_attestor):
    plan = harness.engine.plan()
    assert plan["attestation"]["algorithm"] == "ML-DSA-65"
    assert plan["attestation"]["nist_security_category"] == 3

    _, paths = harness.engine.release(ReleaseOptions())

    statement_path, sig_path = paths["attestation"], paths["attestation_signature"]
    assert statement_path.name == "manifest.attestation.json"
    assert len(sig_path.read_bytes()) == ML_DSA_65.signature_bytes == 3309
    statement = json.loads(statement_path.read_bytes())
    assert statement["subject"]["digest"] == digests(paths["manifest"].read_bytes())
    assert statement["predicate"]["deterministic_address"] == VAULT
    assert statement["predicate"]["chain_ids"] == [421614, 11155111]
    assert statement["signature"]["standard"] == "NIST FIPS 204"
    assert "Post-quantum attestation:** ML-DSA-65" in paths["summary"].read_text(encoding="utf-8")
    assert "post-quantum attestation: ML-DSA-65" in harness.stream.getvalue()

    trusted = openssl_attestor.trusted_public_key()
    assert verify_attestation(paths["manifest"], trusted, OPENSSL) == statement
    # latest.json (the audit baseline) carries the same attestation.
    latest = harness.workspace / "deployments" / "test" / "latest.json"
    assert verify_attestation(latest, trusted, OPENSSL)["issued_at"] == NOW

    # The file on disk IS the signed message: stock OpenSSL verifies it without this engine.
    pub = harness.workspace / "pub.pem"
    pub.write_bytes(der_to_pem(trusted))
    stock = subprocess.run(
        [OPENSSL.binary, "pkeyutl", "-verify", "-pubin", "-inkey", str(pub), "-rawin",
         "-in", str(statement_path), "-sigfile", str(sig_path)],
        capture_output=True, check=False,
    )  # fmt: skip
    assert stock.returncode == 0, stock.stderr


@needs_ml_dsa
def test_tampering_is_detected(harness, openssl_attestor):
    _, paths = harness.engine.release(ReleaseOptions())
    trusted = openssl_attestor.trusted_public_key()
    manifest = paths["manifest"]
    statement = paths["attestation"]

    original = manifest.read_bytes()
    manifest.write_bytes(original.replace(b'"success": true', b'"success": false'))
    with pytest.raises(AttestationError, match="modified after signing"):
        verify_attestation(manifest, trusted, OPENSSL)
    manifest.write_bytes(original)

    signed = statement.read_bytes()
    statement.write_bytes(signed.replace(b'"profile": "test"', b'"profile": "prod"'))
    with pytest.raises(AttestationError, match="INVALID"):
        verify_attestation(manifest, trusted, OPENSSL)
    statement.write_bytes(signed)

    other = Attestor(
        OpenSslSigner(ML_DSA_65, harness.workspace / "other.pem", OPENSSL, generate=True),
        openssl=OPENSSL,
        pinned_public_key=None,
        clock=lambda: NOW,
    )
    with pytest.raises(AttestationError, match="INVALID"):
        verify_attestation(manifest, other.trusted_public_key(), OPENSSL)

    paths["attestation_signature"].write_bytes(b"\x00" * 10)
    with pytest.raises(AttestationError, match="3309"):
        verify_attestation(manifest, trusted, OPENSSL)


@needs_ml_dsa
def test_dry_run_is_not_attested(harness, openssl_attestor):
    _, paths = harness.engine.release(ReleaseOptions(dry_run=True))
    assert "attestation" not in paths
    assert not list(paths["manifest"].parent.glob("*.attestation.*"))


@needs_ml_dsa
def test_audit_refuses_a_forged_baseline(harness, openssl_attestor):
    harness.engine.release(ReleaseOptions())
    report = harness.engine.audit()
    assert report["ok"] is True
    assert report["baseline_attestation"]["verified"] is True

    # An attacker hides an ownership takeover by rewriting the recorded owner...
    attacker = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"
    latest = harness.workspace / "deployments" / "test" / "latest.json"
    forged = json.loads(latest.read_text())
    forged["owner"] = attacker
    latest.write_text(json.dumps(forged, indent=2) + "\n")
    harness.alpha.owner = harness.beta.owner = attacker

    report = harness.engine.audit()
    # ...so every owner check passes, but the forged baseline is caught.
    assert all(not c["issues"] for c in report["checks"])
    assert report["ok"] is False
    assert "modified after signing" in report["baseline_attestation"]["issue"]


@needs_ml_dsa
def test_kms_backend_end_to_end_with_pinned_key(tmp_path, harness):
    """KMS wire format (RAW + ML_DSA_SHAKE_256) against real ML-DSA, verified by OpenSSL."""
    backing = tmp_path / "kms-held.pem"
    OPENSSL.generate_key(ML_DSA_65, backing)
    der = OPENSSL.public_key_der(backing)
    pinned = harness.workspace / "keys" / "test-attestation.pub.pem"
    pinned.parent.mkdir()
    pinned.write_bytes(der_to_pem(der))
    kms = FakeKms(der, backing_key=backing)
    attestor = Attestor(
        KmsSigner(ML_DSA_65, "alias/test-pq", client_factory=lambda: kms),
        openssl=OPENSSL,
        pinned_public_key=pinned,
        clock=lambda: NOW,
    )
    harness.engine.attestor = attestor
    described = harness.engine.plan()["attestation"]
    assert described["type"] == "kms" and described["hardware_backed"] is True
    assert described["public_key_pinned"] is True
    assert guardrails._production_attestation(described) == []

    _, paths = harness.engine.release(ReleaseOptions())

    assert len(kms.sign_calls) == 1
    assert kms.sign_calls[0]["Message"] == paths["attestation"].read_bytes()
    statement = verify_attestation(paths["manifest"], pem_to_der(pinned.read_bytes()), OPENSSL)
    assert statement["signature"]["key"] == "alias/test-pq"
    assert statement["signature"]["public_key_sha256"] == fingerprint(der)


@needs_ml_dsa
def test_build_attestor_resolves_paths_relative_to_the_config(tmp_path):
    cfg = load_config(Path(__file__).resolve().parents[2] / "release.toml", env={})
    att = cfg.load_profile("local", env={}).attestation
    attestor = build_attestor(att, tmp_path, clock=lambda: NOW)
    assert attestor.signer.key_path == tmp_path / ".pq-keys" / "local-ml-dsa-65.pem"
    assert attestor.describe()["type"] == "openssl"


@needs_ml_dsa
def test_cli_verify_attestation(harness, openssl_attestor, capsys):
    _, paths = harness.engine.release(ReleaseOptions())
    pub = harness.workspace / "trusted.pub.pem"
    pub.write_bytes(der_to_pem(openssl_attestor.trusted_public_key()))
    args = ["--config", str(harness.workspace / "release.toml"), "verify-attestation"]
    args += ["--manifest", str(paths["manifest"]), "--public-key", str(pub)]

    assert main(args) == 0
    assert "ML-DSA-65 attestation verified" in capsys.readouterr().out

    paths["manifest"].write_text("{}")
    assert main(args) == 1


def test_cli_verify_attestation_needs_a_trust_anchor(harness):
    args = ["--config", str(harness.workspace / "release.toml"), "verify-attestation"]
    assert main([*args, "--manifest", "m.json"]) == 2
    assert main([*args, "--profile", "test"]) == 2  # the test profile has no attestation
