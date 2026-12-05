# Pinned attestation public keys

`<profile>-attestation.pub.pem` is the **public** half of each environment's ML-DSA-65
(NIST FIPS 204) key in AWS KMS. Release records are signed with that key, and everyone
(the engine, the drift audit, CI and auditors) verifies them against the copy committed
here, so verification needs no AWS access and no trust in the signer.

- Add or rotate a key through a reviewed pull request ([runbook §1](../docs/runbook.md)).
  The engine refuses to attest when the KMS key does not match the pinned file.
- Only `*.pub.pem` files are tracked here. Every other `*.pem` is gitignored.

```bash
openssl pkey -pubin -in keys/testnet-attestation.pub.pem -noout -text | head -1   # ML-DSA-65 Public-Key:
openssl pkey -pubin -in keys/testnet-attestation.pub.pem -outform DER | sha256sum  # fingerprint
```
