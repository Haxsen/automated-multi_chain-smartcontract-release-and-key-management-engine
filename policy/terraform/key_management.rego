# METADATA
# title: Key-management infrastructure guardrails
# description: >-
#   Evaluated by conftest against the Terraform HCL (no AWS credentials or plan needed):
#   conftest test --parser hcl2 --policy policy/terraform --namespace terraform infra/terraform/*.tf
package terraform

# ─────────────────────────────── helpers ────────────────────────────────────

resources(type) := [[name, r] |
	some name
	some r in input.resource[type][name]
]

policy_statements := [[name, stmt] |
	some name
	some doc in input.data.aws_iam_policy_document[name]
	some stmt in doc.statement
]

is_allow(stmt) if object.get(stmt, "effect", "Allow") == "Allow"

wildcard_action(action) if action == "*"

wildcard_action(action) if endswith(action, ":*")

has_condition(stmt, variable, value) if {
	some c in stmt.condition
	c.variable == variable
	value in c.values
}

condition_values(stmt, variable) := {v |
	some c in stmt.condition
	c.variable == variable
	some v in c.values
}

allows_sign(stmt) if {
	is_allow(stmt)
	"kms:Sign" in stmt.actions
}

# ─────────────────────────────── KMS ────────────────────────────────────────

# Two kinds of signing key exist, nothing else:
#   ECC_SECG_P256K1   EVM deployer (secp256k1, the only curve Ethereum accepts)
#   ML_DSA_65 / _87   post-quantum release attestation (NIST FIPS 204, category >= 3;
#                     ML_DSA_44 is category 2 - too weak for long-lived records)
approved_signing_key_specs := {"ECC_SECG_P256K1", "ML_DSA_65", "ML_DSA_87"}

# Every signing algorithm must come with its one correct message type.
#   ECDSA_SHA_256     -> DIGEST  Ethereum signs keccak256 digests; KMS must never hash
#   ML_DSA_SHAKE_256  -> RAW     pure ML-DSA over the statement itself
sign_message_type := {"ECDSA_SHA_256": "DIGEST", "ML_DSA_SHAKE_256": "RAW"}

deny contains msg if {
	some [name, key] in resources("aws_kms_key")
	key.key_usage == "SIGN_VERIFY"
	not key.customer_master_key_spec in approved_signing_key_specs
	msg := sprintf("aws_kms_key.%s: signing keys must be ECC_SECG_P256K1 (EVM secp256k1) or ML_DSA_65/87 (post-quantum), not %v", [name, key.customer_master_key_spec])
}

deny contains msg if {
	some [name, key] in resources("aws_kms_key")
	key.key_usage == "SIGN_VERIFY"
	key.multi_region == true
	msg := sprintf("aws_kms_key.%s: signing keys must not be multi-region (replicated key material)", [name])
}

deny contains msg if {
	some [name, key] in resources("aws_kms_key")
	not key.policy
	msg := sprintf("aws_kms_key.%s: an explicit key policy is required (no default 'root has kms:*')", [name])
}

deny contains msg if {
	some [name, key] in resources("aws_kms_key")
	object.get(key, "key_usage", "ENCRYPT_DECRYPT") == "ENCRYPT_DECRYPT"
	not key.enable_key_rotation == true
	msg := sprintf("aws_kms_key.%s: symmetric keys must enable automatic rotation", [name])
}

deny contains msg if {
	some [name, key] in resources("aws_kms_key")
	is_number(key.deletion_window_in_days)
	key.deletion_window_in_days < 14
	msg := sprintf("aws_kms_key.%s: deletion window must be >= 14 days", [name])
}

# Any statement that allows kms:Sign must pin an approved algorithm and its message type.
deny contains msg if {
	some [name, stmt] in policy_statements
	allows_sign(stmt)
	count(condition_values(stmt, "kms:SigningAlgorithm")) == 0
	msg := sprintf("aws_iam_policy_document.%s (%s): kms:Sign must pin kms:SigningAlgorithm", [name, stmt.sid])
}

deny contains msg if {
	some [name, stmt] in policy_statements
	allows_sign(stmt)
	some algorithm in condition_values(stmt, "kms:SigningAlgorithm")
	not sign_message_type[algorithm]
	msg := sprintf("aws_iam_policy_document.%s (%s): signing algorithm %s is not approved", [name, stmt.sid, algorithm])
}

# One algorithm per statement, with exactly its message type (so a statement can never
# allow e.g. ECDSA over RAW messages by mixing algorithms).
deny contains msg if {
	some [name, stmt] in policy_statements
	allows_sign(stmt)
	some algorithm in condition_values(stmt, "kms:SigningAlgorithm")
	expected := sign_message_type[algorithm]
	condition_values(stmt, "kms:MessageType") != {expected}
	msg := sprintf("aws_iam_policy_document.%s (%s): kms:Sign with %s must require kms:MessageType = %s", [name, stmt.sid, algorithm, expected])
}

# ─────────────────────────────── IAM ────────────────────────────────────────

deny contains msg if {
	some [name, stmt] in policy_statements
	is_allow(stmt)
	some action in stmt.actions
	wildcard_action(action)
	msg := sprintf("aws_iam_policy_document.%s (%s): wildcard action %q is not allowed", [name, stmt.sid, action])
}

deny contains msg if {
	some [name, stmt] in policy_statements
	"sts:AssumeRoleWithWebIdentity" in stmt.actions
	not exact_subject(stmt)
	msg := sprintf("aws_iam_policy_document.%s: OIDC trust must pin 'sub' with StringEquals and no wildcards", [name])
}

deny contains msg if {
	some [name, stmt] in policy_statements
	"sts:AssumeRoleWithWebIdentity" in stmt.actions
	not has_condition(stmt, "${local.github_oidc}:aud", "sts.amazonaws.com")
	not has_condition(stmt, "token.actions.githubusercontent.com:aud", "sts.amazonaws.com")
	msg := sprintf("aws_iam_policy_document.%s: OIDC trust must require aud = sts.amazonaws.com", [name])
}

exact_subject(stmt) if {
	some c in stmt.condition
	endswith(c.variable, ":sub")
	c.test == "StringEquals"
	every value in c.values {
		not contains(value, "*")
	}
}

deny contains msg if {
	some [name, role] in resources("aws_iam_role")
	is_number(role.max_session_duration)
	role.max_session_duration > 3600
	msg := sprintf("aws_iam_role.%s: release sessions must not exceed 1 hour", [name])
}

# ─────────────────────────────── Secrets ────────────────────────────────────

deny contains msg if {
	some [name, _] in resources("aws_secretsmanager_secret_version")
	msg := sprintf("aws_secretsmanager_secret_version.%s: secret values must be set out-of-band, never in Terraform (they would be stored in state)", [name])
}

deny contains msg if {
	some [name, secret] in resources("aws_secretsmanager_secret")
	not secret.kms_key_id
	msg := sprintf("aws_secretsmanager_secret.%s: must be encrypted with a customer-managed KMS key", [name])
}

deny contains msg if {
	some [name, secret] in resources("aws_secretsmanager_secret")
	is_number(secret.recovery_window_in_days)
	secret.recovery_window_in_days < 7
	msg := sprintf("aws_secretsmanager_secret.%s: recovery window must be >= 7 days", [name])
}

# ─────────────────────────────── S3 ledger ──────────────────────────────────

deny contains msg if {
	some [name, bucket] in resources("aws_s3_bucket")
	bucket.force_destroy == true
	msg := sprintf("aws_s3_bucket.%s: force_destroy would allow deleting audit records", [name])
}

deny contains msg if {
	some [name, bucket] in resources("aws_s3_bucket")
	contains(bucket.bucket, "ledger")
	not bucket.object_lock_enabled == true
	msg := sprintf("aws_s3_bucket.%s: the deployment ledger must have Object Lock (WORM) enabled", [name])
}
