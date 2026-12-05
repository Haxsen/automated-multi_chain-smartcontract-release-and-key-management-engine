# ─────────────────────────────────────────────────────────────────────────────
# Post-quantum attestation keys: ML-DSA-65 (NIST FIPS 204, security category 3), generated
# and kept inside AWS KMS. They sign each release's records (manifest digests + release
# facts) so the record stays unforgeable even after ECDSA/secp256k1 falls to a quantum
# computer ("harvest now, forge later").
#
# Kept separate from the deployer key on purpose: different algorithm, different purpose,
# and a compromise or rotation of one never affects the other. The public half is pinned
# in the repo (keys/<env>-attestation.pub.pem), so verification never needs AWS.
# ─────────────────────────────────────────────────────────────────────────────

data "aws_iam_policy_document" "attestation_key" {
  #checkov:skip=CKV_AWS_111:Key policy - "*" resource means "this key" and is mandatory in KMS key policies
  #checkov:skip=CKV_AWS_109:Key policy - admins need PutKeyPolicy; tampering is alerted on (monitoring.tf)
  #checkov:skip=CKV_AWS_356:Key policy - "*" resource means "this key" and is mandatory in KMS key policies
  for_each = var.environments

  statement {
    sid    = "KeyAdministrationWithoutUsage"
    effect = "Allow"
    actions = [
      "kms:CancelKeyDeletion",
      "kms:CreateAlias",
      "kms:DeleteAlias",
      "kms:DescribeKey",
      "kms:DisableKey",
      "kms:EnableKey",
      "kms:GetKeyPolicy",
      "kms:GetKeyRotationStatus",
      "kms:GetPublicKey",
      "kms:ListResourceTags",
      "kms:PutKeyPolicy",
      "kms:ScheduleKeyDeletion",
      "kms:TagResource",
      "kms:UntagResource",
      "kms:UpdateAlias",
      "kms:UpdateKeyDescription",
    ]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = local.key_admin_arns
    }
  }

  statement {
    sid       = "ReleaseRoleSignsAttestations"
    effect    = "Allow"
    actions   = ["kms:Sign"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = [aws_iam_role.release[each.key].arn]
    }

    # Pure ML-DSA over the (<= 4 KiB) statement itself; KMS hashes it internally.
    condition {
      test     = "StringEquals"
      variable = "kms:SigningAlgorithm"
      values   = ["ML_DSA_SHAKE_256"]
    }

    condition {
      test     = "StringEquals"
      variable = "kms:MessageType"
      values   = ["RAW"]
    }
  }

  statement {
    sid       = "ReleaseRoleReadsPublicKey"
    effect    = "Allow"
    actions   = ["kms:GetPublicKey", "kms:DescribeKey"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = [aws_iam_role.release[each.key].arn]
    }
  }

  statement {
    sid       = "NobodyElseMaySignOrGrant"
    effect    = "Deny"
    actions   = ["kms:Sign", "kms:CreateGrant"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = ["*"]
    }

    condition {
      test     = "ArnNotEquals"
      variable = "aws:PrincipalArn"
      values   = [aws_iam_role.release[each.key].arn]
    }
  }
}

resource "aws_kms_key" "attestation" {
  for_each = var.environments

  description              = "Release attestation key (${each.key}): ML-DSA-65 (FIPS 204), sign-only, non-exportable"
  customer_master_key_spec = "ML_DSA_65"
  key_usage                = "SIGN_VERIFY"
  deletion_window_in_days  = each.value.deletion_window_days
  multi_region             = false
  policy                   = data.aws_iam_policy_document.attestation_key[each.key].json

  tags = {
    Environment = each.key
    Purpose     = "pq-release-attestation"
  }
}

resource "aws_kms_alias" "attestation" {
  for_each = var.environments

  name          = "alias/${var.name_prefix}-${each.key}-pq-attestation"
  target_key_id = aws_kms_key.attestation[each.key].key_id
}
