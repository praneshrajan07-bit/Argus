variable "project_id" {
  type        = string
  description = "Google Cloud Project ID hosting the ARGUS Frontier stack."
}

variable "billing_account_id" {
  type        = string
  description = "Google Cloud Billing Account ID (e.g. 01F878-D280DC-85F277) for hard budget guardrails."
}

variable "region" {
  type        = string
  default     = "us-central1"
  description = "Primary GCP region (us-central1 recommended for Tier-1 Always Free grants + Vertex AI + Cloud KMS PQC)."
}

variable "deployment_profile" {
  type        = string
  default     = "gcp-frontier-300usd"
  description = "FinOps profile: gcp-frontier-300usd (default <=$275 enterprise stack) or gcp-always-free ($0.00/mo minimal stack)."

  validation {
    condition     = contains(["gcp-frontier-300usd", "gcp-always-free"], var.deployment_profile)
    error_message = "deployment_profile must be 'gcp-frontier-300usd' or 'gcp-always-free'."
  }
}

variable "budget_amount_usd" {
  type        = number
  default     = 275
  description = "Hard monthly Cloud Billing budget ceiling in USD (must be <= 300 for $300 GCP Free Trial protection)."

  validation {
    condition     = var.budget_amount_usd >= 1 && var.budget_amount_usd <= 300
    error_message = "budget_amount_usd must be between 1 and 300 USD."
  }
}

variable "budget_currency_code" {
  type        = string
  default     = "INR"
  description = "Billing account currency code (e.g. INR or USD) for google_billing_budget."
}

variable "budget_currency_multiplier" {
  type        = number
  default     = 85
  description = "Currency conversion multiplier (1 for USD billing accounts; ~85 for INR so $275 USD = 23375 INR)."

  validation {
    condition     = var.budget_currency_multiplier >= 1 && var.budget_currency_multiplier <= 200
    error_message = "budget_currency_multiplier must be between 1 and 200."
  }
}

variable "name_prefix" {
  type        = string
  default     = "argus-verify"
  description = "Lowercase alphanumeric/hyphen prefix for GCP resources."
}

variable "container_image" {
  type        = string
  default     = "ghcr.io/praneshrajan07-bit/argus-verify:latest"
  description = "Immutable @sha256-pinned Artifact Registry or GHCR container image reference."
}

variable "github_repo" {
  type        = string
  default     = "praneshrajan07-bit/Argus"
  description = "Authoritative GitHub repository (owner/repo) allowed to impersonate deployer SA via WIF OIDC."
}

variable "github_environment" {
  type        = string
  default     = "production"
  description = "Authoritative protected GitHub Actions environment pinned in WIF OIDC attribute_condition."
}

variable "alert_emails" {
  type        = list(string)
  default     = []
  description = "Email addresses for Cloud Monitoring 3-symptom alerts and Cloud Billing budget thresholds."
}

variable "enable_warm_instance" {
  type        = bool
  default     = false
  description = "Keep 1 warm Cloud Run instance (false = scale-to-zero inside Always Free tier)."
}

variable "enable_vertex_ai" {
  type        = bool
  default     = true
  description = "Enable serverless pay-per-token Vertex AI Gemini proposer in gcp-frontier-300usd."
}

variable "vertex_location" {
  type        = string
  default     = "global"
  description = "Vertex AI endpoint location ('global' recommended for Gemini 3 Flash/Pro availability)."
}

variable "vertex_gemini_model" {
  type        = string
  default     = "gemini-3-flash-preview"
  description = "Vertex AI Gemini model ID for Surgical Dual-Plane CaMeL investigations."
}

variable "enable_kms_pqc" {
  type        = bool
  default     = true
  description = "Provision native Google Cloud KMS EC_SIGN_ED25519 + NIST FIPS 204 PQ_SIGN_ML_DSA_65_EXTERNAL_MU keys."
}

variable "enable_firestore" {
  type        = bool
  default     = true
  description = "Provision Firestore Native Mode Always Free database (1 GiB, 50k R / 20k W/day = $0/mo)."
}

variable "enable_firebase_hosting" {
  type        = bool
  default     = true
  description = "Enable Firebase Hosting global zero-CDN edge site for the offline browser report checker and Glass Inspector."
}

variable "lock_worm_retention_policy" {
  type        = bool
  default     = false
  description = "Irreversibly lock the 5-year (1825-day) BSA WORM retention policy on argus-worm-bundles (false by default until production lock-in)."
}

variable "enable_public_invoker" {
  type        = bool
  default     = true
  description = "Allow public HTTPS access to Cloud Run (/health, /workbench, /inspector/* protected by ARGUS_PUBLIC_READONLY_SHOWCASE=1)."
}

variable "deploy_cloud_run" {
  type        = bool
  default     = true
  description = "Manage the Cloud Run v2 sidecar service resource."
}

variable "create_budget" {
  type        = bool
  default     = true
  description = "Provision the Cloud Billing budget alert guard on billing_account_id."
}

variable "mount_vault_kek_secret" {
  type        = bool
  default     = false
  description = "Mount Secret Manager argus-vault-kek-hex latest version as ARGUS_VAULT_KEK_HEX (enable after populating secret version out-of-band)."
}

variable "allowed_hosts" {
  type        = string
  default     = ""
  description = "Optional comma-separated explicit Host allowlist for DNS-rebinding defense."
}
