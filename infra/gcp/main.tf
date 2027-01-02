# =============================================================================
# argus-verify — $300 Google Cloud Frontier-to-Transcendence IaC (ADR-029)
#
# Audited on every commit by `scripts/verify_deployment.py --audit-iac`:
#   1. Zero runaway hourly services (GKE, Filestore, Cloud SQL, Spanner, AlloyDB,
#      Memorystore Redis/Memcached, Cloud NAT, VPC Connectors, Cloud KMS HSM,
#      Vertex AI Dedicated GPU Endpoints / Provisioned Throughput).
#   2. Least-privilege Workload Identity Federation (GitHub Actions OIDC pinned
#      strictly to repo + release-and-deploy.yml + environment:production).
#   3. Native Cloud KMS Split-Custody Post-Quantum Hybrid Signer:
#      EC_SIGN_ED25519 + NIST FIPS 204 PQ_SIGN_ML_DSA_65_EXTERNAL_MU (SOFTWARE,
#      ~$0.06/key/mo; zero private keys in process RAM).
#   4. Cloud Run v2 Consumption (1 vCPU / 2 GiB, min=0..1, max=5, cpu_idle=true,
#      concurrency=25) with progressive 0% dark-shadow -> 10% canary -> 100% CD
#      and <2s zero-GHCR traffic-flip rollback.
#   5. Artifact Registry regional Docker mirror (0.5 GB Always Free + mandatory
#      5-digest cleanup policy) preserving single-build @sha256 continuity.
#   6. Private Cloud Storage 5-Year BSA WORM Vault (1825-day retention policy,
#      uniform_bucket_level_access, public_access_prevention=enforced) + C2SP
#      static tlog-tiles bucket + Firestore Native Always Free (1 GiB).
#   7. Secret Manager (first 6 versions Always Free) for out-of-band 256-bit
#      ARGUS_VAULT_KEK_HEX (EXTERNAL_ENV_KEK_ZERO_DISK_KEY DR portability).
#   8. Keyless Vertex AI Gemini 3 Flash/Pro via attached Service Account +
#      ARGUS_MAX_DAILY_LLM_SPEND_USD=5.00 fuse (SG-06 / SG-07).
#   9. Firebase Hosting global edge (10 GB Free Tier) + Cloud Logging 30-day
#      retention (50 GiB/mo free grant) + 3 Cloud Monitoring symptom alerts +
#      hard Cloud Billing Budget guard <= $300 USD (default $275 USD / INR).
# =============================================================================

locals {
  is_frontier             = var.deployment_profile == "gcp-frontier-300usd"
  effective_budget_usd    = local.is_frontier ? var.budget_amount_usd : 1
  effective_budget_amount = local.effective_budget_usd * var.budget_currency_multiplier
  suffix                  = random_id.suffix.hex
  service_name            = "${var.name_prefix}-api"
  worm_bucket_name        = "${var.name_prefix}-worm-bundles-${local.suffix}"
  tiles_bucket_name       = "${var.name_prefix}-c2sp-tiles-${local.suffix}"
  ar_repo_id              = "${var.name_prefix}-oci"
  kms_ring_name           = "${var.name_prefix}-sovereign-ring"
  warm_replica            = local.is_frontier && var.enable_warm_instance

  required_apis = toset([
    "run.googleapis.com",
    "artifactregistry.googleapis.com",
    "cloudkms.googleapis.com",
    "secretmanager.googleapis.com",
    "storage.googleapis.com",
    "firestore.googleapis.com",
    "aiplatform.googleapis.com",
    "logging.googleapis.com",
    "monitoring.googleapis.com",
    "billingbudgets.googleapis.com",
    "iam.googleapis.com",
    "iamcredentials.googleapis.com",
    "sts.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "firebase.googleapis.com",
    "firebasehosting.googleapis.com",
  ])

  kms_ed25519_uri         = (local.is_frontier && var.enable_kms_pqc) ? "gcpkms://${google_kms_crypto_key.compiler_ed25519[0].id}/cryptoKeyVersions/1?key_spec=ED25519" : ""
  kms_mldsa65_uri         = (local.is_frontier && var.enable_kms_pqc) ? "gcpkms://${google_kms_crypto_key.compiler_mldsa65[0].id}/cryptoKeyVersions/1?key_spec=ML_DSA_65" : ""
  kms_split_uri           = (local.is_frontier && var.enable_kms_pqc) ? "split://?ed25519=${urlencode(local.kms_ed25519_uri)}&mldsa65=${urlencode(local.kms_mldsa65_uri)}" : ""
  deterministic_run_host  = "${local.service_name}-${data.google_project.current.number}.${var.region}.run.app"
  effective_allowed_hosts = join(",", compact(distinct(concat([local.deterministic_run_host], [for h in split(",", var.allowed_hosts) : trimspace(h)]))))
}

data "google_project" "current" {
  project_id = var.project_id
}

resource "random_id" "suffix" {
  byte_length = 3
}

# 1. Required GCP Service APIs
resource "google_project_service" "apis" {
  for_each                   = local.required_apis
  project                    = var.project_id
  service                    = each.value
  disable_dependent_services = false
  disable_on_destroy         = false
}

# 2. Least-Privilege Service Accounts (Strict Separation: Runtime vs CD Deployer)
resource "google_service_account" "runtime" {
  account_id   = "argus-sidecar-runtime"
  display_name = "ARGUS Cloud Run Runtime Service Account (Least-Privilege)"
  project      = var.project_id
  depends_on   = [google_project_service.apis]
}

resource "google_service_account" "deployer" {
  account_id   = "argus-cd-deployer"
  display_name = "ARGUS GitHub Actions OIDC CD Deployer (Least-Privilege)"
  project      = var.project_id
  depends_on   = [google_project_service.apis]
}

resource "google_project_iam_member" "runtime_logging" {
  project = var.project_id
  role    = "roles/logging.logWriter"
  member  = "serviceAccount:${google_service_account.runtime.email}"
}

resource "google_project_iam_member" "runtime_monitoring" {
  project = var.project_id
  role    = "roles/monitoring.metricWriter"
  member  = "serviceAccount:${google_service_account.runtime.email}"
}

resource "google_project_iam_member" "runtime_vertex_ai" {
  count   = local.is_frontier && var.enable_vertex_ai ? 1 : 0
  project = var.project_id
  role    = "roles/aiplatform.user"
  member  = "serviceAccount:${google_service_account.runtime.email}"
}

resource "google_project_iam_member" "runtime_firestore" {
  count   = local.is_frontier && var.enable_firestore ? 1 : 0
  project = var.project_id
  role    = "roles/datastore.user"
  member  = "serviceAccount:${google_service_account.runtime.email}"
}

resource "google_project_iam_member" "deployer_run" {
  project = var.project_id
  role    = "roles/run.developer"
  member  = "serviceAccount:${google_service_account.deployer.email}"
}

resource "google_project_iam_member" "deployer_ar" {
  project = var.project_id
  role    = "roles/artifactregistry.writer"
  member  = "serviceAccount:${google_service_account.deployer.email}"
}

resource "google_project_iam_member" "deployer_firebase" {
  count   = var.enable_firebase_hosting ? 1 : 0
  project = var.project_id
  role    = "roles/firebasehosting.admin"
  member  = "serviceAccount:${google_service_account.deployer.email}"
}

resource "google_service_account_iam_member" "deployer_act_as_runtime" {
  service_account_id = google_service_account.runtime.name
  role               = "roles/iam.serviceAccountUser"
  member             = "serviceAccount:${google_service_account.deployer.email}"
}

# 3. Keyless GitHub Actions Workload Identity Federation (Repo + Workflow + production Env)
resource "google_iam_workload_identity_pool" "github" {
  project                   = var.project_id
  workload_identity_pool_id = "github-actions-pool"
  display_name              = "GitHub Actions OIDC Pool"
  description               = "Secretless OIDC federation strictly scoped to ARGUS production releases"
  depends_on                = [google_project_service.apis]
}

resource "google_iam_workload_identity_pool_provider" "github_oidc" {
  project                            = var.project_id
  workload_identity_pool_id          = google_iam_workload_identity_pool.github.workload_identity_pool_id
  workload_identity_pool_provider_id = "github-oidc"
  display_name                       = "GitHub Actions OIDC Provider"

  attribute_mapping = {
    "google.subject"             = "assertion.sub"
    "attribute.actor"            = "assertion.actor"
    "attribute.repository"       = "assertion.repository"
    "attribute.environment"      = "assertion.environment"
    "attribute.job_workflow_ref" = "assertion.job_workflow_ref"
  }

  attribute_condition = "assertion.repository == '${var.github_repo}' && assertion.environment == '${var.github_environment}' && assertion.job_workflow_ref.startsWith('${var.github_repo}/.github/workflows/release-and-deploy.yml@')"

  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }
}

resource "google_service_account_iam_member" "wif_deployer_binding" {
  service_account_id = google_service_account.deployer.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/attribute.repository/${var.github_repo}"
}

# 4. Artifact Registry Regional Docker Mirror (0.5 GB Always Free + Mandatory 5-Version Cleanup)
resource "google_artifact_registry_repository" "oci" {
  project       = var.project_id
  location      = var.region
  repository_id = local.ar_repo_id
  description   = "Regional @sha256 mirror of loopback-verified argus-verify OCI images"
  format        = "DOCKER"
  depends_on    = [google_project_service.apis]

  cleanup_policy_dry_run = false

  cleanup_policies {
    id     = "keep-latest-5-versions"
    action = "KEEP"
    most_recent_versions {
      keep_count = 5
    }
  }

  cleanup_policies {
    id     = "delete-older-untagged"
    action = "DELETE"
    condition {
      tag_state  = "UNTAGGED"
      older_than = "86400s"
    }
  }
}

# 5. Google Cloud KMS Sovereign Post-Quantum Split-Custody Keys (Ed25519 + NIST FIPS 204 ML-DSA-65)
resource "google_kms_key_ring" "sovereign" {
  count      = local.is_frontier && var.enable_kms_pqc ? 1 : 0
  project    = var.project_id
  name       = local.kms_ring_name
  location   = var.region
  depends_on = [google_project_service.apis]
}

resource "google_kms_crypto_key" "compiler_ed25519" {
  count    = local.is_frontier && var.enable_kms_pqc ? 1 : 0
  name     = "argus-compiler-ed25519"
  key_ring = google_kms_key_ring.sovereign[0].id
  purpose  = "ASYMMETRIC_SIGN"

  version_template {
    algorithm        = "EC_SIGN_ED25519"
    protection_level = "SOFTWARE"
  }

  lifecycle {
    prevent_destroy = true
  }
}

resource "google_kms_crypto_key" "compiler_mldsa65" {
  count    = local.is_frontier && var.enable_kms_pqc ? 1 : 0
  name     = "argus-compiler-mldsa65"
  key_ring = google_kms_key_ring.sovereign[0].id
  purpose  = "ASYMMETRIC_SIGN"

  version_template {
    algorithm        = "PQ_SIGN_ML_DSA_65_EXTERNAL_MU"
    protection_level = "SOFTWARE"
  }

  lifecycle {
    prevent_destroy = true
  }
}

resource "google_kms_crypto_key_iam_member" "runtime_sign_ed25519" {
  count         = local.is_frontier && var.enable_kms_pqc ? 1 : 0
  crypto_key_id = google_kms_crypto_key.compiler_ed25519[0].id
  role          = "roles/cloudkms.signerVerifier"
  member        = "serviceAccount:${google_service_account.runtime.email}"
}

resource "google_kms_crypto_key_iam_member" "runtime_sign_mldsa65" {
  count         = local.is_frontier && var.enable_kms_pqc ? 1 : 0
  crypto_key_id = google_kms_crypto_key.compiler_mldsa65[0].id
  role          = "roles/cloudkms.signerVerifier"
  member        = "serviceAccount:${google_service_account.runtime.email}"
}

# 6. Secret Manager (First 6 Active Versions Always Free — Zero Secrets in Terraform State)
resource "google_secret_manager_secret" "vault_kek_hex" {
  count      = local.is_frontier ? 1 : 0
  project    = var.project_id
  secret_id  = "argus-vault-kek-hex"
  depends_on = [google_project_service.apis]

  replication {
    auto {}
  }
}

resource "google_secret_manager_secret_iam_member" "runtime_read_vault_kek" {
  count     = local.is_frontier ? 1 : 0
  project   = var.project_id
  secret_id = google_secret_manager_secret.vault_kek_hex[0].secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.runtime.email}"
}

# 7. Private Cloud Storage 5-Year BSA WORM Vault + C2SP Static tlog-tiles Bucket
resource "google_storage_bucket" "worm_bundles" {
  count                       = local.is_frontier ? 1 : 0
  project                     = var.project_id
  name                        = local.worm_bucket_name
  location                    = var.region
  storage_class               = "STANDARD"
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false
  depends_on                  = [google_project_service.apis]

  versioning {
    enabled = true
  }

  retention_policy {
    retention_period = 157680000 # 1825 days (5-year BSA 31 CFR 1010.430 WORM floor)
    is_locked        = var.lock_worm_retention_policy
  }
}

resource "google_storage_bucket_iam_member" "runtime_worm_creator" {
  count  = local.is_frontier ? 1 : 0
  bucket = google_storage_bucket.worm_bundles[0].name
  role   = "roles/storage.objectCreator"
  member = "serviceAccount:${google_service_account.runtime.email}"
}

resource "google_storage_bucket_iam_member" "runtime_worm_viewer" {
  count  = local.is_frontier ? 1 : 0
  bucket = google_storage_bucket.worm_bundles[0].name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:${google_service_account.runtime.email}"
}

resource "google_storage_bucket" "c2sp_tiles" {
  count                       = local.is_frontier ? 1 : 0
  project                     = var.project_id
  name                        = local.tiles_bucket_name
  location                    = var.region
  storage_class               = "STANDARD"
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false
  depends_on                  = [google_project_service.apis]

  versioning {
    enabled = true
  }
}

resource "google_storage_bucket_iam_member" "runtime_tiles_creator" {
  count  = local.is_frontier ? 1 : 0
  bucket = google_storage_bucket.c2sp_tiles[0].name
  role   = "roles/storage.objectCreator"
  member = "serviceAccount:${google_service_account.runtime.email}"
}

# 8. Firestore Native Mode Always Free Database (1 GiB, 50k R / 20k W/day = $0/mo)
resource "google_firestore_database" "default" {
  count                   = local.is_frontier && var.enable_firestore ? 1 : 0
  project                 = var.project_id
  name                    = "(default)"
  location_id             = var.region
  type                    = "FIRESTORE_NATIVE"
  delete_protection_state = "DELETE_PROTECTION_DISABLED"
  depends_on              = [google_project_service.apis]
}

# 9. Firebase Hosting Global Edge (10 GB Free Tier — Offline Browser Report Checker + Glass Inspector)
resource "google_firebase_project" "default" {
  count      = var.enable_firebase_hosting ? 1 : 0
  provider   = google-beta
  project    = var.project_id
  depends_on = [google_project_service.apis]
}

resource "google_firebase_hosting_site" "public_edge" {
  count      = var.enable_firebase_hosting ? 1 : 0
  provider   = google-beta
  project    = var.project_id
  site_id    = var.project_id
  depends_on = [google_firebase_project.default]
}

# 10. Cloud Run v2 Sovereign Sidecar + Same-Origin SRI Workbench
resource "google_cloud_run_v2_service" "sidecar" {
  count               = var.deploy_cloud_run ? 1 : 0
  project             = var.project_id
  name                = local.service_name
  location            = var.region
  ingress             = "INGRESS_TRAFFIC_ALL"
  deletion_protection = false
  depends_on = [
    google_project_service.apis,
    google_kms_crypto_key_iam_member.runtime_sign_ed25519,
    google_kms_crypto_key_iam_member.runtime_sign_mldsa65,
    google_secret_manager_secret_iam_member.runtime_read_vault_kek,
  ]

  template {
    service_account                  = google_service_account.runtime.email
    max_instance_request_concurrency = local.is_frontier ? 25 : 10
    timeout                          = "300s"

    scaling {
      min_instance_count = local.warm_replica ? 1 : 0
      max_instance_count = local.is_frontier ? 5 : 1
    }

    containers {
      name  = "argus-verify"
      image = var.container_image

      ports {
        container_port = 8000
      }

      resources {
        limits = {
          cpu    = local.is_frontier ? "1000m" : "1000m"
          memory = local.is_frontier ? "2Gi" : "512Mi"
        }
        cpu_idle          = !local.warm_replica
        startup_cpu_boost = true
      }

      env {
        name  = "PYTHONHASHSEED"
        value = "0"
      }
      env {
        name  = "HOME"
        value = "/tmp"
      }
      env {
        name  = "TMPDIR"
        value = "/tmp"
      }
      env {
        name  = "ARGUS_BIND_HOST"
        value = "0.0.0.0"
      }
      env {
        name  = "ARGUS_DEPLOYMENT_PROFILE"
        value = var.deployment_profile
      }
      env {
        name  = "ARGUS_PUBLIC_READONLY_SHOWCASE"
        value = "1"
      }
      env {
        name  = "ARGUS_ALLOW_SIMULATED_CLOCK"
        value = "0"
      }
      env {
        name  = "ARGUS_ALLOW_PRIVATE_LLM_NETWORK"
        value = "0"
      }
      env {
        name  = "ARGUS_ALLOW_RAW_PRIVATE_KEY_OVER_HTTP"
        value = "0"
      }
      env {
        name  = "ARGUS_MAX_DAILY_LLM_SPEND_USD"
        value = "5.00"
      }
      env {
        name  = "ARGUS_LOAD_DOTENV"
        value = "0"
      }
      env {
        name  = "ARGUS_FORWARDED_ALLOW_IPS"
        value = "127.0.0.1"
      }
      env {
        name  = "GOOGLE_CLOUD_PROJECT"
        value = var.project_id
      }

      env {
        name  = "ARGUS_ALLOWED_HOSTS"
        value = local.effective_allowed_hosts
      }

      dynamic "env" {
        for_each = local.kms_split_uri != "" ? [local.kms_split_uri] : []
        content {
          name  = "ARGUS_SIGNING_KMS_URI"
          value = env.value
        }
      }

      dynamic "env" {
        for_each = (local.is_frontier && var.enable_vertex_ai) ? [1] : []
        content {
          name  = "ARGUS_VERTEX_PROJECT_ID"
          value = var.project_id
        }
      }

      dynamic "env" {
        for_each = (local.is_frontier && var.enable_vertex_ai) ? [1] : []
        content {
          name  = "ARGUS_VERTEX_LOCATION"
          value = var.vertex_location
        }
      }

      dynamic "env" {
        for_each = (local.is_frontier && var.enable_vertex_ai) ? [1] : []
        content {
          name  = "ARGUS_VERTEX_MODEL"
          value = var.vertex_gemini_model
        }
      }

      dynamic "env" {
        for_each = local.is_frontier ? [1] : []
        content {
          name  = "ARGUS_GCS_WORM_BUCKET"
          value = google_storage_bucket.worm_bundles[0].name
        }
      }

      dynamic "env" {
        for_each = (local.is_frontier && var.mount_vault_kek_secret) ? [1] : []
        content {
          name = "ARGUS_VAULT_KEK_HEX"
          value_source {
            secret_key_ref {
              secret  = google_secret_manager_secret.vault_kek_hex[0].secret_id
              version = "latest"
            }
          }
        }
      }

      startup_probe {
        initial_delay_seconds = 2
        timeout_seconds       = 5
        period_seconds        = 5
        failure_threshold     = 12
        http_get {
          path = "/health"
          port = 8000
        }
      }

      liveness_probe {
        initial_delay_seconds = 15
        timeout_seconds       = 5
        period_seconds        = 30
        failure_threshold     = 3
        http_get {
          path = "/health"
          port = 8000
        }
      }
    }
  }

  lifecycle {
    ignore_changes = [
      template[0].containers[0].image,
      template[0].revision,
      traffic,
      client,
      client_version,
    ]
  }
}

resource "google_cloud_run_v2_service_iam_member" "public_invoker" {
  count    = var.deploy_cloud_run && var.enable_public_invoker ? 1 : 0
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.sidecar[0].name
  role     = "roles/run.invoker"
  member   = "allUsers"
}

# 11. Zero-PII Cloud Logging Retention (50 GiB/mo Free Grant) & 3 Symptom Alerts ($0.00)
resource "google_logging_project_bucket_config" "default_retention" {
  count          = local.is_frontier ? 1 : 0
  project        = var.project_id
  location       = "global"
  bucket_id      = "_Default"
  retention_days = 30
  depends_on     = [google_project_service.apis]
}

resource "google_monitoring_notification_channel" "ops_email" {
  for_each     = local.is_frontier ? toset(var.alert_emails) : toset([])
  project      = var.project_id
  display_name = "ARGUS Ops Alert (${each.value})"
  type         = "email"
  labels = {
    email_address = each.value
  }
  depends_on = [google_project_service.apis]
}

resource "google_monitoring_alert_policy" "http_5xx_surge" {
  count        = local.is_frontier && length(var.alert_emails) > 0 ? 1 : 0
  project      = var.project_id
  display_name = "ARGUS Alarm #1: Cloud Run HTTP 5xx Surge (> 3 in 5m)"
  combiner     = "OR"
  depends_on   = [google_project_service.apis]

  conditions {
    display_name = "Cloud Run 5xx request count > 3 over 5m"
    condition_threshold {
      filter          = "resource.type = \"cloud_run_revision\" AND resource.labels.service_name = \"${local.service_name}\" AND metric.type = \"run.googleapis.com/request_count\" AND metric.labels.response_code_class = \"5xx\""
      duration        = "0s"
      comparison      = "COMPARISON_GT"
      threshold_value = 3
      aggregations {
        alignment_period   = "300s"
        per_series_aligner = "ALIGN_SUM"
      }
    }
  }

  notification_channels = [for c in google_monitoring_notification_channel.ops_email : c.name]

  documentation {
    mime_type = "text/markdown"
    content   = "Run `python -B scripts/ops_control.py status --cloud gcp` and roll back immediately with `python -B scripts/ops_control.py rollback --cloud gcp --allow-halted` if a rollout caused 5xx."
  }
}

resource "google_monitoring_alert_policy" "latency_or_startup_errors" {
  count        = local.is_frontier && length(var.alert_emails) > 0 ? 1 : 0
  project      = var.project_id
  display_name = "ARGUS Alarm #2: Cloud Run P95 Latency / Startup Degradation (> 10s)"
  combiner     = "OR"
  depends_on   = [google_project_service.apis]

  conditions {
    display_name = "Cloud Run request latency P95 > 10000ms over 5m"
    condition_threshold {
      filter          = "resource.type = \"cloud_run_revision\" AND resource.labels.service_name = \"${local.service_name}\" AND metric.type = \"run.googleapis.com/request_latencies\""
      duration        = "300s"
      comparison      = "COMPARISON_GT"
      threshold_value = 10000
      aggregations {
        alignment_period   = "300s"
        per_series_aligner = "ALIGN_PERCENTILE_95"
      }
    }
  }

  notification_channels = [for c in google_monitoring_notification_channel.ops_email : c.name]

  documentation {
    mime_type = "text/markdown"
    content   = "Inspect Cloud Run logs (`gcloud run services logs read ${local.service_name} --region=${var.region} --project=${var.project_id} --limit=50`) or roll back to warm LKG."
  }
}

resource "google_monitoring_alert_policy" "instance_saturation" {
  count        = local.is_frontier && length(var.alert_emails) > 0 ? 1 : 0
  project      = var.project_id
  display_name = "ARGUS Alarm #3: Cloud Run Scaling Saturation (>= 4 instances for 15m)"
  combiner     = "OR"
  depends_on   = [google_project_service.apis]

  conditions {
    display_name = "Active container instances >= 4 over 15m"
    condition_threshold {
      filter          = "resource.type = \"cloud_run_revision\" AND resource.labels.service_name = \"${local.service_name}\" AND metric.type = \"run.googleapis.com/container/instance_count\" AND metric.labels.state = \"active\""
      duration        = "900s"
      comparison      = "COMPARISON_GT"
      threshold_value = 3.5
      aggregations {
        alignment_period   = "300s"
        per_series_aligner = "ALIGN_MEAN"
      }
    }
  }

  notification_channels = [for c in google_monitoring_notification_channel.ops_email : c.name]

  documentation {
    mime_type = "text/markdown"
    content   = "Run `python -B scripts/ops_control.py cost-forecast --cloud gcp` and check for traffic abuse or runaway LLM retries."
  }
}

# 12. Hard Cloud Billing Budget Guard (<= $275 USD / INR Equivalent inside $300 Free Trial)
resource "google_billing_budget" "trial_guard" {
  count           = var.create_budget ? 1 : 0
  billing_account = var.billing_account_id
  display_name    = "argus-verify-monthly-${local.effective_budget_usd}usd-guard"
  depends_on      = [google_project_service.apis]

  budget_filter {
    projects               = ["projects/${data.google_project.current.number}"]
    credit_types_treatment = "EXCLUDE_ALL_CREDITS"
  }

  amount {
    specified_amount {
      currency_code = var.budget_currency_code
      units         = tostring(local.effective_budget_amount)
    }
  }

  threshold_rules {
    threshold_percent = 0.25
  }
  threshold_rules {
    threshold_percent = 0.50
  }
  threshold_rules {
    threshold_percent = 0.75
  }
  threshold_rules {
    threshold_percent = 0.90
    spend_basis       = "FORECASTED_SPEND"
  }
  threshold_rules {
    threshold_percent = 1.00
  }

  dynamic "all_updates_rule" {
    for_each = length(google_monitoring_notification_channel.ops_email) > 0 ? [1] : []
    content {
      monitoring_notification_channels = [for c in google_monitoring_notification_channel.ops_email : c.id]
      disable_default_iam_recipients   = false
    }
  }
}
