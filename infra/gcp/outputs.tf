output "project_id" {
  value       = var.project_id
  description = "Google Cloud Project ID."
}

output "region" {
  value       = var.region
  description = "Primary GCP Region."
}

output "cloud_run_service_name" {
  value       = var.deploy_cloud_run ? google_cloud_run_v2_service.sidecar[0].name : ""
  description = "Cloud Run v2 service name."
}

output "sidecar_https_url" {
  value       = var.deploy_cloud_run ? google_cloud_run_v2_service.sidecar[0].uri : ""
  description = "Live Cloud Run v2 HTTPS URL."
}

output "firebase_hosting_url" {
  value       = var.enable_firebase_hosting ? "https://${google_firebase_hosting_site.public_edge[0].site_id}.web.app" : ""
  description = "Live Firebase Hosting global CDN HTTPS URL."
}

output "artifact_registry_repo" {
  value       = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.oci.repository_id}"
  description = "Regional Artifact Registry Docker repository path."
}

output "workload_identity_provider" {
  value       = google_iam_workload_identity_pool_provider.github_oidc.name
  description = "GitHub Actions WIF Provider full resource name (for GCP_WIF_PROVIDER repo variable)."
}

output "deployer_service_account_email" {
  value       = google_service_account.deployer.email
  description = "Least-privilege GitHub Actions CD deployer service account email."
}

output "runtime_service_account_email" {
  value       = google_service_account.runtime.email
  description = "Least-privilege Cloud Run runtime service account email."
}

output "kms_ed25519_key_id" {
  value       = length(google_kms_crypto_key.compiler_ed25519) > 0 ? google_kms_crypto_key.compiler_ed25519[0].id : ""
  description = "Google Cloud KMS EC_SIGN_ED25519 CryptoKey resource ID."
}

output "kms_mldsa65_key_id" {
  value       = length(google_kms_crypto_key.compiler_mldsa65) > 0 ? google_kms_crypto_key.compiler_mldsa65[0].id : ""
  description = "Google Cloud KMS NIST FIPS 204 PQ_SIGN_ML_DSA_65_EXTERNAL_MU CryptoKey resource ID."
}

output "kms_split_custody_uri" {
  value       = local.kms_split_uri
  description = "ARGUS_SIGNING_KMS_URI combining Google Cloud KMS Ed25519 + FIPS 204 ML-DSA-65."
}

output "worm_bundles_bucket" {
  value       = length(google_storage_bucket.worm_bundles) > 0 ? google_storage_bucket.worm_bundles[0].name : ""
  description = "Private 5-year BSA WORM Cloud Storage bucket name."
}

output "c2sp_tiles_bucket" {
  value       = length(google_storage_bucket.c2sp_tiles) > 0 ? google_storage_bucket.c2sp_tiles[0].name : ""
  description = "Private C2SP tlog-tiles Cloud Storage bucket name."
}

output "vault_kek_secret_id" {
  value       = length(google_secret_manager_secret.vault_kek_hex) > 0 ? google_secret_manager_secret.vault_kek_hex[0].secret_id : ""
  description = "Google Secret Manager secret ID for 256-bit ARGUS_VAULT_KEK_HEX."
}
