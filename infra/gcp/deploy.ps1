<#
.SYNOPSIS
    Zero-argv-secret Google Cloud Frontier-to-Transcendence Terraform bootstrap & deployment script.
.DESCRIPTION
    Plans or applies infra/gcp/main.tf inside the $300 Google Cloud Free Trial envelope (<= $275 guard).
    Writes sensitive/ephemeral tfvars to a restricted temp file (icacls owner-only on Windows) and
    guarantees removal in a finally block. Never passes secrets on process argv.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ProjectId,

    [Parameter(Mandatory = $true)]
    [string]$BillingAccountId,

    [string]$Region = "us-central1",

    [ValidateSet("gcp-frontier-300usd", "gcp-always-free")]
    [string]$DeploymentProfile = "gcp-frontier-300usd",

    [int]$BudgetAmountUsd = 275,
    [string]$BudgetCurrencyCode = "INR",
    [int]$BudgetCurrencyMultiplier = 85,
    [string]$ContainerImage = "ghcr.io/praneshrajan07-bit/argus-verify:latest",
    [string]$AlertEmails = "",
    [string]$StateBucket = "",
    [switch]$MountVaultKekSecret,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$TempVars = Join-Path ([System.IO.Path]::GetTempPath()) ("argus-gcp-" + [System.Guid]::NewGuid().ToString("N") + ".tfvars.json")

try {
    $emailList = @()
    if (-not [string]::IsNullOrWhiteSpace($AlertEmails)) {
        $emailList = @($AlertEmails.Split(",") | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" })
    }

    $payload = [ordered]@{
        project_id                 = $ProjectId
        billing_account_id         = $BillingAccountId
        region                     = $Region
        deployment_profile         = $DeploymentProfile
        budget_amount_usd          = $BudgetAmountUsd
        budget_currency_code       = $BudgetCurrencyCode
        budget_currency_multiplier = $BudgetCurrencyMultiplier
        container_image            = $ContainerImage
        alert_emails               = $emailList
        mount_vault_kek_secret     = [bool]$MountVaultKekSecret
    }

    $jsonText = ($payload | ConvertTo-Json -Depth 5).Replace("`r`n", "`n")
    [System.IO.File]::WriteAllBytes($TempVars, [System.Text.Encoding]::UTF8.GetBytes($jsonText + "`n"))

    if ($env:OS -eq "Windows_NT" -and (Get-Command icacls.exe -ErrorAction SilentlyContinue)) {
        & icacls.exe $TempVars /inheritance:r /grant:r "$($env:USERNAME):(R,W)" | Out-Null
    }

    if (-not [string]::IsNullOrWhiteSpace($StateBucket)) {
        & terraform -chdir="$ScriptDir" init -input=false -reconfigure -backend-config="bucket=$StateBucket" -backend-config="prefix=terraform/state"
    } else {
        & terraform -chdir="$ScriptDir" init -input=false -backend=false
    }
    if ($LASTEXITCODE -ne 0) { throw "terraform init failed with exit code $LASTEXITCODE" }

    & terraform -chdir="$ScriptDir" validate
    if ($LASTEXITCODE -ne 0) { throw "terraform validate failed with exit code $LASTEXITCODE" }

    if ($DryRun) {
        & terraform -chdir="$ScriptDir" plan -input=false -var-file="$TempVars"
        if ($LASTEXITCODE -ne 0) { throw "terraform plan failed with exit code $LASTEXITCODE" }
    } else {
        & terraform -chdir="$ScriptDir" apply -input=false -auto-approve -var-file="$TempVars"
        if ($LASTEXITCODE -ne 0) { throw "terraform apply failed with exit code $LASTEXITCODE" }
    }
}
finally {
    if (Test-Path -LiteralPath $TempVars) {
        Remove-Item -LiteralPath $TempVars -Force -ErrorAction SilentlyContinue
    }
}
