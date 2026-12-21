// =============================================================================
// argus-verify v3.0 — Frontier $100 Azure Credit IaC (+ $0.00 Always-Free Mode)
//
// Governed by FRONTIER_CHARTER.md (ADR-022) & audited by scripts/verify_deployment.py:
//   Default Profile (`frontier-100usd`, hard-guarded <= $95 / $100 Azure Free Trial):
//     1. ZERO Azure Container Registry (pulls immutable @sha256 images from ghcr.io).
//     2. User-Assigned Managed Identity RBAC (zero raw cloud credentials in env vars).
//     3. Azure Container Apps Consumption: 1.0 vCPU / 2.0 GiB, Multiple revisions
//        (blue/green zero-downtime traffic splitting), maxReplicas: 5, persistent
//        Azure Files `/var/lib/argus` volume mount for durable SCITT logs & bundles
//        (first 180k vCPU-s, 360k GiB-s & 2M HTTP requests FREE every month).
//     4. Azure Static Web Apps hosting the compiled `web/` React 19 + TS Interactive
//        Graph Forensics Workbench + archival `/inspector/*` & `/llms.txt` (Free SKU
//        default $0.00/mo, 100 GB bandwidth, global TLS).
//     5. Azure Cosmos DB Free Tier (1,000 RU/s, 25 GB SSD, totalThroughputLimit: 1000
//        hard cap = $0.00/mo lifetime free) for durable Alert Queues & Case Lineage.
//     6. Azure Storage Standard_LRS (private WORM-ready Blob containers + Azure Files
//        share, TLS 1.2+, allowBlobPublicAccess: false, ~$0.50-$1.50/mo).
//     7. Azure Key Vault Standard RBAC (azkv:// hardware/vault custody, $0.03/10k ops;
//        Managed HSM ~$3.20/hr strictly forbidden).
//     8. Azure Monitor Log Analytics + Application Insights hard-capped at 0.15 GB/day
//        (4.5 GB/mo <= 5 GB/mo free grant = $0.00/mo, BSA 31 U.S.C. 5318(g)(2) zero-PII).
//     9. Optional Serverless Azure AI Foundry / Azure OpenAI (`gpt-4.1-mini`
//        GlobalStandard pay-per-token; PTU hourly provisioning strictly forbidden).
//    10. Conditional Microsoft.Consumption/budgets guard capped strictly <= $100
//        (default $95 in `frontier-100usd`, $1 in `always-free`) at 50/80/90/100%.
// =============================================================================

targetScope = 'resourceGroup'

@allowed([
  'frontier-100usd'
  'always-free'
])
@description('Deployment FinOps profile: frontier-100usd (default <=$95 enterprise stack) or always-free ($0.00/mo minimal stack).')
param deploymentProfile string = 'frontier-100usd'

@minValue(1)
@maxValue(100)
@description('Hard monthly Azure Cost Management budget ceiling in USD (must be <= 100 for Azure Free Trial protection).')
param budgetAmountUsd int = 95

@minLength(3)
@maxLength(20)
@description('Lowercase alphanumeric/hyphen prefix for Azure resource names.')
param namePrefix string = 'argus-verify'

@description('Primary Azure region for Container Apps, Storage, Key Vault, Cosmos DB, Monitor, and Azure OpenAI.')
param location string = resourceGroup().location

@allowed([
  'centralus'
  'eastus2'
  'eastasia'
  'westeurope'
  'westus2'
])
@description('Azure Static Web Apps control-plane region (restricted to Azure SWA supported regions).')
param swaLocation string = 'eastus2'

@allowed([
  'Free'
  'Standard'
])
@description('Azure Static Web Apps SKU (Free = $0.00/mo default; Standard = ~$9/mo inside $100 credit).')
param swaSku string = 'Free'

@description('OCI container image reference (public or private GHCR @sha256-pinned release image; zero ACR).')
param containerImage string = 'ghcr.io/praneshrajan07-bit/argus-verify:latest'

@description('Optional GHCR username when pulling a private ghcr.io container package (zero ACR; leave empty for public images).')
param ghcrUsername string = ''

@secure()
@description('Optional scoped read:packages GHCR token for private ghcr.io images (stored in Container App secrets; zero ACR).')
param ghcrPassword string = ''

@description('Optional trusted proxy IP/CIDR allowlist for Uvicorn --forwarded-allow-ips (defaults to loopback).')
param forwardedAllowIps string = '127.0.0.1'

@description('Optional comma-separated Host allowlist for MCP 2025-06-18 DNS-rebinding defense (defaults to the Container App FQDN).')
param allowedHosts string = ''

@secure()
@description('Optional bearer token for ARGUS_API_TOKEN (leave empty for public read-only showcase sidecar).')
param argusApiToken string = ''

@secure()
@description('Optional role-separated bearer token for ARGUS_PROPOSER_TOKEN (compile/verify/safe-314b only; cannot approve or shred).')
param argusProposerToken string = ''

@secure()
@description('Optional role-separated bearer token for ARGUS_MLRO_TOKEN (independent MLRO approval & examiner disclosure).')
param argusMlroToken string = ''

@secure()
@description('Optional role-separated bearer token for ARGUS_EXAMINER_TOKEN (privileged sovereign examiner disclosure only).')
param argusExaminerToken string = ''

@secure()
@description('Optional role-separated bearer token for ARGUS_VAULT_ADMIN_TOKEN (legal holds & post-retention shredding only).')
param argusVaultAdminToken string = ''

@secure()
@description('Optional 64-hex 256-bit Key Encryption Key for ChaCha20-Poly1305 custodian vault encryption at rest (zero disk key).')
param argusVaultKekHex string = ''

@secure()
@description('Optional persistent Ed25519 private PEM for ARGUS_SIGNING_KEY_PEM across cold starts.')
param argusSigningKeyPem string = ''

@secure()
@description('Optional separate Ed25519 private PEM for ARGUS_LOG_KEY_PEM (defaults to compiler key when omitted).')
param argusLogKeyPem string = ''

@description('Optional notification emails to arm the Azure Consumption budget alert (leave empty for CI/what-if).')
param budgetAlertEmails array = []

@minValue(1)
@maxValue(200)
@description('Billing-currency multiplier for Microsoft.Consumption/budgets (1 for USD subscriptions; e.g. 85 for INR so $95 USD = 8075 INR).')
param budgetBillingCurrencyMultiplier int = 1

@description('First day of initial billing month in ISO-8601 format for Microsoft.Consumption/budgets (must not precede current month on creation; pass existing budget startDate on subsequent updates).')
param budgetStartDate string = '2026-12-01T00:00:00Z'

@description('Assign Key Vault & Azure OpenAI RBAC role assignments (requires Owner/User Access Administrator; set false in Contributor OIDC CD after Owner bootstrap).')
param assignRbacRoles bool = true

@description('Attach $0.00 Azure Monitor symptom alerts to an existing Container App even when deployContainerApp is false.')
param attachAlertsToExistingApp bool = false

@description('Deploy the Container App sidecar (set false to reconcile foundation Storage/KeyVault/Logs/Alerts/Budget without touching Container App secrets).')
param deployContainerApp bool = true

@description('Keep 1 warm Container App replica in frontier-100usd for zero cold-start latency (~$8-$10/mo idle; false = scale-to-zero).')
param enableWarmReplica bool = false

@description('Provision Cosmos DB Free Tier (1,000 RU/s + 25 GB lifetime free; Azure allows 1 enableFreeTier account per subscription).')
param enableCosmosFreeTier bool = true

@description('Provision serverless pay-per-token Azure AI Foundry / Azure OpenAI (gpt-4.1-mini GlobalStandard; $0 idle cost) in frontier-100usd.')
param enableAzureOpenAI bool = true

@description('Azure OpenAI serverless deployment name for the untrusted AML graph proposer.')
param openAiDeploymentName string = 'gpt-4.1-mini'

@description('Daily Log Analytics ingestion cap in GB (0.15 GB/day = 4.5 GB/mo <= 5 GB/mo Azure free grant).')
param logDailyQuotaGb string = '0.15'

var isFrontier = deploymentProfile == 'frontier-100usd'
var effectiveBudgetUsd = isFrontier ? budgetAmountUsd : 1
var effectiveBudgetAmount = effectiveBudgetUsd * budgetBillingCurrencyMultiplier
var effectiveSwaSku = isFrontier ? swaSku : 'Free'
var suffix = take(uniqueString(resourceGroup().id), 6)
var cleanPrefix = toLower(replace(namePrefix, '-', ''))
var envName = toLower('${namePrefix}-env-${suffix}')
var appName = toLower('${namePrefix}-api-${suffix}')
var swaName = toLower('${namePrefix}-ui-${suffix}')
var cosmosName = toLower('${namePrefix}-db-${suffix}')
var identityName = toLower('${namePrefix}-id-${suffix}')
var logWorkspaceName = toLower('${namePrefix}-logs-${suffix}')
var appInsightsName = toLower('${namePrefix}-appi-${suffix}')
var actionGroupName = toLower('${namePrefix}-ag-${suffix}')
var storageName = take('${cleanPrefix}st${suffix}', 24)
var keyVaultName = take('${cleanPrefix}-kv-${suffix}', 24)
var openAiName = toLower('${namePrefix}-ai-${suffix}')
var shouldDeploySymptomAlerts = isFrontier && !empty(budgetAlertEmails) && (deployContainerApp || attachAlertsToExistingApp)
var containerAppTargetId = deployContainerApp ? containerApp.id : resourceId('Microsoft.App/containerApps', appName)

var keyVaultCryptoUserRoleId = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '12338af0-0e69-4776-bea7-57ae8d297424')
var keyVaultSecretsUserRoleId = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4633458b-17de-408a-b874-0445c86b69e6')
var openAiUserRoleId = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '5e0bd9bd-7b93-4f28-af87-19fc36ad61bd')

var hasAnyAuthToken = !empty(argusApiToken) || !empty(argusProposerToken) || !empty(argusMlroToken) || !empty(argusExaminerToken) || !empty(argusVaultAdminToken)

var containerSecrets = concat(
  !empty(argusApiToken) ? [
    {
      name: 'argus-api-token'
      value: argusApiToken
    }
  ] : [],
  !empty(argusProposerToken) ? [
    {
      name: 'argus-proposer-token'
      value: argusProposerToken
    }
  ] : [],
  !empty(argusMlroToken) ? [
    {
      name: 'argus-mlro-token'
      value: argusMlroToken
    }
  ] : [],
  !empty(argusExaminerToken) ? [
    {
      name: 'argus-examiner-token'
      value: argusExaminerToken
    }
  ] : [],
  !empty(argusVaultAdminToken) ? [
    {
      name: 'argus-vault-admin-token'
      value: argusVaultAdminToken
    }
  ] : [],
  !empty(argusVaultKekHex) ? [
    {
      name: 'argus-vault-kek-hex'
      value: argusVaultKekHex
    }
  ] : [],
  !empty(argusSigningKeyPem) ? [
    {
      name: 'argus-signing-key-pem'
      value: argusSigningKeyPem
    }
  ] : [],
  !empty(argusLogKeyPem) ? [
    {
      name: 'argus-log-key-pem'
      value: argusLogKeyPem
    }
  ] : [],
  !empty(ghcrPassword) ? [
    {
      name: 'ghcr-pull-token'
      value: ghcrPassword
    }
  ] : []
)

var containerRegistries = !empty(ghcrPassword) && !empty(ghcrUsername) ? [
  {
    server: 'ghcr.io'
    username: ghcrUsername
    passwordSecretRef: 'ghcr-pull-token'
  }
] : []

var baseEnv = concat(
  [
    {
      name: 'PORT'
      value: '8000'
    }
    {
      name: 'PYTHONHASHSEED'
      value: '0'
    }
    {
      name: 'HOME'
      value: '/tmp'
    }
    {
      name: 'TMPDIR'
      value: '/tmp'
    }
    {
      name: 'ARGUS_FORWARDED_ALLOW_IPS'
      value: forwardedAllowIps
    }
    {
      name: 'ARGUS_ALLOWED_HOSTS'
      value: !empty(allowedHosts) ? allowedHosts : '${appName}.${containerAppEnv.properties.defaultDomain}'
    }
    {
      name: 'ARGUS_DEPLOYMENT_PROFILE'
      value: deploymentProfile
    }
    {
      name: 'ARGUS_PUBLIC_READONLY_SHOWCASE'
      value: hasAnyAuthToken ? '0' : '1'
    }
    {
      name: 'ARGUS_ALLOW_SIMULATED_CLOCK'
      value: '0'
    }
    {
      name: 'ARGUS_ALLOW_PRIVATE_LLM_NETWORK'
      value: '0'
    }
    {
      name: 'ARGUS_ALLOW_RAW_PRIVATE_KEY_OVER_HTTP'
      value: '0'
    }
    {
      name: 'ARGUS_MAX_DAILY_LLM_SPEND_USD'
      value: '5.00'
    }
    {
      name: 'ARGUS_LOAD_DOTENV'
      value: '0'
    }
  ],
  isFrontier ? [
    {
      name: 'ARGUS_LOG_STORE_PATH'
      value: '/var/lib/argus/scitt_log.jsonl'
    }
    {
      name: 'ARGUS_BUNDLE_STORE_DIR'
      value: '/var/lib/argus/bundles'
    }
    {
      name: 'ARGUS_CUSTODIAN_SALTS_DIR'
      value: '/var/lib/argus/vault'
    }
    {
      name: 'ARGUS_VAULT_DIR'
      value: '/var/lib/argus/vault'
    }
    {
      name: 'ARGUS_AZURE_KEYVAULT_URL'
      value: keyVault.?properties.vaultUri ?? ''
    }
    {
      name: 'AZURE_CLIENT_ID'
      value: managedIdentity.?properties.clientId ?? ''
    }
  ] : [],
  isFrontier && enableAzureOpenAI ? [
    {
      name: 'ARGUS_AZURE_OPENAI_ENDPOINT'
      value: openAiAccount.?properties.endpoint ?? ''
    }
    {
      name: 'ARGUS_AZURE_OPENAI_DEPLOYMENT'
      value: openAiDeploymentName
    }
  ] : []
)

var secretEnv = concat(
  !empty(argusApiToken) ? [
    {
      name: 'ARGUS_API_TOKEN'
      secretRef: 'argus-api-token'
    }
  ] : [],
  !empty(argusProposerToken) ? [
    {
      name: 'ARGUS_PROPOSER_TOKEN'
      secretRef: 'argus-proposer-token'
    }
  ] : [],
  !empty(argusMlroToken) ? [
    {
      name: 'ARGUS_MLRO_TOKEN'
      secretRef: 'argus-mlro-token'
    }
  ] : [],
  !empty(argusExaminerToken) ? [
    {
      name: 'ARGUS_EXAMINER_TOKEN'
      secretRef: 'argus-examiner-token'
    }
  ] : [],
  !empty(argusVaultAdminToken) ? [
    {
      name: 'ARGUS_VAULT_ADMIN_TOKEN'
      secretRef: 'argus-vault-admin-token'
    }
  ] : [],
  !empty(argusVaultKekHex) ? [
    {
      name: 'ARGUS_VAULT_KEK_HEX'
      secretRef: 'argus-vault-kek-hex'
    }
  ] : [],
  !empty(argusSigningKeyPem) ? [
    {
      name: 'ARGUS_SIGNING_KEY_PEM'
      secretRef: 'argus-signing-key-pem'
    }
  ] : [],
  !empty(argusLogKeyPem) ? [
    {
      name: 'ARGUS_LOG_KEY_PEM'
      secretRef: 'argus-log-key-pem'
    }
  ] : []
)

// 1. User-Assigned Managed Identity (Zero static cloud credentials in frontier-100usd)
resource managedIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = if (isFrontier) {
  name: identityName
  location: location
}

// 2. Azure Static Web Apps — Hosts React 19 + TS Interactive Graph Forensics Workbench + Archival Inspector
resource staticWebApp 'Microsoft.Web/staticSites@2023-12-01' = {
  name: swaName
  location: swaLocation
  sku: {
    name: effectiveSwaSku
    tier: effectiveSwaSku
  }
  properties: {
    stagingEnvironmentPolicy: effectiveSwaSku == 'Standard' ? 'Enabled' : 'Disabled'
    allowConfigFileUpdates: true
    enterpriseGradeCdnStatus: 'Disabled'
  }
}

// 3. Azure Monitor Log Analytics + Application Insights (Hard-capped 0.15 GB/day <= 5 GB/mo FREE grant)
resource logWorkspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' = if (isFrontier) {
  name: logWorkspaceName
  location: location
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: 30
    workspaceCapping: {
      dailyQuotaGb: json(logDailyQuotaGb)
    }
    publicNetworkAccessForIngestion: 'Enabled'
    publicNetworkAccessForQuery: 'Enabled'
  }
}

resource appInsights 'Microsoft.Insights/components@2020-02-02' = if (isFrontier) {
  name: appInsightsName
  location: location
  kind: 'web'
  properties: {
    Application_Type: 'web'
    WorkspaceResourceId: logWorkspace.id
    RetentionInDays: 30
  }
}

// 4. Azure Storage (Standard_LRS): Private WORM-Ready Blob Vault + C2SP Tiles + Azure Files Persistent Mount
resource storageAccount 'Microsoft.Storage/storageAccounts@2023-05-01' = if (isFrontier) {
  name: storageName
  location: location
  sku: {
    name: 'Standard_LRS'
  }
  kind: 'StorageV2'
  properties: {
    accessTier: 'Hot'
    allowBlobPublicAccess: false
    allowSharedKeyAccess: true
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
  }
}

resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' = if (isFrontier) {
  parent: storageAccount
  name: 'default'
  properties: {
    isVersioningEnabled: true
  }
}

resource wormBundleContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = if (isFrontier) {
  parent: blobService
  name: 'argus-worm-bundles'
  properties: {
    publicAccess: 'None'
    immutableStorageWithVersioning: {
      enabled: true
    }
  }
}

resource wormBundleImmutabilityPolicy 'Microsoft.Storage/storageAccounts/blobServices/containers/immutabilityPolicies@2023-05-01' = if (isFrontier) {
  parent: wormBundleContainer
  name: 'default'
  properties: {
    immutabilityPeriodSinceCreationInDays: 1825
    allowProtectedAppendWrites: true
  }
}

resource c2spTilesContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = if (isFrontier) {
  parent: blobService
  name: 'argus-c2sp-tiles'
  properties: {
    publicAccess: 'None'
  }
}

resource fileService 'Microsoft.Storage/storageAccounts/fileServices@2023-05-01' = if (isFrontier) {
  parent: storageAccount
  name: 'default'
}

resource stateFileShare 'Microsoft.Storage/storageAccounts/fileServices/shares@2023-05-01' = if (isFrontier) {
  parent: fileService
  name: 'argus-state'
  properties: {
    shareQuota: 5
    enabledProtocols: 'SMB'
  }
}

// 5. Azure Key Vault (Standard RBAC — ~$0.03/10k ops; zero Managed HSM hourly burn)
resource keyVault 'Microsoft.KeyVault/vaults@2023-07-01' = if (isFrontier) {
  name: keyVaultName
  location: location
  properties: {
    tenantId: subscription().tenantId
    sku: {
      family: 'A'
      name: 'standard'
    }
    enableRbacAuthorization: true
    enableSoftDelete: true
    enablePurgeProtection: true
    softDeleteRetentionInDays: 90
    publicNetworkAccess: 'Enabled'
  }
}

resource kvCryptoRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (isFrontier && assignRbacRoles) {
  name: guid(keyVault.id, managedIdentity.id, keyVaultCryptoUserRoleId)
  scope: keyVault
  properties: {
    roleDefinitionId: keyVaultCryptoUserRoleId
    principalId: managedIdentity.?properties.principalId ?? ''
    principalType: 'ServicePrincipal'
  }
}

resource kvSecretsRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (isFrontier && assignRbacRoles) {
  name: guid(keyVault.id, managedIdentity.id, keyVaultSecretsUserRoleId)
  scope: keyVault
  properties: {
    roleDefinitionId: keyVaultSecretsUserRoleId
    principalId: managedIdentity.?properties.principalId ?? ''
    principalType: 'ServicePrincipal'
  }
}

// 6. Azure Container Apps Managed Environment + Persistent Azure Files Volume
resource containerAppEnv 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: envName
  location: location
  properties: union(
    {
      zoneRedundant: false
      workloadProfiles: [
        {
          name: 'Consumption'
          workloadProfileType: 'Consumption'
        }
      ]
    },
    isFrontier ? {
      appLogsConfiguration: {
        destination: 'log-analytics'
        logAnalyticsConfiguration: {
          customerId: logWorkspace.?properties.customerId ?? ''
          #disable-next-line BCP422
          sharedKey: logWorkspace.listKeys().primarySharedKey
        }
      }
    } : {}
  )
}

resource envStateStorage 'Microsoft.App/managedEnvironments/storages@2024-03-01' = if (isFrontier) {
  parent: containerAppEnv
  name: 'argus-state-vol'
  properties: {
    azureFile: {
      accountName: storageAccount.name
      #disable-next-line BCP422
      accountKey: storageAccount.listKeys().keys[0].value
      shareName: stateFileShare.name
      accessMode: 'ReadWrite'
    }
  }
}

// 7. Azure Container App — Frontier (1.0 vCPU / 2.0 GiB, Multiple Revisions, maxReplicas: 5) or Always-Free
resource containerApp 'Microsoft.App/containerApps@2024-03-01' = if (deployContainerApp) {
  name: appName
  location: location
  identity: isFrontier ? {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${managedIdentity.id}': {}
    }
  } : {
    type: 'None'
  }
  properties: {
    managedEnvironmentId: containerAppEnv.id
    workloadProfileName: 'Consumption'
    configuration: {
      activeRevisionsMode: isFrontier ? 'Multiple' : 'Single'
      maxInactiveRevisions: isFrontier ? 10 : 0
      ingress: {
        external: true
        targetPort: 8000
        allowInsecure: false
        transport: 'auto'
      }
      registries: containerRegistries
      secrets: containerSecrets
    }
    template: {
      volumes: isFrontier ? [
        {
          name: 'argus-state'
          storageType: 'AzureFile'
          storageName: envStateStorage.name
        }
      ] : []
      containers: [
        {
          name: 'argus-verify'
          image: containerImage
          env: concat(baseEnv, secretEnv)
          volumeMounts: isFrontier ? [
            {
              volumeName: 'argus-state'
              mountPath: '/var/lib/argus'
            }
          ] : []
          resources: {
            cpu: isFrontier ? json('1.0') : json('0.25')
            memory: isFrontier ? '2.0Gi' : '0.5Gi'
          }
          probes: [
            {
              type: 'Startup'
              httpGet: {
                path: '/health'
                port: 8000
                scheme: 'HTTP'
              }
              initialDelaySeconds: 2
              periodSeconds: 5
              failureThreshold: 12
            }
            {
              type: 'Readiness'
              httpGet: {
                path: '/health'
                port: 8000
                scheme: 'HTTP'
              }
              initialDelaySeconds: 3
              periodSeconds: 10
              failureThreshold: 3
            }
            {
              type: 'Liveness'
              httpGet: {
                path: '/health'
                port: 8000
                scheme: 'HTTP'
              }
              initialDelaySeconds: 15
              periodSeconds: 30
              failureThreshold: 3
            }
          ]
        }
      ]
      scale: {
        minReplicas: (isFrontier && enableWarmReplica) ? 1 : 0
        maxReplicas: isFrontier ? 5 : 1
        rules: [
          {
            name: 'http-concurrency'
            http: {
              metadata: {
                concurrentRequests: isFrontier ? '25' : '10'
              }
            }
          }
        ]
      }
    }
  }
}

// 8. Azure Cosmos DB Free Tier (1,000 RU/s + 25 GB lifetime FREE; hard-capped totalThroughputLimit: 1000)
resource cosmosAccount 'Microsoft.DocumentDB/databaseAccounts@2024-05-15' = if (isFrontier && enableCosmosFreeTier) {
  name: cosmosName
  location: location
  kind: 'GlobalDocumentDB'
  properties: {
    databaseAccountOfferType: 'Standard'
    enableFreeTier: true
    enableAutomaticFailover: false
    enableMultipleWriteLocations: false
    consistencyPolicy: {
      defaultConsistencyLevel: 'Session'
    }
    locations: [
      {
        locationName: location
        failoverPriority: 0
        isZoneRedundant: false
      }
    ]
    capacity: {
      totalThroughputLimit: 1000
    }
  }
}

resource cosmosDatabase 'Microsoft.DocumentDB/databaseAccounts/sqlDatabases@2024-05-15' = if (isFrontier && enableCosmosFreeTier) {
  parent: cosmosAccount
  name: 'argus'
  properties: {
    resource: {
      id: 'argus'
    }
    options: {
      throughput: 400
    }
  }
}

resource cosmosCasesContainer 'Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers@2024-05-15' = if (isFrontier && enableCosmosFreeTier) {
  parent: cosmosDatabase
  name: 'cases'
  properties: {
    resource: {
      id: 'cases'
      partitionKey: {
        paths: ['/case_id']
        kind: 'Hash'
      }
    }
  }
}

resource cosmosQueueContainer 'Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers@2024-05-15' = if (isFrontier && enableCosmosFreeTier) {
  parent: cosmosDatabase
  name: 'queue_alerts'
  properties: {
    resource: {
      id: 'queue_alerts'
      partitionKey: {
        paths: ['/queue_id']
        kind: 'Hash'
      }
    }
  }
}

// 9. Serverless Azure AI Foundry / Azure OpenAI (GlobalStandard pay-per-token; zero hourly PTU burn)
resource openAiAccount 'Microsoft.CognitiveServices/accounts@2024-10-01' = if (isFrontier && enableAzureOpenAI) {
  name: openAiName
  location: location
  kind: 'OpenAI'
  sku: {
    name: 'S0'
  }
  properties: {
    customSubDomainName: openAiName
    disableLocalAuth: true
    publicNetworkAccess: 'Enabled'
  }
}

resource openAiDeployment 'Microsoft.CognitiveServices/accounts/deployments@2024-10-01' = if (isFrontier && enableAzureOpenAI) {
  parent: openAiAccount
  name: openAiDeploymentName
  sku: {
    name: 'GlobalStandard'
    capacity: 30
  }
  properties: {
    model: {
      format: 'OpenAI'
      name: 'gpt-4.1-mini'
      version: '2025-04-14'
    }
  }
}

resource openAiUserRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (isFrontier && enableAzureOpenAI && assignRbacRoles) {
  name: guid(openAiAccount.id, managedIdentity.id, openAiUserRoleId)
  scope: openAiAccount
  properties: {
    roleDefinitionId: openAiUserRoleId
    principalId: managedIdentity.?properties.principalId ?? ''
    principalType: 'ServicePrincipal'
  }
}

// 9b. Action Group & Three $0.00 Symptom-Based Azure Monitor Metric Alerts (3/10 monthly free series)
resource opsActionGroup 'Microsoft.Insights/actionGroups@2023-01-01' = if (isFrontier && !empty(budgetAlertEmails)) {
  name: actionGroupName
  location: 'global'
  properties: {
    groupShortName: 'argus-ops'
    enabled: true
    emailReceivers: [
      for (email, i) in budgetAlertEmails: {
        name: 'ops-${i}'
        emailAddress: email
        useCommonAlertSchema: true
      }
    ]
  }
}

resource alertHttp5xx 'Microsoft.Insights/metricAlerts@2018-03-01' = if (shouldDeploySymptomAlerts) {
  name: '${namePrefix}-alert-http5xx-${suffix}'
  location: 'global'
  properties: {
    description: 'ALARM #1 (3am Action): Sidecar HTTP 5xx/Emergency Halt > 3 in 5m. Run `python -B scripts/ops_control.py status` then `rollback` per OPERATIONS.md.'
    severity: 1
    enabled: true
    scopes: [
      containerAppTargetId
    ]
    evaluationFrequency: 'PT1M'
    windowSize: 'PT5M'
    criteria: {
      'odata.type': 'Microsoft.Azure.Monitor.SingleResourceMultipleMetricCriteria'
      allOf: [
        {
          name: 'Http5xxBurst'
          metricName: 'Requests'
          metricNamespace: 'Microsoft.App/containerApps'
          operator: 'GreaterThan'
          threshold: 3
          timeAggregation: 'Total'
          criterionType: 'StaticThresholdCriterion'
          dimensions: [
            {
              name: 'statusCodeCategory'
              operator: 'Include'
              values: [
                '5xx'
              ]
            }
          ]
        }
      ]
    }
    actions: [
      {
        actionGroupId: opsActionGroup.id
      }
    ]
  }
}

resource alertCrashLoop 'Microsoft.Insights/metricAlerts@2018-03-01' = if (shouldDeploySymptomAlerts) {
  name: '${namePrefix}-alert-restarts-${suffix}'
  location: 'global'
  properties: {
    description: 'ALARM #2 (3am Action): Sidecar RestartCount > 2 in 15m (crash-loop/OOM). Run `python -B scripts/ops_control.py rollback` per OPERATIONS.md.'
    severity: 1
    enabled: true
    scopes: [
      containerAppTargetId
    ]
    evaluationFrequency: 'PT5M'
    windowSize: 'PT15M'
    criteria: {
      'odata.type': 'Microsoft.Azure.Monitor.SingleResourceMultipleMetricCriteria'
      allOf: [
        {
          name: 'ContainerCrashLoop'
          metricName: 'RestartCount'
          metricNamespace: 'Microsoft.App/containerApps'
          operator: 'GreaterThan'
          threshold: 2
          timeAggregation: 'Total'
          criterionType: 'StaticThresholdCriterion'
        }
      ]
    }
    actions: [
      {
        actionGroupId: opsActionGroup.id
      }
    ]
  }
}

resource alertReplicaSaturation 'Microsoft.Insights/metricAlerts@2018-03-01' = if (shouldDeploySymptomAlerts) {
  name: '${namePrefix}-alert-replicas-${suffix}'
  location: 'global'
  properties: {
    description: 'ALARM #3 (3am Action): Sidecar Replicas >= 4 avg for 15m (saturation/cost burn). Run `python -B scripts/ops_control.py cost-forecast` per OPERATIONS.md.'
    severity: 2
    enabled: true
    scopes: [
      containerAppTargetId
    ]
    evaluationFrequency: 'PT5M'
    windowSize: 'PT15M'
    criteria: {
      'odata.type': 'Microsoft.Azure.Monitor.SingleResourceMultipleMetricCriteria'
      allOf: [
        {
          name: 'ReplicaSaturation'
          metricName: 'Replicas'
          metricNamespace: 'Microsoft.App/containerApps'
          operator: 'GreaterThanOrEqual'
          threshold: 4
          timeAggregation: 'Average'
          criterionType: 'StaticThresholdCriterion'
        }
      ]
    }
    actions: [
      {
        actionGroupId: opsActionGroup.id
      }
    ]
  }
}

// 10. Conditional Azure Cost Management Budget Guard (<= $95 in frontier-100usd, $1 in always-free)
resource costBudget 'Microsoft.Consumption/budgets@2023-05-01' = if (!empty(budgetAlertEmails)) {
  name: '${namePrefix}-monthly-${effectiveBudgetUsd}usd-guard'
  properties: {
    category: 'Cost'
    amount: effectiveBudgetAmount
    timeGrain: 'Monthly'
    timePeriod: {
      startDate: budgetStartDate
    }
    notifications: {
      Actual_GreaterThan_50_Percent: {
        enabled: true
        operator: 'GreaterThan'
        threshold: 50
        thresholdType: 'Actual'
        contactEmails: budgetAlertEmails
      }
      Actual_GreaterThan_80_Percent: {
        enabled: true
        operator: 'GreaterThan'
        threshold: 80
        thresholdType: 'Actual'
        contactEmails: budgetAlertEmails
      }
      Forecasted_GreaterThan_90_Percent: {
        enabled: true
        operator: 'GreaterThan'
        threshold: 90
        thresholdType: 'Forecasted'
        contactEmails: budgetAlertEmails
      }
      Actual_GreaterThan_100_Percent: {
        enabled: true
        operator: 'GreaterThanOrEqualTo'
        threshold: 100
        thresholdType: 'Actual'
        contactEmails: budgetAlertEmails
      }
    }
  }
}

@description('Active deployment FinOps profile.')
output activeDeploymentProfile string = deploymentProfile

@description('Deployed Azure Container App name (empty when deployContainerApp is false).')
output containerAppName string = deployContainerApp ? containerApp.name : ''

@description('Deployed Azure Container App FQDN (empty when deployContainerApp is false).')
output sidecarFqdn string = deployContainerApp ? (containerApp.?properties.configuration.ingress.fqdn ?? '') : ''

@description('Deployed Azure Container App HTTPS URL (empty when deployContainerApp is false).')
output sidecarHttpsUrl string = deployContainerApp ? 'https://${containerApp.?properties.configuration.ingress.fqdn ?? ''}' : ''

@description('Deployed Azure Static Web App name.')
output staticWebAppName string = staticWebApp.name

@description('Deployed Azure Static Web App default hostname.')
output swaDefaultHostname string = staticWebApp.properties.defaultHostname

@description('Deployed Azure Static Web App HTTPS URL.')
output swaHttpsUrl string = 'https://${staticWebApp.properties.defaultHostname}'

@description('Deployed Azure Key Vault URI (empty in always-free profile).')
output keyVaultUri string = isFrontier ? (keyVault.?properties.vaultUri ?? '') : ''

@description('Deployed Azure OpenAI endpoint URI (empty when disabled or always-free).')
output azureOpenAiEndpoint string = (isFrontier && enableAzureOpenAI) ? (openAiAccount.?properties.endpoint ?? '') : ''

@description('Deployed Azure Storage Account name (empty in always-free profile).')
output storageAccountName string = isFrontier ? storageAccount.name : ''

@description('Deployed User-Assigned Managed Identity resource ID (empty in always-free profile).')
output managedIdentityId string = isFrontier ? managedIdentity.id : ''

@description('Deployed User-Assigned Managed Identity client ID (empty in always-free profile).')
output managedIdentityClientId string = isFrontier ? (managedIdentity.?properties.clientId ?? '') : ''

@description('Deployed Azure Monitor Action Group resource ID (empty when alerts unconfigured).')
output opsActionGroupId string = (isFrontier && !empty(budgetAlertEmails)) ? opsActionGroup.id : ''
