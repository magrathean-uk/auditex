param(
  [Parameter(Mandatory)][string]$ConfigPath,
  [string]$TenantName,
  [switch]$RunApps = $true,
  [switch]$RunIdentity = $true,
  [switch]$RunLicensing = $true,
  [switch]$RunExchange = $true,
  [switch]$RunTeams = $true,
  [switch]$RunSharepoint = $true,
  [switch]$RunSampleData = $true,
  [switch]$RunSecurity = $true,
  [switch]$RunEvidence = $false,
  [switch]$DryRun,
  [string]$RunName = "",
  [string]$AuditClientId = "",
  [string]$AuditCertificatePath = "",
  [string]$AuditCertificateThumbprint = "",
  [string]$AuditCertificatePasswordEnv = "",
  [string]$AuditCertificatePasswordFile = ""
)

if ($RunEvidence -and -not $DryRun -and (-not $AuditClientId -or -not $AuditCertificatePath -or -not $AuditCertificateThumbprint)) {
  throw "-RunEvidence needs the reader app with its certificate: pass -AuditClientId, -AuditCertificatePath and -AuditCertificateThumbprint. Nothing was written."
}

if ($AuditCertificatePasswordEnv -and $AuditCertificatePasswordFile) {
  throw "Pass only one of -AuditCertificatePasswordEnv and -AuditCertificatePasswordFile. Nothing was written."
}

$scripts = @()

if ($RunApps) { $scripts += "01-create-workload-apps.ps1" }
if ($RunIdentity) { $scripts += "02-seed-identities-groups.ps1" }
# The security step needs the groups of the identity step and comes before the steps that fill the tenant.
if ($RunSecurity) { $scripts += "08-secure-baseline.ps1" }
if ($RunLicensing) { $scripts += "03-seed-licenses.ps1" }
if ($RunExchange) { $scripts += "04-seed-exchange.ps1" }
if ($RunTeams) { $scripts += "05-seed-teams.ps1" }
if ($RunSharepoint) { $scripts += "06-seed-sharepoint-intune.ps1" }
if ($RunSampleData) { $scripts += "07-seed-sample-data.ps1" }
if ($RunEvidence) { $scripts += "09-collect-evidence.ps1" }

$sharedConfig = Get-Content -Path $ConfigPath -Raw | ConvertFrom-Json
if (-not $sharedConfig.tenant.tenantName) {
  throw "tenant.tenantName is required in config."
}

$runName = if ($RunName) { $RunName } else { "bootstrap-{0}" -f (Get-Date -Format "yyyyMMdd_HHmmss") }
$runDirectory = Join-Path $PSScriptRoot "runs/$runName"
if (-not (Test-Path $runDirectory)) { New-Item -Path $runDirectory -ItemType Directory -Force | Out-Null }

$runtimeConfigPath = $ConfigPath
if ($TenantName) {
  $sharedConfig.tenant.tenantName = $TenantName
  $runtimeConfigPath = Join-Path $runDirectory "config.runtime.json"
  $sharedConfig | ConvertTo-Json -Depth 20 | Set-Content -Path $runtimeConfigPath -NoNewline
}

# The ID tells the steps of this run from the records that an earlier run left in the same folder.
$global:BootstrapInvocationId = [guid]::NewGuid().ToString()
try {
  foreach ($script in $scripts) {
    $path = Join-Path $PSScriptRoot "scripts/$script"
    $options = @{}
    if ($script -eq "09-collect-evidence.ps1") {
      $options = @{
        AuditClientId = $AuditClientId
        AuditCertificatePath = $AuditCertificatePath
        AuditCertificateThumbprint = $AuditCertificateThumbprint
        AuditCertificatePasswordEnv = $AuditCertificatePasswordEnv
        AuditCertificatePasswordFile = $AuditCertificatePasswordFile
      }
    }
    if (Test-Path $path) {
      & $path -ConfigPath $runtimeConfigPath -RunName $runName -RunDirectory $runDirectory -DryRun:$DryRun @options
    }
  }
} finally {
  Remove-Variable -Name BootstrapInvocationId -Scope Global
}
