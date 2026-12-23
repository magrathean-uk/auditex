param(
  [Parameter(Mandatory)][string]$ConfigPath,
  [string]$RunName,
  [string]$RunDirectory,
  [switch]$DryRun,
  [switch]$DisableSecurityDefaults
)

. "$PSScriptRoot/00-shared.ps1" -ConfigPath $ConfigPath -RunName $RunName -RunDirectory $RunDirectory
Initialize-BootstrapSession -ConfigPath $ConfigPath -RunName $RunName -RunDirectory $RunDirectory | Out-Null
$cfg = $global:BootstrapSession.Config
if ($DryRun) {
  Write-BootstrapEvent -Message "auth.skipped" -Status "success" -Step "security" -Details @{reason = "dry-run"}
} else {
  Connect-BootstrapGraph
}

$policyPath = Join-Path (Split-Path $PSScriptRoot -Parent) "policies/entra"
$templates = Get-ChildItem -Path $policyPath -Filter *.json -File | Sort-Object Name | Select-Object -ExpandProperty Name

if (-not $DryRun) {
  $configuredGroups = @{
    ALL_USERS_GROUP_ID = $cfg.groupNames.allUsers
    ADMINS_GROUP_ID = $cfg.groupNames.admins
    BREAKGLASS_GROUP_ID = $cfg.groupNames.breakGlass
    REPORTING_GROUP_ID = $cfg.groupNames.reporting
  }
  $defaultsUri = "https://graph.microsoft.com/v1.0/policies/identitySecurityDefaultsEnforcementPolicy"

  $reportOnlyPolicies = @()
  $enforcedPolicies = @()
  $unresolved = @()
  foreach ($template in $templates) {
    $raw = Get-Content (Join-Path $policyPath $template) -Raw
    $missing = @()
    foreach ($token in @([regex]::Matches($raw, "\{\{([A-Za-z0-9_]+)\}\}") | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)) {
      # Any other placeholder is a group's display name with "_" for "-", as in {{GROUP_SG_RISK_OVERSHARE_01}}.
      $groupName = if ($configuredGroups.ContainsKey($token)) { $configuredGroups[$token] } else { ($token -replace "^GROUP_", "").Replace("_", "-") }
      $groupId = Get-GroupId -DisplayName $groupName
      if ($groupId) { $raw = $raw.Replace("{{$token}}", $groupId) } else { $missing += $groupName }
    }
    if ($missing.Count -gt 0) {
      Write-BootstrapEvent -Message "ca.policy.skipped.missingGroup" -Status "warn" -Step "security" -Details @{file=$template; groups=$missing}
      $unresolved += $template
      continue
    }
    $payload = $raw | ConvertFrom-Json
    if ($payload.state -eq "reportOnly") {
      $payload.state = "enabledForReportingButNotEnforced"
    }
    if ($payload.state -eq "enabledForReportingButNotEnforced" -or $payload.state -eq "disabled") {
      $reportOnlyPolicies += $payload
    } else {
      $enforcedPolicies += $payload
    }
  }

  # Returns whether the policy is there with the state that its template asks for.
  function Ensure-CaPolicy {
    param([psobject]$Payload)
    $existing = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies?`$filter=displayName eq '$($Payload.displayName.Replace("'", "''"))'" -OutputType PSObject |
      Select-Object -ExpandProperty Value |
      Where-Object displayName -eq $Payload.displayName |
      Select-Object -First 1
    if ($existing) {
      Write-BootstrapEvent -Message "ca.policy.exists" -Status "success" -Step "security" -Details @{policy=$Payload.displayName}
      return $existing.state -eq $Payload.state
    }
    Invoke-BootstrapCommand -Name "create-ca-$($Payload.displayName)" -Module "graph" -Step "security" -Action {
      Invoke-MgGraphRequest -Method POST -Uri "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies" -Body ($Payload | ConvertTo-Json -Depth 20)
    } | Out-Null
    return $true
  }

  # These work beside the security defaults, so they go first: a tenant or session that takes no Conditional Access
  # policy stops the step here, with the defaults still on.
  foreach ($payload in $reportOnlyPolicies) {
    Ensure-CaPolicy -Payload $payload | Out-Null
  }

  $defaultsOn = $false
  $switchedOff = $false
  if ($enforcedPolicies.Count -gt 0) {
    $defaultsOn = [bool](Invoke-MgGraphRequest -Method GET -Uri $defaultsUri -OutputType PSObject).isEnabled
    Write-BootstrapEvent -Message "security.defaults.detected" -Status "success" -Step "security" -Details @{isEnabled=$defaultsOn}
    if ($defaultsOn -and $DisableSecurityDefaults -and $unresolved.Count -eq 0) {
      $switchedOff = $true
    } elseif ($defaultsOn) {
      Write-BootstrapEvent -Message "security.defaults.blocking" -Status "warn" -Step "security" -Details @{policies=@($enforcedPolicies | ForEach-Object { $_.displayName })}
    }
  }

  if (-not $defaultsOn -or $switchedOff) {
    $enforcedInPlace = $false
    try {
      if ($switchedOff) {
        Invoke-BootstrapCommand -Name "disable-security-defaults" -Module "graph" -Step "security" -Action {
          Invoke-MgGraphRequest -Method PATCH -Uri $defaultsUri -Body '{"isEnabled":false}'
        } | Out-Null
      }
      foreach ($payload in $enforcedPolicies) {
        if (Ensure-CaPolicy -Payload $payload) { $enforcedInPlace = $true }
      }
    } finally {
      if ($switchedOff -and -not $enforcedInPlace) {
        Invoke-BootstrapCommand -Name "restore-security-defaults" -Module "graph" -Step "security" -Action {
          Invoke-MgGraphRequest -Method PATCH -Uri $defaultsUri -Body '{"isEnabled":true}'
        } | Out-Null
      }
    }
  }

  if ($unresolved.Count -gt 0) {
    throw "The security baseline is incomplete: these Conditional Access policies name a group that was not found: $($unresolved -join ', '). Run identities first."
  }

  Write-BootstrapEvent -Message "secure.baseline.pim" -Status "warn" -Step "security" -Details @{
    note = "Enable Entra PIM eligibility for admin groups manually (Global/Privileged roles) in portal or Microsoft Graph privileged-access flows."
  }
} else {
  Write-BootstrapEvent -Message "security.dryrun" -Status "success" -Step "security" -Details @{templates=$templates.Count}
}

End-BootstrapSession
