<#
    healthcheck-dc.ps1 - AD Detection Lab - vérification de l'état du contrôleur de domaine

    A exécuter sur SRV-AG (le DC) en administrateur. Lecture seule : ne modifie rien.
    Contrôle que l'état dont dépendent les détections AD est bien en place (miroir de setup-dc.ps1).
    Détecte les dérives classiques rencontrées en validation (audit désactivé, svc_sql repassé en AES).
#>
[CmdletBinding()]
param(
    [string]$ServiceAccount = "svc_sql"
)

$ok = $true
function Check($label, [bool]$cond, $detail=""){
    if ($cond) { Write-Host "[OK]   $label $detail" -ForegroundColor Green }
    else       { Write-Host "[FAIL] $label $detail" -ForegroundColor Red; $script:ok = $false }
}

Write-Host "=== Healthcheck DC (SRV-AG) ===`n"

# 1. Sous-catégories d'audit (par GUID)
$subcats = [ordered]@{
    "Kerberos Service Ticket Operations" = "{0CCE9240-69AE-11D9-BED3-505054503030}"
    "Kerberos Authentication Service"    = "{0CCE9242-69AE-11D9-BED3-505054503030}"
    "Directory Service Access"           = "{0CCE923B-69AE-11D9-BED3-505054503030}"
    "Credential Validation"              = "{0CCE923F-69AE-11D9-BED3-505054503030}"
    "Security Group Management"          = "{0CCE9237-69AE-11D9-BED3-505054503030}"
    "Logon"                              = "{0CCE9215-69AE-11D9-BED3-505054503030}"
    "Other Object Access Events (4698)"  = "{0CCE9227-69AE-11D9-BED3-505054503030}"
}
foreach ($name in $subcats.Keys) {
    $out = (& auditpol /get /subcategory:"$($subcats[$name])" 2>$null) | Out-String
    # PIEGE DE LOCALE : sur un Windows FR, "succès" s'affiche "Réussite" (et non "Succès"),
    # "échec" reste "Échec". Le prérequis de détection est l'audit en SUCCES (nos events sont
    # des succès) : on teste donc la présence d'un mot-clé de succès, toutes langues confondues.
    $success = $out -match '(?i)succ|ussite'          # Success / Succès / Réussite
    $failure = $out -match '(?i)failure|chec'          # Failure / Échec / échec (motif sans accent, robuste à l'encodage)
    $detail = if ($success -and $failure) { "(succès+échec)" } elseif ($success) { "(succès)" } else { "(aucun audit)" }
    Check "audit '$name'" ([bool]$success) $detail
}

# 2. svc_sql RC4-capable
try {
    $enc = (Get-ADUser $ServiceAccount -Properties "msDS-SupportedEncryptionTypes")."msDS-SupportedEncryptionTypes"
    # 4 = RC4 seul ; toute valeur incluant le bit 0x4 rend le Kerberoasting RC4 possible
    Check "$ServiceAccount RC4-capable (msDS-SupportedEncryptionTypes)" (($enc -band 4) -eq 4) "(valeur=$enc)"
} catch {
    Check "$ServiceAccount présent" $false "(compte introuvable)"
}

# 3. SPN présent sur le compte de service
try {
    $spn = (Get-ADUser $ServiceAccount -Properties servicePrincipalName).servicePrincipalName
    Check "$ServiceAccount possède un SPN (cible Kerberoasting)" ([bool]$spn) "($spn)"
} catch {}

Write-Host ""
if ($ok) { Write-Host "RESULTAT : DC prêt pour les scénarios AD." -ForegroundColor Green }
else     { Write-Host "RESULTAT : dérive détectée. Lancer .\setup-dc.ps1 pour corriger." -ForegroundColor Red }
