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
    $out = & auditpol /get /subcategory:"$($subcats[$name])" 2>$null
    # "Success and Failure" (EN) ou "Succès et échec" (FR) : on teste la présence des deux mots-clés génériques
    $enabled = ($out -match "Success" -and $out -match "Failure") -or ($out -match "Succès" -and $out -match "échec")
    Check "audit '$name'" ([bool]$enabled)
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
