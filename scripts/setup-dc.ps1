<#
    setup-dc.ps1 - AD Detection Lab - configuration idempotente du contrôleur de domaine

    A exécuter sur SRV-AG (le DC) en administrateur. Idempotent : peut être relancé sans risque.
    Objectif : figer l'état dont dépendent les règles de détection, pour que le lab se redéploie
    sans re-diagnostiquer les dérives rencontrées en validation (cf. RUNBOOK §6.4, §7.2, §7.5, §7.6).

    Ce que le script garantit :
      1. Sous-catégories d'audit avancé activées PAR GUID (indépendant de la langue de l'OS -
         sur un Windows FR, les noms de sous-catégories sont traduits et "auditpol ... /subcategory:
         'Logon'" échoue). Sans ces audits, les 4662/4769/4698/... ne sont jamais générés.
      2. svc_sql RC4-capable (msDS-SupportedEncryptionTypes=4) : sinon le DC 2022 délivre de l'AES
         (0x12) et le Kerberoasting ne produit pas de ticket 0x17 -> règle 100130 muette (§7.2).

    Le script NE réalise aucune action offensive ; il prépare uniquement la télémétrie défensive.
#>
[CmdletBinding()]
param(
    [string]$ServiceAccount = "svc_sql"
)

$ErrorActionPreference = "Stop"
function Info($m){ Write-Host "[*] $m" -ForegroundColor Cyan }
function Ok($m){ Write-Host "[OK] $m" -ForegroundColor Green }
function Warn($m){ Write-Host "[!] $m" -ForegroundColor Yellow }

# --- 1. Audit avancé, par GUID (locale-indépendant) -------------------------------------------
# GUID standards Microsoft des sous-catégories d'audit (identiques quelle que soit la langue).
$subcats = [ordered]@{
    "Kerberos Service Ticket Operations (4769)" = "{0CCE9240-69AE-11D9-BED3-505054503030}"
    "Kerberos Authentication Service (4768)"    = "{0CCE9242-69AE-11D9-BED3-505054503030}"
    "Directory Service Access (4662)"           = "{0CCE923B-69AE-11D9-BED3-505054503030}"
    "Credential Validation (4776)"              = "{0CCE923F-69AE-11D9-BED3-505054503030}"
    "Security Group Management (4728/4732)"     = "{0CCE9237-69AE-11D9-BED3-505054503030}"
    "Logon (4624/4625)"                         = "{0CCE9215-69AE-11D9-BED3-505054503030}"
    "Other Object Access Events (4698)"         = "{0CCE9227-69AE-11D9-BED3-505054503030}"
}
Info "Activation des sous-catégories d'audit (Success + Failure), par GUID..."
foreach ($name in $subcats.Keys) {
    $guid = $subcats[$name]
    & auditpol /set /subcategory:"$guid" /success:enable /failure:enable | Out-Null
    if ($LASTEXITCODE -eq 0) { Ok "audit : $name" } else { Warn "échec auditpol pour $name ($guid)" }
}

# --- 2. Compte de service Kerberoastable (RC4) ------------------------------------------------
Info "Configuration de $ServiceAccount en RC4 (compte de service faible réaliste)..."
try {
    $u = Get-ADUser $ServiceAccount -Properties "msDS-SupportedEncryptionTypes","servicePrincipalName" -ErrorAction Stop
    Set-ADUser $ServiceAccount -Replace @{"msDS-SupportedEncryptionTypes"=4}
    $spn = ($u.servicePrincipalName | Select-Object -First 1)
    if (-not $spn) {
        Warn "$ServiceAccount n'a pas de SPN : ajout de MSSQLSvc/srv-ag.lab.local:1433 (cible Kerberoasting)."
        & setspn -s "MSSQLSvc/srv-ag.lab.local:1433" $ServiceAccount | Out-Null
        $spn = "MSSQLSvc/srv-ag.lab.local:1433"
    }
    Ok "$ServiceAccount RC4 (msDS-SupportedEncryptionTypes=4), SPN=$spn"
} catch {
    Warn "$ServiceAccount introuvable. Le créer d'abord (compte de service jetable) puis relancer."
}

# --- 3. Rappel SACL (audit 4662 pour la reconnaissance) ---------------------------------------
# La règle 100120 dépend d'une SACL d'audit sur les objets AD (sinon aucun 4662 n'est généré).
# Sa mise en place est détaillée en RUNBOOK §7.6 (System.DirectoryServices.ActiveDirectoryAuditRule
# + Set-Acl sur AD:\). Non automatisé ici pour éviter d'écraser une SACL existante par erreur.
Warn "SACL d'audit 4662 : vérifier/mettre en place manuellement (RUNBOOK §7.6) si la recon (100120) ne remonte pas."

# --- 4. Vérification finale intégrée (lecture seule) ------------------------------------------
# PIEGE DE LOCALE : sur un Windows FR, le succès s'affiche "Réussite" (pas "Succès"). On teste
# donc un motif tolérant, comme dans healthcheck-dc.ps1.
Write-Host "`n=== Vérification ===" -ForegroundColor Cyan
foreach ($name in $subcats.Keys) {
    $o = auditpol /get /subcategory:"$($subcats[$name])" | Out-String
    $s = [bool]($o -match '(?i)succ|ussite'); $f = [bool]($o -match '(?i)failure|[eé]chec')
    "{0,-42} succes={1} echec={2}" -f $name, $s, $f
}
try {
    $enc = (Get-ADUser $ServiceAccount -Properties "msDS-SupportedEncryptionTypes")."msDS-SupportedEncryptionTypes"
    "$ServiceAccount : enctype=$enc (4=RC4 OK)"
} catch {}

Write-Host "`n=== setup-dc terminé (relançable sans risque). Vérif détaillée : .\healthcheck-dc.ps1 ===" -ForegroundColor Green
