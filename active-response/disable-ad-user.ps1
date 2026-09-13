<#
    disable-ad-user.ps1 - Active Response Wazuh pour le lab AD.

    Réponse identité : sur une alerte AD haute sévérité (DCSync, corrélation), on désactive
    le compte incriminé sur le DC. C'est le pendant "identité" du blocage iptables déjà en place
    pour les attaques réseau (RUNBOOK §9.5) : une attaque AD se neutralise en coupant le COMPTE,
    pas une IP.

    DÉPLOIEMENT : sur SRV-AG (le DC, qui a le module ActiveDirectory), dans
      C:\Program Files (x86)\ossec-agent\active-response\bin\disable-ad-user.ps1
    Déclenché soit par Wazuh directement (<active-response>, voir ad-soar.conf), soit par
    Shuffle via l'API Wazuh /active-response (chaîne SOAR, voir README).

    Wazuh envoie l'alerte en JSON sur stdin. Le script en extrait le compte
    (subjectUserName pour un 4662/DCSync) et agit.

    SÉCURITÉ : DRY_RUN=$true par défaut -> il JOURNALISE l'action sans l'exécuter. Passer à
    $false (ou variable d'env AD_AR_ENFORCE=1) pour désactiver réellement le compte. Ne jamais
    cibler les comptes protégés (krbtgt, Administrateur, comptes machine en $).
#>

$ErrorActionPreference = "Stop"
$DRY_RUN = -not ($env:AD_AR_ENFORCE -eq "1")
$log = "$env:TEMP\wazuh-ad-response.log"
$protected = @('krbtgt','Administrateur','Administrator','SRV-AG$')

function Log($m){ "$(Get-Date -Format o)  $m" | Out-File -FilePath $log -Append -Encoding UTF8 }

try {
    $raw = [Console]::In.ReadToEnd()
    Log "AR reçu : $raw"
    $j = $raw | ConvertFrom-Json
    if ($j.command -and $j.command -ne 'add') { Log "commande '$($j.command)' ignorée"; exit 0 }

    $ev = $j.parameters.alert.data.win.eventdata
    $account = $ev.subjectUserName
    if (-not $account) { $account = $ev.targetUserName }
    if (-not $account) { Log "aucun compte dans l'alerte, abandon"; exit 0 }

    if ($protected -contains $account -or $account.EndsWith('$')) {
        Log "compte protégé '$account' -> NON désactivé (garde-fou)"; exit 0
    }

    if ($DRY_RUN) {
        Log "[DRY-RUN] désactiverait le compte '$account' (Disable-ADAccount). Mettre AD_AR_ENFORCE=1 pour appliquer."
    } else {
        Import-Module ActiveDirectory -ErrorAction Stop
        Disable-ADAccount -Identity $account
        Log "[ENFORCE] compte '$account' DÉSACTIVÉ suite à l'alerte $($j.parameters.alert.rule.id)."
    }
    exit 0
} catch {
    Log "ERREUR: $_"
    exit 1
}
