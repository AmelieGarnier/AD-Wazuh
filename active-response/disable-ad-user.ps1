<#
    disable-ad-user.ps1 - Active Response Wazuh pour le lab AD.

    Réponse identité : sur une alerte AD haute sévérité (DCSync, corrélation), on désactive
    le compte incriminé sur le DC. C'est le pendant "identité" du blocage iptables réseau
    (RUNBOOK §9.5) : une attaque AD se neutralise en coupant le COMPTE, pas une IP.

    DÉPLOIEMENT : sur SRV-AG (le DC, qui a le module ActiveDirectory), dans
      C:\Program Files (x86)\ossec-agent\active-response\bin\disable-ad-user.ps1
    appelé par le wrapper disable-ad-user.cmd (Wazuh ne lance pas un .ps1 brut, cf. §9.7.1).
    Wazuh envoie l'alerte en JSON sur stdin ; on en extrait le compte et on agit.

    GARDE-FOU PAR RID (et NON par nom) :
      Conformément au principe "identifier par RID/SID, jamais par nom" (les groupes et comptes
      intégrés sont traduits/renommables : "Administrateur" vs "Administrator", un admin renommé,
      "Admins du domaine" vs "Domain Admins"...). On résout le compte -> SID -> RID et on refuse :
        - comptes machine (SID se terminant par $ / RID de machine) ;
        - RID utilisateur 500 (Administrateur intégré) et 502 (krbtgt) ;
        - membres d'un groupe à privilèges par RID : 512 (Domain Admins), 518 (Schema Admins),
          519 (Enterprise Admins), 520 (Group Policy Creator Owners), 544 (Administrators).

    LIMITE ASSUMÉE (à énoncer dans la doc) : un DCSync exige des droits de réplication, que
    portent justement les comptes privilégiés. Le garde-fou les protège donc de la désactivation
    automatique pour éviter un auto-DoS — ce qui veut dire que pour un DCSync réellement commis
    par un compte privilégié, la réponse automatique se limite à la notification + case TheHive ;
    la remédiation réelle est MANUELLE : couper le point d'appui de l'attaquant, faire tourner
    krbtgt DEUX fois (§7.3), investiguer. L'AR traite les comptes non privilégiés et sert de
    démonstration de la boucle de réponse, pas de remédiation complète d'un compromis AD.

    FAIL-SAFE : si la résolution AD échoue, on NE désactive PAS (on journalise et on sort).

    SÉCURITÉ : DRY_RUN=$true par défaut -> JOURNALISE sans exécuter. Passer AD_AR_ENFORCE=1
    pour appliquer réellement.
#>

$ErrorActionPreference = "Stop"
$DRY_RUN = -not ($env:AD_AR_ENFORCE -eq "1")
# Chemin FIXE : lance par Wazuh (SYSTEM) $env:TEMP = C:\Windows\Temp, lance a la main il
# pointerait sur le TEMP du profil -> deux journaux differents. Un seul fichier pour les deux cas.
$log = "$env:SystemRoot\Temp\wazuh-ad-response.log"

# RID protégés (par RID, jamais par nom)
$protectedUserRids  = @(500, 502)                 # Administrateur intégré, krbtgt
$protectedGroupRids = @(512, 518, 519, 520, 544)  # Domain/Schema/Enterprise Admins, GPO Creators, Administrators

function Log($m){ "$(Get-Date -Format o)  $m" | Out-File -FilePath $log -Append -Encoding UTF8 }
function Rid($sid){ try { [int](($sid.Value -split '-')[-1]) } catch { -1 } }

try {
    $raw = [Console]::In.ReadToEnd()
    Log "AR recu : $raw"
    $j = $raw | ConvertFrom-Json
    if ($j.command -and $j.command -ne 'add') { Log "commande '$($j.command)' ignoree"; exit 0 }

    $ev = $j.parameters.alert.data.win.eventdata
    $account = $ev.subjectUserName
    if (-not $account) { $account = $ev.targetUserName }
    if (-not $account) { Log "aucun compte dans l'alerte, abandon"; exit 0 }

    # Compte machine -> toujours protégé
    if ($account.EndsWith('$')) { Log "compte machine '$account' -> NON desactive (garde-fou)"; exit 0 }

    # Résolution AD : SID/RID + appartenance aux groupes privilégiés (par RID)
    Import-Module ActiveDirectory -ErrorAction Stop
    $u = Get-ADUser -Identity $account -Properties primaryGroupID -ErrorAction Stop
    $rid = Rid $u.SID

    $groupRids = @([int]$u.primaryGroupID)
    try { $groupRids += (Get-ADPrincipalGroupMembership $u | ForEach-Object { Rid $_.SID }) } catch {
        Log "ERREUR resolution groupes de '$account' : $_ -> fail-safe, NON desactive"; exit 1
    }

    $protectedByRid = ($protectedUserRids -contains $rid) -or
                      (($groupRids | Where-Object { $protectedGroupRids -contains $_ }).Count -gt 0)

    if ($protectedByRid) {
        Log "compte protege par RID (user RID=$rid, groupes=$($groupRids -join ',')) '$account' -> NON desactive (garde-fou)"
        exit 0
    }

    if ($DRY_RUN) {
        Log "[DRY-RUN] desactiverait le compte '$account' (RID $rid, non privilegie). Mettre AD_AR_ENFORCE=1 pour appliquer."
    } else {
        Disable-ADAccount -Identity $u
        Log "[ENFORCE] compte '$account' (RID $rid) DESACTIVE suite a l'alerte $($j.parameters.alert.rule.id)."
    }
    exit 0
} catch {
    Log "ERREUR (fail-safe, aucun compte desactive): $_"
    exit 1
}
