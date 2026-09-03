<#
    validate-pipeline.ps1 - AD Detection Lab
    Verifie de bout en bout que l'endpoint est pret : Sysmon + agent Wazuh + connectivite.
    A executer sur WIN-CLIENT (ou SRV-AG) en administrateur.
    Miroir cote client de la checklist de validation globale du RUNBOOK (section 8).
#>
[CmdletBinding()]
param(
    [string]$WazuhManager = "10.10.10.10"
)

$ok = $true
function Check($label, [bool]$cond) {
    if ($cond) { Write-Host "[OK]   $label" -ForegroundColor Green }
    else       { Write-Host "[FAIL] $label" -ForegroundColor Red; $script:ok = $false }
}

Write-Host "=== Validation du pipeline de detection ===`n"

# 1. Service Sysmon
$sysmon = Get-Service Sysmon64 -ErrorAction SilentlyContinue
Check "Service Sysmon64 en cours d'execution" ($sysmon -and $sysmon.Status -eq 'Running')

# 2. Journal Sysmon alimente
$log = Get-WinEvent -ListLog "Microsoft-Windows-Sysmon/Operational" -ErrorAction SilentlyContinue
Check "Journal Sysmon present et non vide" ($log -and $log.RecordCount -gt 0)

# 3. Service agent Wazuh
$wazuh = Get-Service WazuhSvc -ErrorAction SilentlyContinue
Check "Service WazuhSvc en cours d'execution" ($wazuh -and $wazuh.Status -eq 'Running')

# 4. Connectivite vers le manager (port 1514)
$tcp = Test-NetConnection $WazuhManager -Port 1514 -WarningAction SilentlyContinue
Check "Connectivite TCP 1514 vers $WazuhManager" ($tcp.TcpTestSucceeded)

# 5. Bloc localfile Sysmon present dans ossec.conf
$conf = "C:\Program Files (x86)\ossec-agent\ossec.conf"
$hasSysmon = (Test-Path $conf) -and (Select-String -Path $conf -Pattern "Microsoft-Windows-Sysmon/Operational" -Quiet)
Check "ossec.conf collecte le channel Sysmon" $hasSysmon

# 6. ossec.conf collecte AUSSI le canal System (7045 -> regle 100161, cf. RUNBOOK §7.4)
$hasSystem = (Test-Path $conf) -and (Select-String -Path $conf -Pattern "<location>System</location>" -Quiet)
Check "ossec.conf collecte le channel System (7045)" $hasSystem

# 7. Config Sysmon COMPLETE (piege recurrent : une config partielle ecrase les autres EID).
#    On dumpe la config active et on verifie qu'elle couvre a la fois LSASS (EID 10) et les
#    cles Run (EID 13) - les deux ont derive en cours de validation.
$svc = Get-CimInstance Win32_Service -Filter "Name='Sysmon64'" -ErrorAction SilentlyContinue
if ($svc) {
    $sysmonExe = $svc.PathName.Trim('"')
    $dump = & $sysmonExe -c 2>$null | Out-String
    Check "Config Sysmon surveille LSASS (ProcessAccess EID 10)" ($dump -match '(?i)lsass')
    Check "Config Sysmon surveille les cles Run (RegistryEvent EID 13)" ($dump -match '(?i)CurrentVersion\\Run')
} else {
    Check "Binaire Sysmon64 localisable pour dump config" $false
}

Write-Host ""
if ($ok) { Write-Host "RESULTAT : endpoint pret. Verifier cote serveur : agent_control -l" -ForegroundColor Green }
else     { Write-Host "RESULTAT : au moins un point en echec, voir RUNBOOK section 9 (depannage)." -ForegroundColor Red }
