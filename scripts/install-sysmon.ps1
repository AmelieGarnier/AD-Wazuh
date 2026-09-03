<#
    install-sysmon.ps1 - AD Detection Lab
    Telecharge Sysmon + une config, installe le service, verifie les logs.
    A executer dans une console PowerShell EN ADMINISTRATEUR sur WIN-CLIENT.

    Usage :
      .\install-sysmon.ps1                      # config SwiftOnSecurity par defaut
      .\install-sysmon.ps1 -ConfigPath .\sysmonconfig.xml   # config locale versionnee
#>
[CmdletBinding()]
param(
    [string]$WorkDir    = "C:\lab\sysmon",
    [string]$ConfigPath = ""
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
Set-Location $WorkDir

Write-Host "[*] Telechargement de Sysmon..."
Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile "$WorkDir\Sysmon.zip"
Expand-Archive "$WorkDir\Sysmon.zip" -DestinationPath $WorkDir -Force

if (-not $ConfigPath) {
    Write-Host "[*] Telechargement de la config SwiftOnSecurity..."
    $ConfigPath = "$WorkDir\sysmonconfig.xml"
    Invoke-WebRequest -Uri "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml" -OutFile $ConfigPath
}

Write-Host "[*] Installation de Sysmon avec $ConfigPath ..."
& "$WorkDir\Sysmon64.exe" -accepteula -i $ConfigPath

Write-Host "[*] Verification du service et des logs..."
Get-Service Sysmon64
Get-WinEvent -ListLog "Microsoft-Windows-Sysmon/Operational" | Select-Object LogName, RecordCount

# Provoque quelques evenements de test (EID 1 et 3)
whoami | Out-Null
Test-NetConnection 10.10.10.10 -Port 22 -WarningAction SilentlyContinue | Out-Null

Write-Host "[*] 5 derniers evenements Sysmon :"
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 5 |
    Format-Table TimeCreated, Id, @{n='Msg';e={$_.Message.Split("`n")[0]}} -AutoSize

Write-Host "[OK] Sysmon installe. Verifier que Sysmon64 est 'Running' ci-dessus."
