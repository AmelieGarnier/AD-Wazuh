@echo off
REM ============================================================================
REM  disable-ad-user.cmd - wrapper d'Active Response Wazuh (Windows)
REM
REM  POURQUOI CE FICHIER : sur un agent Windows, Wazuh (execd) lance l'executable
REM  nomme dans <executable> via CreateProcess. Un .ps1 n'est PAS un binaire
REM  executable -> CreateProcess echoue en silence et le script ne tourne jamais
REM  (symptome : aucun log ecrit, active-responses.log muet). On passe donc par
REM  ce wrapper .cmd, que Windows sait lancer, et qui appelle PowerShell.
REM
REM  stdin : Wazuh envoie l'alerte JSON sur stdin. `powershell -File` herite du
REM  stdin du .cmd, donc le [Console]::In.ReadToEnd() du .ps1 le recoit bien.
REM
REM  DEPLOIEMENT (sur SRV-AG, le DC) :
REM    C:\Program Files (x86)\ossec-agent\active-response\bin\disable-ad-user.cmd
REM    C:\Program Files (x86)\ossec-agent\active-response\bin\disable-ad-user.ps1
REM  Cote manager, <executable> doit pointer sur ce .cmd (voir ad-soar.conf).
REM ============================================================================
powershell.exe -ExecutionPolicy Bypass -NoProfile -NonInteractive -File "%~dp0disable-ad-user.ps1"
exit /b %errorlevel%
