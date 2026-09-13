# Captures d'écran à prendre

Liste des captures référencées par `[CAPTURE]` dans le runbook, avec ce qu'il faut cadrer
et où l'insérer dans le guide publié. Nommer les fichiers dans l'ordre pour un montage
simple (`01-...png`, `02-...png`).

| Fichier | Contenu à cadrer | Emplacement dans le guide |
|---------|------------------|---------------------------|
| `01-virtualisation-bios.png` | BIOS/UEFI ou sortie montrant VT‑x/AMD‑V actif | Section 1 (Préparation) |
| `02-inventaire-vm.png` | Liste des VM dans Proxmox/VirtualBox (RAM, réseau) | Section 2 (Infrastructure) |
| `03-sysmon-service-events.png` | `Get-Service Sysmon64` + 5 événements Sysmon récents | Section 3 (Sysmon) |
| `04-wazuh-dashboard-home.png` | Page d'accueil du dashboard après login | Section 4 (Wazuh) |
| `05-discover-sysmon-channel.png` | Discover filtré sur le channel Sysmon | Section 4.3 |
| `06-alerte-100100.png` | Alerte PowerShell encodé, commandLine décodée | Section 5.1 |
| `07-alerte-100110.png` | Alerte accès LSASS niveau 13 | Section 5.2 |
| `08-auditpol-4768.png` | Sortie `auditpol /get` + event 4768 dans Wazuh | Section 6.3 (AD) |
| `08b-sacl-audit-4662.png` | `Get-Acl -Audit` montrant l'entrée d'audit (Tout le monde / ReadProperty,WriteProperty,ExtendedRight / All / Success) | Section 6.4 (prérequis SACL, §7.6) |
| `09-alerte-kerberoasting.png` | Alerte 100130, `ticketEncryptionType: 0x17`, `serviceName: svc_sql` | Section 7.2 |
| `10-alerte-dcsync.png` | Alerte 100140, `subjectUserName: test-dcsync`, GUID de réplication | Section 7.3 |
| `11-correlation-100202.png` | **Pièce maîtresse** : alerte 100202 (DCSync→persistence), niveau 15, double MITRE T1003.006+T1098 | Section 8.2 |
| `11b-correlation-100200.png` | Alerte 100200 (recon→Kerberoasting), niveau 14, double MITRE T1087+T1558.003 | Section 8.2 |
| `11c-correlation-100201.png` | Alerte 100201 (Kerberoasting→mouvement latéral), niveau 14, double MITRE T1558.003+T1550.002 | Section 8.2 |
| `12-defender-lsass-block.png` | Notification « Menaces détectées » + erreur `procdump` — Defender bloque le dump LSASS (défense en profondeur) | Section 5.5 |
| `13-alerte-60159-groupe.png` | Alerte native 60159 « Domain Admins Group Changed », `targetSid …-512`, membre `test-dcsync` | Section 5.4 / 7.5 |
| `13b-alerte-100171-clerun.png` | Alerte 100171 (clé Run) niveau 8, `targetObject …\CurrentVersion\Run\…`, T1547.001 — custom réhaussant la native 92300 | Section 7.5 |
| `13c-alerte-100160-ntlm.png` | Alerte 100160 (mouvement latéral) niveau 8, `logonType 3`, `authenticationPackageName NTLM`, `targetUserName Administrateur`, T1550.002 | Section 7.4 |
| `13d-alerte-100161-psexesvc.png` | Alerte 100161 (service PsExec) niveau 10, `serviceName PSEXESVC`, canal System, T1021.002 | Section 7.4 |
| `14-alerte-60204-bruteforce.png` | Alerte native 60204 « Multiple Windows Logon Failures » niveau 10, agent SRV-AG, T1110 | Section 7.8 |
| `15-alerte-100131-asrep.png` | Alerte 100131 (AS-REP Roasting) niveau 12, `preAuthType=0`, `targetUserName=svc_asrep`, T1558.004 | Section 7.8 |
| `16-alerte-100180-logclear.png` | Alerte 100180 (effacement journal Security) niveau 12, EID 1102, T1070.001 | Section 7.8 |
| `17-mitre-navigator-coverage.png` | Matrice MITRE ATT&CK Navigator colorée (couverture du lab : custom / natif / documenté) | Section 8.5 |
| `18-soar-ad-thehive-case.png` | Case TheHive créé automatiquement sur alerte DCSync (chaîne SOAR AD) + log DRY-RUN de la réponse | Section 9.7 |
| `14-securityevents-volumetrie.png` | Tableau de bord Security events (volumétrie des tests) | Section 8 (validation) |
| `15-snapshot-etat-propre.png` | Interface snapshots « état propre instrumenté » | Section 16 (nettoyage) |

Ne pas committer de captures contenant des mots de passe, tokens ou informations
sensibles. Flouter les identifiants réels le cas échéant.
