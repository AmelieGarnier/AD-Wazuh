# Cas d'usage de détection

Classés Début / Intermédiaire / Avancé, avec les logs nécessaires, la règle d'appui et la
valeur démonstrative pour un portfolio SOC.

## Débutant

| Cas | Source / Event | Règle | Valeur démonstrative |
|-----|----------------|-------|----------------------|
| PowerShell encodé (`-EncodedCommand`) | Sysmon EID 1 | 100100 | Prouve la chaîne complète log → décodage → règle → alerte. Point de départ pédagogique. |
| Création de service suspect | Sysmon EID 1 (sc.exe / services.exe enfant) | 100101 | Persistance basique (T1543.003). |
| Exécution depuis un dossier temp/Downloads | Sysmon EID 1 (`Image` sous `\Temp\`) | 100102 | Comportement classique de dropper. |

## Intermédiaire

| Cas | Source / Event | Règle | Valeur démonstrative |
|-----|----------------|-------|----------------------|
| Accès mémoire LSASS | Sysmon EID 10 (`TargetImage=lsass.exe`, `GrantedAccess`) | 100110 | Vol d'identifiants (T1003.001), signature EDR de référence. |
| Reconnaissance de l'annuaire (type BloodHound / SharpHound) | Security 4662 (SACL), comptes machine exclus | 100120 | Tout accès annuaire par un compte réel (T1087) — signal large à trier ; le volume se lit sur le tableau de bord, pas dans la règle. |
| CreateRemoteThread (injection) | Sysmon EID 8 | 100111 | Injection de code (T1055). Groupe corrigé (`sysmon_event8`) + config Sysmon du poste rechargée (l'EID 8 n'était pas journalisé) ; validée en conditions réelles le 21/10/2026. |
| Requête DNS vers domaine anormal | Sysmon EID 22 | 100112 | Exfiltration/C2 par DNS (T1071.004). |

## Avancé (AD, V2)

| Cas | Source / Event | Règle | Valeur démonstrative |
|-----|----------------|-------|----------------------|
| Kerberoasting | Security 4769, `TicketEncryptionType=0x17` (RC4) | 100130 | Détection ciblée d'attaque AD (T1558.003). |
| DCSync | Security 4662 + GUID réplication `DS-Replication-Get-Changes` | 100140 | Attaque identité haut niveau (T1003.006). |
| Ajout à Domain Admins | Security 4728 / 4732 | 100150 | Élévation de privilèges (T1098). |
| Mouvement latéral (logon NTLM, candidat PtH) | Security 4624 type 3 NTLM | 100160 | Logon réseau NTLM à investiguer (T1550.002) — ne distingue pas un vrai PtH d'un `net use` avec mot de passe. |
| Installation de service à distance | Security 7045 / 4697 | 100161 | PsExec / mouvement latéral (T1021.002). |
| Persistence (tâche planifiée) | Security 4698 | 100170 | Maintien d'accès (T1053.005). |
| Persistence (clé Run) | Sysmon EID 13 | 100171 | Autostart (T1547.001). |
| Golden/forged ticket (indices) | Security 4768/4769 anomalies + 4624 | corrélation | Persistance AD avancée (T1558.001). |
| Chaînes corrélées | Règles composites | 100200/100201/100202 | Recon→Kerberoast, Kerberoast→latéral, DCSync→persist. |

## Mapping ATT&CK (synthèse)

| Technique ATT&CK | Cas d'usage | Règle |
|------------------|-------------|-------|
| T1059.001 PowerShell | PowerShell encodé | 100100 |
| T1003.001 LSASS Memory | Accès LSASS | 100110 |
| T1055 Process Injection | CreateRemoteThread | 100111 |
| T1087 Account Discovery | Reconnaissance annuaire (4662) | 100120 |
| T1558.003 Kerberoasting | Ticket RC4 | 100130 |
| T1003.006 DCSync | Réplication non‑DC | 100140 |
| T1098 Account Manipulation | Ajout Domain Admins | 100150 |
| T1550.002 Pass-the-Hash | Logon NTLM réseau (candidat) | 100160 |
| T1021.002 SMB/Remote Services | Service à distance | 100161 |
| T1053.005 Scheduled Task | Persistence tâche planifiée | 100170 |
| T1547.001 Registry Run Key | Persistence clé Run | 100171 |
| T1482 Domain Trust Discovery | Reconnaissance AD | 100120 |

## Statut de validation réelle (cf. RUNBOOK §5.4, §5.5, §7 et `docs/07-timeline.md`)

Important : les IDs ci-dessus sont les IDs **prévus**. En validation réelle, plusieurs cas
sont couverts par une **règle native de Wazuh** qui remplace la custom dans l'alerte finale.

| Cas | ID prévu | ID **réellement déclenché** | Statut |
|-----|----------|-----------------------------|--------|
| Reconnaissance AD | 100120 | `100120` | ✅ validé |
| Kerberoasting | 100130 | `100130` | ✅ validé |
| DCSync | 100140 | `100140` | ✅ validé (compte faible privilège) |
| Persistence tâche planifiée | 100170 | `100170` (escaladé `100202`) | ✅ validé — audit 4698 requis |
| Corrélation DCSync→persist | 100202 | `100202` | ✅ validé — pièce maîtresse |
| Ajout Domain Admins | 100150 | **`60159`** (native) | ✅ via native — custom en échec (nom FR vs SID) |
| PowerShell encodé | 100100 | **`92057`** (native) | ✅ via native — custom redondante |
| Dépôt fichier suspect | 100102 | **`92213`** (native) | ✅ via native |
| Accès LSASS | 100110 | **`100110`** (custom) | ✅ validé — après avoir levé Defender+Tamper+RunAsPPL et ajouté ProcessAccess lsass à Sysmon (§5.5) |
| Mouvement latéral | 100160/161 | — | ⛔ dette technique (durcissement DC) |

**Principe retenu** : réserver les règles custom aux cas **sans équivalent natif** (AD,
corrélation). Pour toute règle ciblant un groupe/compte AD connu, matcher par **SID/RID**
(indépendant de la langue), pas par nom localisé.

## Méthode commune de test

Pour chaque règle : déclencher l'événement de façon contrôlée (cf. runbook §5 et §7),
vérifier l'alerte dans **Security events** filtré sur `rule.id` (ou l'ID natif réellement
déclenché), capturer les champs signants, puis consigner la ligne « attaque → événement →
règle → capture » dans le tableau de preuves du dépôt. Pour valider la **logique** d'une règle
sans rejouer l'attaque (utile quand un contrôle défensif bloque l'action, ex. LSASS), utiliser
`/var/ossec/bin/wazuh-logtest` avec un log brut d'exemple.
