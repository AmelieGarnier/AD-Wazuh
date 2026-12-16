# AD Detection Lab — Windows • Sysmon • Wazuh • Active Directory

Lab de detection engineering **défensif** : instrumenter des postes Windows avec **Sysmon** et
l'audit avancé, centraliser les événements dans **Wazuh**, écrire et valider des **règles de
détection Active Directory** attaque par attaque, **corréler** les chaînes, puis brancher une
**réponse encadrée** (Active Response + SOAR Shuffle / TheHive). Environnement isolé, comptes
jetables, techniques jouées uniquement pour prouver la détection.

## Documentation

| Document | Contenu |
|---|---|
| 📕 [`docs/detection-active-directory.docx`](docs/detection-active-directory.docx) | Documentation complète (FR) : démarche, règles, captures de validation, schémas |
| 📘 [`docs/AG_Active-Directory-Detection.docx`](docs/AG_Active-Directory-Detection.docx) | Même documentation en anglais |
| 📗 [`RUNBOOK.md`](RUNBOOK.md) | Runbook opérationnel : chaque commande, chaque incident et sa résolution |

## Architecture

![Architecture complète du lab](docs/img/architecture.png)

| VM | OS | vCPU / RAM | IP | Rôle |
|---|---|---|---|---|
| `WIN-CLIENT` | Windows 11 (hôte `WIN11`) | 2 / 4 Go | 10.10.10.100-200 (DHCP) | Poste supervisé : Sysmon + agent Wazuh |
| `SRV-AG` | Windows Server 2022 | 2 / 4 Go | 10.10.10.5 | Contrôleur de domaine `lab.local`, DNS, DHCP, audit avancé |
| `WAZUH` | Ubuntu Server 22.04 | 2 / 6 Go | 10.10.10.10 | SIEM (manager, indexer, dashboard) + capteur Suricata |
| `SOAR` | Debian (Docker) | 2 / 4 Go | 10.10.10.15 | Shuffle, TheHive 4, Cortex 3 |
| `ZABBIX` | Debian 13 | 4 / 4-8 Go | 10.10.10.20 | Supervision de la plateforme (Zabbix 7.0) |

## Couverture et validation

Chaque détection a été déclenchée par une attaque rejouée dans le lab et l'alerte observée.

| Technique | ATT&CK | Règle | Statut |
|---|---|---|---|
| Reconnaissance de l'annuaire | T1087 | `100120` | ✅ |
| Kerberoasting | T1558.003 | `100130` | ✅ |
| AS-REP Roasting | T1558.004 | `100131` | ✅ |
| DCSync | T1003.006 | `100140` | ✅ |
| Vol de mémoire LSASS | T1003.001 | `100110` | ✅ |
| Injection CreateRemoteThread | T1055 | `100111` | ✅ |
| Logon réseau NTLM (candidat PtH) | T1550.002 | `100160` | ✅ |
| Service de type PsExec | T1021.002 | `100161` (réhausse `61138`) | ✅ |
| Tâche planifiée | T1053.005 | `100170` | ✅ |
| Clé Run | T1547.001 | `100171` (réhausse `92300`) | ✅ |
| Effacement du journal Security | T1070.001 | `100180` (réhausse `63103`) | ✅ |
| Scan de ports interne (Suricata) | T1046 | `100190` | ✅ |
| PowerShell encodé · bruteforce · ajout Domain Admins | T1059.001 · T1110 · T1098 | natives `92057` · `60204` · `60159` | ✅ |
| Golden Ticket | T1558.001 | précurseur DCSync `100140` | 📄 documenté |

**Corrélations.** Trois chaînes sont corrélées dans Wazuh (`100200` recon → Kerberoasting,
`100201` Kerberoasting → latéral, `100202` DCSync → persistance, niveaux 14 à 15). La chaîne
multi-sources réseau ↔ endpoint (`100203`) ne se forme pas dans le moteur de règles (deux agents,
champs d'IP différents) : elle est **réalisée et validée dans Shuffle**, une paire scan + logon
NTLM depuis la même IP ouvrant un seul case TheHive.

![Chaîne d'attaque AD et corrélation des règles](docs/img/correlation-chaines.png)

![Corrélation réseau ↔ endpoint portée par Shuffle](docs/img/correlation-soar.png)

**Réponse.** Les alertes de niveau 15 (`100140`, `100202`) déclenchent une Active Response
(`disable-ad-user`, en simulation par défaut) protégée par un garde-fou qui refuse tout compte
privilégié, et un triage SOAR (case TheHive + notification).

![Réponse à une alerte de niveau 15](docs/img/reponse-niveau-15.png)

## Enseignements

- **Le custom n'a de valeur que là où le natif est absent** : Active Directory et corrélation.
  Sur l'endpoint générique, les natives l'emportent ; une native trop discrète se **réhausse**
  via `if_sid` plutôt que d'être concurrencée.
- **Matcher par identifiant stable**, jamais par libellé traduit : groupes par RID, sous-catégories
  d'audit par GUID (environnement Windows en français).
- **La donnée arrive presque toujours, c'est la règle qui vise mal** : mauvais champ, mauvais
  canal, audit absent. On vérifie d'abord que l'événement source existe.

## Structure du dépôt

```
AD-Wazuh/
├── README.md
├── RUNBOOK.md                      # Runbook opérationnel exécutable
├── docs/
│   ├── detection-active-directory.docx      # Documentation FR
│   ├── AG_Active-Directory-Detection.docx   # Documentation EN
│   └── img/                        # Schémas utilisés dans ce README
├── wazuh/
│   ├── rules/local_rules.xml       # Règles custom (100100 → 100203)
│   └── agent/ossec.conf.snippet    # Collecte des canaux Sysmon / Security
├── sysmon/sysmonconfig.xml         # Configuration Sysmon de référence
├── suricata/threshold.config       # Exclusion assumée (9000003 pour l'hôte d'administration)
├── scripts/                        # Install Sysmon, config DC idempotente, contrôles
├── dashboards/                     # Dashboard Wazuh importable + procédure
├── sigma/                          # Règles Sigma portables + convertisseur vers Wazuh
├── mitre/                          # Couche ATT&CK Navigator
└── active-response/                # Active Response, intégration SOAR, corrélation Shuffle
    └── shuffle/                    # Export nettoyé du workflow + script de nettoyage
```

## Périmètre et éthique

Lab **défensif** uniquement : réseau isolé, comptes jetables, machines qui m'appartiennent.
Les techniques offensives servent exclusivement à valider la détection.

## Licence

© 2026 Amélie Garnier. **Tous droits réservés.** Le contenu de ce dépôt et les deux documentations
(règles, scripts, configurations, schémas, captures, RUNBOOK, documents Word FR et EN) est
protégé par le droit d'auteur. Consultation autorisée pour évaluer le travail ; toute
reproduction, diffusion, modification ou réutilisation sans autorisation écrite est interdite.
Détails dans [LICENSE](LICENSE).
