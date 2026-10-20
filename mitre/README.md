# Couverture MITRE ATT&CK — couche Navigator

`attack-navigator-layer.json` est une **couche de couverture** prête à charger dans le
[MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/). Elle montre d'un coup
d'œil, sur la matrice Enterprise, **toutes les techniques détectées par le lab** et *comment*
(custom / natif / documenté).

## Charger la couche

1. Ouvrir <https://mitre-attack.github.io/attack-navigator/>
2. **Open Existing Layer → Upload from local** → sélectionner `attack-navigator-layer.json`
3. La matrice s'affiche colorée.

## Légende

| Couleur | Signification |
|---------|---------------|
| 🟩 Vert (`#6b8e4e`) | Règle **custom** validée en live (`100xxx`) |
| 🟦 Bleu (`#3f6d8e`) | Couvert par le **ruleset natif** Wazuh (`60204`, `60159`, `92057`, `92213`) |
| 🟧 Ambre (`#c98a2e`) | **Documenté** — non détectable directement, défendu par le précurseur (Golden Ticket) |

## Techniques couvertes (15)

| Tactique | Technique | ID | Détection |
|----------|-----------|----|-----------|
| Discovery | Account Discovery | T1087 | `100120` |
| Credential Access | Kerberoasting | T1558.003 | `100130` |
| Credential Access | AS-REP Roasting | T1558.004 | `100131` |
| Credential Access | DCSync | T1003.006 | `100140` |
| Credential Access | LSASS Memory | T1003.001 | `100110` |
| Credential Access | Brute Force | T1110 | natif `60204` |
| Lateral Movement | Pass-the-Hash (candidat : logon NTLM réseau) | T1550.002 | `100160` |
| Lateral Movement | SMB / Admin Shares | T1021.002 | `100161` |
| Persistence | Scheduled Task | T1053.005 | `100170` |
| Persistence | Registry Run Keys | T1547.001 | `100171` |
| Persistence | Golden Ticket | T1558.001 | via précurseur `100140` |
| Privilege Escalation | Account Manipulation | T1098 | natif `60159` |
| Defense Evasion | Clear Windows Event Logs | T1070.001 | `100180` |
| Execution | PowerShell | T1059.001 | natif `92057` |
| Execution | User Execution: Malicious File | T1204.002 | natif `92213` |

Les **corrélations** (`100200/201/202`) ne mappent pas une technique unique ; elles relient
plusieurs de ces cases par fenêtre de temps (voir RUNBOOK §8).

> Cette couche est la **vitrine de couverture** du projet : à joindre au portfolio et à
> régénérer si de nouvelles règles sont ajoutées.
