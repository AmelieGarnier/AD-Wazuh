# Architecture du lab

## Schéma ASCII (V2 complète)

```
                          Hôte Windows (VirtualBox 7.x)
   +==========================================================================+
   |                                                                          |
   |   Réseau isolé « lab »  —  Host-Only vboxnet0  —  10.10.10.0/24         |
   |   (isolé ; carte NAT temporaire par VM pour les téléchargements)         |
   |                                                                          |
   |   +----------------------+        +-----------------------------+       |
   |   |  WIN-CLIENT          |        |  SRV-AG  (V2)               |       |
   |   |  Windows 10/11       |        |  Windows Server 2022        |       |
   |   |  10.10.10.100-200    |        |  10.10.10.5                 |       |
   |   |  (DHCP)              |        |                             |       |
   |   |                      |        |  - AD DS (lab.local)        |       |
   |   |  - Sysmon            |        |  - DNS + DHCP (du lab)      |       |
   |   |  - Agent Wazuh       |        |  - Audit avancé (auditpol)  |       |
   |   |  - Agent Zabbix      |        |  - Agent Wazuh              |       |
   |   |  - Journaux:         |        |  - Agent Zabbix             |       |
   |   |    Sysmon/Operational|        |  - Journal Security         |       |
   |   |    Security          |        |                             |       |
   |   +----------+-----------+        +--------------+--------------+       |
   |              |                                   |                      |
   |              |   eventchannel chiffré 1514/tcp   |                      |
   |              +----------------+   +--------------+                      |
   |                               v   v                                     |
   |                   +-------------------------------+                     |
   |                   |  WAZUH  10.10.10.10           |                     |
   |                   |  Ubuntu Server 22.04 LTS       |                    |
   |                   |                                |                    |
   |                   |  - wazuh-manager (règles)      |                    |
   |                   |  - wazuh-indexer (OpenSearch)  |                    |
   |                   |  - wazuh-dashboard (443)       |                    |
   |                   |  - Suricata (IDS)              |                    |
   |                   |  - Agent Zabbix                |                    |
   |                   +---------------+----------------+                    |
   |                                   |                                     |
   |   +-----------------------+       |       +-------------------------+  |
   |   |  SOAR   10.10.10.15   |<------+       |  ZABBIX  10.10.10.20    |  |
   |   |  Debian (Docker)      |               |  Debian 13 (Trixie)     |  |
   |   |                       |               |                         |  |
   |   |  - TheHive (9000)     |<--------------+  - Zabbix Server 7.0    |  |
   |   |  - Cortex (9001)      |   port 10050  |  - MariaDB              |  |
   |   |  - Shuffle (3443)     |   (agents)     |  - Frontend Apache/PHP  |  |
   |   |  - Agent Zabbix       |               |  - Alertes -> Discord   |  |
   |   +-----------------------+               +-------------------------+  |
   |                                   |                                     |
   |                                   v  HTTPS 443                          |
   |                          [ Poste analyste / navigateur ]                |
   +==========================================================================+
```

## VM et rôles

| VM | OS | vCPU | RAM | Disque | IP | Rôle |
|----|----|------|-----|--------|----|------|
| WAZUH | Ubuntu 22.04 | 2 | 6 Go | 60 Go | 10.10.10.10 | SIEM (manager + indexer + dashboard) + Suricata (IDS) |
| WIN-CLIENT | Win 10/11 | 2 | 4 Go | 50 Go | 10.10.10.100-200 (DHCP) | Endpoint supervisé (Sysmon + agent) |
| SRV-AG (V2) | WS 2022 | 2 | 4 Go | 50 Go | 10.10.10.5 | Contrôleur de domaine + DNS + DHCP + audit |
| SOAR | Debian (Docker) | 2 | 4 Go | 50 Go | 10.10.10.15 | TheHive + Cortex + Shuffle (réponse/orchestration) |
| ZABBIX | Debian 13 (Trixie) | 4 | 4-8 Go | 50 Go | 10.10.10.20 | Supervision (Zabbix Server 7.0 + MariaDB + frontend) |

> **VM dédiée, choix délibéré** : Zabbix tourne sur sa propre VM plutôt que d'être hébergé sur
> `SRV-AG` ou `WAZUH` — la supervision doit continuer à fonctionner même si l'une des VM
> supervisées tombe. La documentation initiale du projet mentionnait par erreur un hébergement
> sur `SRV-AG` ; corrigé dans ce document et dans le runbook après vérification de l'existant.

## Flux réseau

| Source | Destination | Port | Usage |
|--------|-------------|------|-------|
| Agents (WIN-CLIENT, SRV-AG) | WAZUH | 1514/tcp | Remontée d'événements (eventchannel) |
| Agents | WAZUH | 1515/tcp | Enrôlement initial |
| WIN-CLIENT (V2) | SRV-AG | 67-68 (DHCP), 53, 88, 389, 445, 464 | DHCP + DNS, Kerberos, LDAP, SMB (fonctionnement AD) |
| Analyste | WAZUH | 443/tcp | Dashboard Wazuh |
| (interne WAZUH) | localhost | 9200/tcp | API indexer |
| ZABBIX (Simple check) | WAZUH | 1514, 9200/tcp | Supervision port TCP wazuh-manager / wazuh-indexer |
| ZABBIX (Simple check) | SOAR | 9000, 9001, 3443/tcp | Supervision port TCP TheHive / Cortex / Shuffle |
| ZABBIX (Simple check) | SRV-AG | 389, 88, 445, 3268/tcp | Supervision port TCP LDAP / Kerberos / SMB / GC |
| Agents Zabbix (WAZUH, SOAR, SRV-AG) | ZABBIX | 10050/tcp (passif) | Collecte des métriques système (CPU/RAM/disque) |
| ZABBIX | Discord (Internet, via NAT temporaire) | 443/tcp (webhook) | Alertes en cas de déclenchement de trigger |
| Analyste | ZABBIX | 80/tcp | Frontend Zabbix (`http://10.10.10.20/zabbix`) |

## Choix d'architecture

- **Mono‑nœud Wazuh** : réutilisation directe du guide single‑node ; suffisant à l'échelle
  du lab. Pas de cluster indexer, pas de worker manager.
- **Réseau Host‑Only isolé** : indispensable pour jouer les scénarios offensifs de façon
  éthique. Une carte NAT temporaire sert aux téléchargements, puis on la coupe.
- **Réutilisation des VM existantes** : `WIN10` → `WIN-CLIENT`, `SRV-AG` = DC déjà en place,
  VM `Wazuh` (Wazuh + Suricata déjà installés) vérifiée, `Soar` pour la stack SOAR, `Zabbix`
  pour la supervision — 5 VM au total, chacune vérifiée avant intégration au lab.
- **SRV-AG = DNS + DHCP du lab** : le contrôleur de domaine existant distribue IP et DNS aux
  clients (DHCP VirtualBox désactivé, DC = seul DHCP du réseau isolé). L'infra (DC, Wazuh,
  Soar, Zabbix) reste en IP fixe `.1‑.99`, le client en DHCP `.100‑.200`. Le DNS pointant vers
  le DC est obligatoire pour la jonction AD.
- **Zabbix sur une VM dédiée** : supervision indépendante des composants qu'elle surveille —
  une panne de `Wazuh` ou `Soar` ne doit pas emporter la capacité à la détecter.
- **Snapshots VirtualBox par VM** : mécanisme de reset, dans la continuité de la logique
  sauvegarde/restauration éprouvée en DR (Velero/EKS → snapshots d'hyperviseur).
- **Sysmon en amont de l'agent** : le journal doit exister avant que l'agent ne le lise.
