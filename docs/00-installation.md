# Étape 0 — Installation (obligatoire avant le reste)

Liste ordonnée de ce qu'il faut installer pour la V1, avec pour chaque élément : pourquoi,
quand, sur quelle machine, quelle version/canal, le test de validation, ce qui est
facultatif et ce qui est réservé à la V2.

## Ordre d'installation V1

| # | Élément | Machine | Quand | Version / canal |
|---|---------|---------|-------|-----------------|
| 1 | Hyperviseur | Hôte | Déjà en place | VirtualBox 7.x (+ Extension Pack) |
| 2 | VM Windows 10/11 | — | Déjà en place (VM `WIN10`) | Windows 10 x64, réutilisée |
| 3 | Sysmon | WIN-CLIENT | Avant l'agent Wazuh | Sysinternals dernière version + config SwiftOnSecurity |
| 4 | Serveur Wazuh | WAZUH | En parallèle des VM Win | Wazuh 4.9.x, install assistant (`-a`) |
| 5 | Agent Wazuh | WIN-CLIENT | Après serveur + Sysmon | Agent 4.9.x MSI |
| 6 | Contrôleur AD | SRV-AG | **V2 uniquement** | Windows Server 2022 Evaluation |

### 1. Hyperviseur — VirtualBox 7.x (déjà en place)

Pourquoi : il faut faire tourner 2 à 3 VM en réseau isolé. **VirtualBox** est déjà installé
et héberge le lab existant (WIN10, SRV-AG, VM DR). On réutilise l'outil et les VM au lieu de
repartir de zéro. Docker n'est **pas** adapté ici : on a besoin de vraies VM Windows avec
noyau complet (Sysmon, AD), pas de conteneurs Linux — c'est la différence avec le lab SOAR
qui, lui, tournait bien en Docker. Réseau : un **Host‑Only** `10.10.10.0/24` (isolé) + une
carte NAT temporaire pour les téléchargements.

Quand : déjà en place. Où : hôte Windows.
Validation : `VBoxManage list vms` liste `WIN10` et `SRV-AG` ; virtualisation matérielle
active (désactiver Hyper‑V/WSL2 si VirtualBox rame).

### 2. VM Windows 10/11 de test — réutiliser `WIN10`

Pourquoi : c'est l'endpoint supervisé, la cible des premières détections.
Quand : dès le réseau Host‑Only créé. Où : VM **WIN10** existante (pas de réinstallation).
Validation : boot OK, IP `10.10.10.20` sur la carte Host‑Only, ping du futur serveur Wazuh.
Facultatif V1 : une seconde VM cliente pour le mouvement latéral (repoussé en V2).

### 3. Sysmon sur la machine Windows

Pourquoi : c'est **la nouveauté** du projet. Sysmon fournit la télémétrie fine
(process, réseau, LSASS, DNS) sur laquelle reposent les détections. Sans lui, on ne voit
presque rien d'exploitable côté endpoint.
Quand : avant d'installer l'agent Wazuh, pour que le journal existe déjà quand l'agent
commence à le lire. Où : sur `WIN-CLIENT`. Canal : binaire Sysinternals officiel + config
de base SwiftOnSecurity (versionnée dans `sysmon/sysmonconfig.xml`).
Validation : `Get-Service Sysmon64` = Running, événements EID 1/3 générés.

### 4. Serveur Wazuh — **déjà installé, à vérifier**

Pourquoi : SIEM central, ingestion + règles + dashboard.
**Réutilisation de l'existant : totale.** La VM `Wazuh` porte déjà le manager, l'indexer, le
dashboard **et Suricata**, tous fonctionnels. Il n'y a **rien à installer** : ne pas rejouer
`wazuh-install.sh`, qui régénère les certificats et les mots de passe internes et casserait
l'enrôlement des agents en place.
Le mono‑nœud reste le bon choix à l'échelle de ce lab (3‑4 agents) ; une architecture
multi‑nœuds n'apporterait rien. Ce qui change par rapport à mes projets Wazuh précédents
n'est pas l'architecture mais **la source de logs** (Sysmon + journal Security AD) et
**les règles de détection**.
Quand : en préalable à l'instrumentation des VM Windows. Où : VM `Wazuh`.
Validation : 4 services actifs (3 Wazuh + Suricata), ports `1514`/`1515`/`443`/`9200` en
écoute, dashboard accessible en HTTPS — cf. RUNBOOK §2.2 et §4.1.

### 5. Agent Wazuh sur la machine Windows

Pourquoi : transporter les événements Sysmon/Windows vers le serveur.
Quand : après le serveur et après Sysmon. Où : `WIN-CLIENT`. Canal : MSI officiel 4.9.x.
Validation : `WazuhSvc` Running, agent `Active` dans `agent_control -l`, events dans Discover.

### 6. Contrôleur de domaine Active Directory — **déjà en place, à vérifier**

Pourquoi : c'est l'identité qui porte les détections AD (Kerberoasting, DCSync, BloodHound).
**Réutilisation de l'existant : totale.** `SRV-AG` **est déjà** le contrôleur de domaine de
`lab.local` (NetBIOS `LAB`), avec DNS et DHCP. Il n'y a **ni promotion, ni clonage**
à faire : exécuter `Install-ADDSForest` ici créerait une seconde forêt parallèle à la
première, avec deux DNS autoritaires concurrents.
Quand : avant l'activation de l'audit AD. Où : VM `SRV-AG`.
Validation : `Get-ADDomain` renvoie `lab.local` / `LAB`, `dcdiag` passe, client joint au
domaine, audit avancé actif — cf. RUNBOOK §6.1 et §6.4.

> **Correction** : la documentation initiale du projet plaçait Zabbix sur `SRV-AG`. En
> réalité, Zabbix tourne sur sa **propre VM dédiée** (`ZABBIX`, Debian 13, `10.10.10.20`,
> cf. `docs/02-architecture.md`) — choix délibéré pour que la supervision reste indépendante
> des services qu'elle surveille. `SRV-AG` héberge uniquement AD DS, DNS, DHCP et l'audit.

> Point ouvert relevé à la vérification : le **nom d'ordinateur** du DC est
> `WIN-OST6AOFFEPN`, pas `SRV-AG` (qui est le nom de la VM). Traité en RUNBOOK §6.1.

## Prérequis matériels

| Ressource | V1 | V2 |
|-----------|----|----|
| CPU | 4 cœurs (VT‑x/AMD‑V) | 6 cœurs |
| RAM | 12 Go | 16–20 Go |
| Stockage | 120 Go SSD | 200 Go SSD |

Répartition indicative des VM : WAZUH 2 vCPU/6 Go/60 Go · WIN-CLIENT 2 vCPU/4 Go/50 Go ·
SRV-AG 2 vCPU/4 Go/50 Go.

## Prérequis réseau

- Un réseau **Host‑Only** VirtualBox `10.10.10.0/24` isolé (DHCP désactivé) + une carte NAT
  temporaire par VM, activée seulement pour les téléchargements.
- Adressage : SRV-AG .5 (fixe), WAZUH .10 (fixe). WIN-CLIENT en .20 fixe en V1, puis en
  **DHCP** (.100‑.200) servi par `SRV-AG` en V2.
- **SRV-AG = DNS + DHCP** du lab dès la V2 (le DHCP intégré de VirtualBox reste désactivé).
- Ports Wazuh : 1514/tcp (events), 1515/tcp (enrôlement), 443/tcp (dashboard), 9200 (indexer).
- Couper la carte NAT (pas de route Internet) pendant les scénarios offensifs.

## Checklist d'installation (numérotée)

1. Vérifier la virtualisation matérielle (BIOS/UEFI) et VirtualBox 7.x + Extension Pack.
2. Créer le réseau Host‑Only `vboxnet0` en `10.10.10.1/24`, DHCP off.
3. Migrer les 4 VM du pont vers le Host‑Only isolé (+ NAT temporaire), DHCP VirtualBox off.
4. **Vérifier** la VM `Wazuh` (manager + indexer + dashboard + Suricata déjà installés), IP .10.
5. Démarrer `WIN10`, le renommer `WIN-CLIENT`, le laisser en DHCP.
6. Installer Sysmon + config sur `WIN-CLIENT`.
7. **Vérifier** l'enrôlement Wazuh (`wazuh-authd`, ports 1514/1515) — pas de réinstallation.
8. Installer l'agent Wazuh sur `WIN-CLIENT`, pointer vers .10.
9. Ajouter le bloc `localfile` Sysmon/Security dans `ossec.conf`, redémarrer l'agent.
10. Charger les règles custom, redémarrer le manager.
11. **Vérifier** le DC existant `SRV-AG` (`Get-ADDomain`, `dcdiag`), finaliser le **DHCP** sur
    `10.10.10.0/24`, basculer `WIN-CLIENT` en DHCP, joindre le domaine, activer l'audit.
12. Brancher Suricata (§9), le SOAR (§10) et la supervision Zabbix (§11) sur le périmètre.

## Checklist de validation finale

- [ ] Les 3 services Wazuh sont `active (running)`.
- [ ] Dashboard accessible en HTTPS, login `admin`.
- [ ] `Sysmon64` et `WazuhSvc` Running sur `WIN-CLIENT`.
- [ ] `agent_control -l` liste l'agent `Active`.
- [ ] Discover montre des événements du channel Sysmon.
- [ ] Règles 100100 et 100110 se déclenchent à la demande.
- [ ] (V2) Login domaine visible (4768), scénario Kerberoasting → alerte 100130.
- [ ] Snapshot « état propre instrumenté » pris sur chaque VM.
