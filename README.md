# AD Detection Lab — Windows • Sysmon • Wazuh • Active Directory

Lab de detection engineering défensif : instrumenter des postes Windows avec **Sysmon**,
centraliser les événements dans **Wazuh**, écrire des **règles de détection custom**, puis
monter un **Active Directory** pour jouer et détecter des attaques AD classiques
(Kerberoasting, DCSync, reconnaissance BloodHound) dans un environnement isolé et éthique.

Ce dépôt prolonge mes travaux précédents : il réutilise l'installation **Wazuh mono‑nœud**
déjà documentée et la logique de **runbook opérationnel** rodée pendant mon stage DR chez
Themis, et il ajoute la brique qui manquait à mes projets SOC : la **télémétrie Windows /
Active Directory** et la **détection orientée AD**.

- 📘 Runbook opérationnel complet : [`RUNBOOK.md`](RUNBOOK.md)
- 🧭 Étape 0 — installation détaillée : [`docs/00-installation.md`](docs/00-installation.md)
- 🧱 Architecture du lab : [`docs/02-architecture.md`](docs/02-architecture.md)
- 🎯 Cas d'usage de détection : [`docs/03-cas-usage-detection.md`](docs/03-cas-usage-detection.md)
- ⚔️ Scénarios d'attaque, détection, corrélation : [`docs/06-scenarios-attaque.md`](docs/06-scenarios-attaque.md)
- 📊 Dashboard Wazuh importable : [`dashboards/ad-detection-lab.ndjson`](dashboards/ad-detection-lab.ndjson)
- ⏱️ Timeline / délai de détection : [`docs/07-timeline.md`](docs/07-timeline.md)

---

## Positionnement : d'où je pars, ce qui est nouveau

### Ce sur quoi ce projet s'appuie (déjà acquis)

- **Wazuh mono‑nœud** : le serveur de ce lab reprend mon guide d'installation single‑node
  (FIM, brute‑force). Le socle SIEM n'est pas à réapprendre, je le réemploie.
- **Stack SOC complète** (Wazuh + Suricata + TheHive + Cortex + Shuffle) : j'ai déjà la
  culture ingestion → détection → alerting → réponse. Ce lab se branchera naturellement sur
  cette chaîne (TheHive/Shuffle en extension).
- **Supervision Wazuh avec Zabbix** : je sais garder l'observabilité de la plateforme
  elle‑même, ce qui reste valable ici.
- **Runbooks DR (Themis, annexe C)** : la forme « document exécutable, commande + preuve,
  incidents traités comme étapes normales » est directement transposée au `RUNBOOK.md`.
- **Terraform / Kubernetes / Velero** : la discipline IaC, la reproductibilité et la
  logique snapshot/restauration (Velero → snapshots d'hyperviseur pour rejouer les
  scénarios, section 10 du runbook).

### Ce qui est réellement nouveau

- **Sysmon** : télémétrie EDR‑like (process, réseau, injection, accès LSASS, DNS) que mes
  projets Wazuh précédents n'exploitaient pas.
- **Windows Event Logs & audit avancé** : politique d'audit, journal Sécurité, corrélation
  4624/4662/4768/4769/4728.
- **Active Directory** : exploitation d'un contrôleur de domaine existant (`lab.local`),
  jonction, comptes de service, droits de réplication, audit avancé.
- **Détection AD spécifique** : signatures de Kerberoasting, DCSync, reconnaissance
  BloodHound, mouvement latéral et persistence, mappées ATT&CK et corrélées en chaînes.

### Pourquoi c'est une suite logique, pas une redite

Mes publications Wazuh couvraient l'installation, une stack SOC Linux‑centrée et la
supervision. Aucune n'attaquait le point le plus demandé en SOC réel : **la détection sur
Windows et Active Directory**, qui représente l'essentiel des environnements d'entreprise.
Ce lab comble ce manque en réutilisant mon socle plutôt qu'en le refaisant — c'est une
montée en compétence ciblée (endpoint + identité) sur une base déjà maîtrisée.

---

## Architecture (vue rapide)

```
                   Réseau isolé  10.10.10.0/24  (Host-Only vboxnet0, sans passerelle)
   +----------------------------------------------------------------------------+
   |                                                                            |
   |   [WIN-CLIENT .100-200/DHCP]          [SRV-AG 10.10.10.5]                  |
   |   Windows 10 (VM WIN10)                Windows Server 2022 (DC lab.local)  |
   |   + Sysmon (télémétrie)                + AD DS / DNS / DHCP                |
   |   + Agent Wazuh + Agent Zabbix         + Audit avancé + Agent Wazuh/Zabbix |
   |          \                                     /                          |
   |           \        eventchannel (1514/tcp)    /                           |
   |            \                                 /                            |
   |             +------> [WAZUH 10.10.10.10] <-----+----> [SOAR 10.10.10.15]   |
   |                      Wazuh manager + indexer         TheHive / Cortex /    |
   |                      + dashboard + Suricata (IDS)    Shuffle (case+SOAR)   |
   |                      + Agent Zabbix                  + Agent Zabbix        |
   |                                   ^                        ^               |
   |                                   |    port 10050 (agents) |               |
   |                                   +---------+    +---------+              |
   |                                             |    |                         |
   |                                     [ZABBIX 10.10.10.20]                   |
   |                                     Debian 13 + Zabbix 7.0 + MariaDB       |
   |                                     Supervision -> alertes Discord         |
   +----------------------------------------------------------------------------+
   DC = seul serveur DHCP du réseau isolé (DHCP VirtualBox désactivé).
   Zabbix sur VM dédiée (indépendante des services qu'elle supervise).
   Migration depuis le pont 192.168.1.0/24 documentée en RUNBOOK §2.1.
```

Détail (rôles, ressources, flux) dans [`docs/02-architecture.md`](docs/02-architecture.md).

---

## Plan par phases

| Phase | Objectif | Tâches clés | Livrables | Critère de succès | Risques | Temps |
|-------|----------|-------------|-----------|-------------------|---------|-------|
| **P1 — Windows + Sysmon** | Instrumenter un poste | VM Win, install Sysmon, config, tests EID | Config Sysmon versionnée, captures | Événements 1/3/10 générés | Config Sysmon trop verbeuse | ~0,5 j |
| **P2 — Wazuh + agent** | Centraliser les logs | Serveur mono‑nœud, agent, remontée channel | Serveur opérationnel, ossec.conf | Logs Sysmon visibles dans Discover | `vm.max_map_count`, ports | ~0,5 j |
| **P3 — Règles de détection** | Détecter sur Windows | Règles 100100/100110, tests | `local_rules.xml`, preuves | Règles se déclenchent à la demande | XML invalide, faux positifs | ~1 j |
| **P4 — Active Directory (V2)** | Ajouter l'identité | DC, jonction, audit avancé | GPO/auditpol, DC supervisé | 4768/4769 visibles | DNS/jonction | ~1 j |
| **P5 — Scénarios AD (V2)** | Détecter des attaques AD | Kerberoasting, DCSync, BloodHound | Règles 100130/100140, tableau attaque→règle | Chaque scénario alerte | Périmètre éthique | ~1,5 j |
| **P6 — SOC / contenu** | Valoriser | Validation bout‑en‑bout, doc, publication | README, guide LinkedIn/GitHub | Pipeline vert de bout en bout | Temps de rédaction | ~1 j |

---

## Cas d'usage de détection (résumé)

| Niveau | Cas d'usage | Logs nécessaires | Valeur démonstrative |
|--------|-------------|------------------|----------------------|
| Début | PowerShell encodé | Sysmon EID 1 | Montre la chaîne complète log→règle→alerte |
| Début | Création/suppression de service suspect | Sysmon EID 1 / EID 13 | Persistance basique |
| Intermédiaire | Accès mémoire LSASS | Sysmon EID 10 | Vol d'identifiants (T1003.001) |
| Intermédiaire | Reconnaissance de l'annuaire (type BloodHound) | Security 4662 (SACL), comptes machine exclus | Tout accès annuaire par un compte réel — signal large à trier, pas un seuil de volume |
| Avancé | Kerberoasting | Security 4769 (RC4) | Détection ciblée AD (T1558.003) |
| Avancé | DCSync | Security 4662 + GUID réplication | Attaque identité haut niveau (T1003.006) |
| Avancé | Mouvement latéral (logon NTLM, candidat PtH) | Security 4624 type 3 NTLM / 7045 | Logon réseau NTLM à investiguer et service distant de type PsExec (T1550.002 / T1021.002) |
| Avancé | Persistence (tâche/service, Golden Ticket) | Security 4698/4728, Sysmon 13 | Maintien d'accès (T1053.005 / T1558.001) |
| Avancé | Chaînes corrélées (recon→kerberoast, dcsync→persist) | Règles composites 100200+ | Valeur SOC : la chaîne, pas l'alerte isolée |

Détail, corrélation, durcissement et mapping ATT&CK dans
[`docs/03-cas-usage-detection.md`](docs/03-cas-usage-detection.md) et
[`docs/06-scenarios-attaque.md`](docs/06-scenarios-attaque.md).

### Statut de validation (conditions réelles)

| Technique | Règle déclenchée | Statut |
|-----------|------------------|--------|
| Reconnaissance AD | `100120` (custom) | ✅ validé |
| Kerberoasting | `100130` (custom) | ✅ validé |
| AS-REP Roasting | `100131` (custom) | ✅ validé (T1558.004, `preAuthType=0`) |
| DCSync | `100140` (custom) | ✅ validé (compte à faible privilège) |
| **Corrélation DCSync→persistence** | `100202` (custom) | ✅ **validé — pièce maîtresse** |
| **Corrélation recon→Kerberoasting** | `100200` (custom) | ✅ validé (niveau 14) |
| **Corrélation Kerberoasting→latéral** | `100201` (custom) | ✅ validé (niveau 14) |
| Persistence (tâche planifiée) | `100170` (custom) | ✅ validé |
| Persistence (clé Run) | `100171` (custom, via `if_sid 92300`) | ✅ validé — réhausse la native `92300` (niveau 0) |
| Ajout à Domain Admins | `60159` (**native**) | ✅ détecté par le natif |
| PowerShell encodé / dépôt suspect | `92057` / `92213` (**natives**) | ✅ détecté par le natif |
| Bruteforce / password spraying | `60204` (**native**) | ✅ détecté par le natif (T1110) |
| Effacement journal Security | `100180` (custom, via `63103`) | ✅ validé — réhausse la native `63103` (T1070.001) |
| Accès LSASS | `100110` (custom) | ✅ validé — après avoir levé la défense en profondeur (Defender + Tamper Protection + RunAsPPL) et ajouté ProcessAccess lsass à Sysmon |
| Mouvement latéral (logon NTLM, candidat PtH) | `100160` (custom) | ✅ validé sur un logon NTLM réseau par IP (`net use` + mot de passe, pas un hash rejoué) — candidat PtH, pas une preuve ; PsExec→DC bloqué, contourné |
| Mouvement latéral (service PsExec) | `100161` (custom, via `if_sid 61138`) | ✅ validé — `7045` canal System, réhausse la native `61138` |

**Deux findings clés** issus de la validation (détaillés dans
[`docs/05-publication.md`](docs/05-publication.md) et le RUNBOOK §5.4/§5.5) :
- **Custom vs natif** : les règles custom n'apportent de valeur unique que là où le ruleset
  natif Wazuh est absent (AD, corrélation) ; sur l'endpoint générique, les natives suffisent.
  Corollaire : matcher les groupes AD par **SID/RID**, pas par nom localisé. Cas limite
  instructif — la clé Run (`100171`) : la native `92300` existe mais en **niveau 0** ; on la
  **réhausse** via `if_sid` au lieu de la concurrencer (une custom sœur perd la branche).
- **Défense en profondeur LSASS** : le credential dumping est neutralisé par **trois** couches
  Windows (Defender, Tamper Protection, RunAsPPL) *avant* le SIEM — argument défensif concret.

---

## Structure du dépôt

```
AD-Wazuh/
├── README.md                     # Ce fichier : présentation, positionnement, architecture
├── RUNBOOK.md                    # Runbook opérationnel exécutable (sections 1→10)
├── docs/
│   ├── 00-installation.md        # Étape 0 : quoi installer, quand, où, versions, validation
│   ├── 02-architecture.md        # Schéma détaillé, rôles VM, ressources, flux réseau
│   ├── 03-cas-usage-detection.md # Cas d'usage classés + mapping ATT&CK
│   ├── 05-publication.md         # Recruteur, pitch, posts LinkedIn/GitHub
│   ├── 06-scenarios-attaque.md   # Scénarios, sources, corrélation, durcissement, MITRE
│   └── 07-timeline.md            # Gabarit timeline + mesure du délai de détection
├── dashboards/
│   ├── ad-detection-lab.ndjson   # Dashboard Wazuh importable (Saved Objects)
│   └── README.md                 # Procédure d'import et de vérification
├── sysmon/
│   └── sysmonconfig.xml          # Config Sysmon de référence (à versionner/ajuster)
├── wazuh/
│   ├── rules/local_rules.xml     # Règles de détection custom (IDs 100100+)
│   ├── decoders/local_decoder.xml# Décodeurs custom (minimal, Windows décodé nativement)
│   └── agent/ossec.conf.snippet  # Bloc localfile pour la remontée Sysmon/Security
├── sigma/                        # Couche Sigma portable (atomique) + stratégie hybride
│   ├── win_ad_*.yml              # Kerberoasting, AS-REP, DCSync, LSASS, clé Run, log-clear
│   └── README.md                 # Correspondance Sigma↔Wazuh, conversion pySigma
├── mitre/                        # Couverture ATT&CK
│   ├── attack-navigator-layer.json # Heatmap à charger dans MITRE ATT&CK Navigator
│   └── README.md                 # Légende et techniques couvertes
├── active-response/              # Détection → réponse, branché sur la stack SOAR (§9-10)
│   ├── disable-ad-user.ps1       # AR : désactive le compte incriminé sur le DC (DRY-RUN par défaut)
│   ├── ad-soar.conf              # Blocs intégration Shuffle + Active Response
│   ├── soar-correlation-reseau-endpoint.md # Corrélation scan Suricata ↔ logon NTLM dans Shuffle (validée)
│   ├── shuffle/                  # Export du workflow (nettoyé) + sanitize-workflow.py
│   └── README.md                 # Flux Wazuh→Shuffle→TheHive/Cortex + réponse identité
├── suricata/
│   └── threshold.config          # Exclusions Suricata assumées (suppress), commentées
├── scripts/
│   ├── install-sysmon.ps1        # Install + config Sysmon
│   ├── setup-dc.ps1              # Config DC idempotente (audit par GUID, svc_sql RC4)
│   ├── healthcheck-dc.ps1        # Vérif lecture seule de l'état du DC
│   └── validate-pipeline.ps1     # Vérifie services + config Sysmon complète + canaux
└── screenshots/
    └── README.md                 # Liste des captures à prendre et où les insérer
```

Arborescence pensée dans la continuité de mes dépôts Wazuh existants (docs numérotées,
configs versionnées, scripts séparés, captures traçées).

---

## Périmètre et éthique

Lab **défensif** uniquement. Les techniques offensives de la section 7 du runbook sont
jouées en réseau isolé, sur des comptes jetables, contre des machines qui m'appartiennent,
dans le seul but de valider la détection. Aucun usage hors de ce cadre.

---

## Versions du projet

- **V1** : `WIN-CLIENT` + Sysmon + `WAZUH` + règles Windows de base.
- **V2** : ajout de `SRV-AG` (Active Directory) + audit avancé + scénarios AD.
