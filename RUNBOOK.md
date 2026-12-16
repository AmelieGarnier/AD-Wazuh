# RUNBOOK — AD Detection Lab (Windows + Sysmon + Wazuh + Active Directory)

Document opérationnel, exécutable étape par étape. Il se lit dans l'ordre chronologique réel
d'un déploiement : on vérifie l'existant, on isole le réseau, on instrumente, on détecte, on
corrèle, on branche l'IDS et le SOAR, on supervise, on valide, on nettoie. Chaque bloc de
commande est **immédiatement suivi de sa vérification**. Les problèmes rencontrés sont
traités comme des étapes normales du projet — cause racine puis résolution — au même titre
que les runbooks DR du stage Themis (annexe C) et les guides Wazuh déjà publiés.

## Conventions

- Hyperviseur : **VirtualBox 7.x**, hôte = poste Windows avec Wi‑Fi `Intel Wi‑Fi 7 BE201`.
- Les commandes PowerShell tournent dans une console **PowerShell en administrateur**.
- Les commandes Linux tournent sur la VM `Wazuh` (Ubuntu) ou `Soar`.
- Périmètre **strictement défensif et éthique** : toute technique offensive (section 7) est
  jouée en réseau isolé, sur des comptes jetables, contre des machines qui m'appartiennent.
  Le but n'est jamais d'attaquer mais de **prouver que la chaîne de détection voit l'attaque**.

## Ce runbook part d'une infrastructure existante

Les VM sont déjà en place et pour l'essentiel déjà installées. Le travail porte sur
l'**instrumentation** (Sysmon, agent Wazuh, audit AD) et la **détection**, pas sur le
déploiement. Trois interdits en découlent, rappelés en garde‑fou dans les sections concernées :

1. **Ne pas réinstaller Wazuh ni Suricata** — ils tournent déjà sur la VM `Wazuh`.
2. **Ne pas promouvoir de domaine ni cloner `SRV-AG`** — le domaine `lab.local` existe et
   `SRV-AG` en est le contrôleur actif.
3. **Ne pas réinstaller le rôle DHCP** — il est installé, l'étendue existe (§6.2).

Correspondance VM VirtualBox → rôle lab → nom d'agent Wazuh :

| Rôle lab | VM VirtualBox | Nom d'ordinateur | Nom d'agent Wazuh | État |
|----------|---------------|------------------|-------------------|------|
| `WIN-CLIENT` | **WIN10** | `WIN11` | `WIN-CLIENT` | Windows 11, instrumenté (Sysmon + agent) |
| `SRV-AG` | **SRV-AG** | `WIN-OST6AOFFEPN` ⚠️ | `SRV-AG` | DC `lab.local` actif + DNS + DHCP |
| `WAZUH` | **Wazuh** | (serveur) | *(pas d'agent)* | Manager + indexer + dashboard + Suricata, opérationnels |
| `SOAR` | **Soar** | à confirmer | `SOAR` (optionnel) | TheHive / Cortex / Shuffle — état à vérifier (§10) |
| `ZABBIX` | **Zabbix** | à confirmer | *(pas d'agent Wazuh)* | Serveur de supervision (Zabbix 7.0 + MariaDB + frontend) — §11 |

> ⚠️ Le nom d'ordinateur du DC n'est pas `SRV-AG` mais `WIN-OST6AOFFEPN` : `SRV-AG` est le
> nom de la VM. Écart traité comme incident en §6.1. Le **nom d'agent Wazuh** est fixé à
> l'enrôlement et reste `SRV-AG` quel que soit le nom d'ordinateur retenu.

> **Correction** : la VM `Zabbix` appartient bien à **ce** lab (documentation dédiée
> `Documentation_Zabbix_AG.docx`) — une version antérieure de ce runbook la classait à tort
> parmi les VM d'autres projets à ne pas toucher. Elle fait partie du périmètre actif, au même
> titre que `Wazuh` et `Soar` — cf. §11 pour le détail de son rôle et de sa migration réseau.

> Les VM `Rancher-Server`, `Cluster-Principal`, `Cluster-Recovery` (projet DR AWS/EKS),
> `Kali`, `Debian13`, `GRC` appartiennent à d'autres projets : **on n'y touche
> pas**. Elles restent éteintes pendant les sessions de lab, pour la RAM.

## Décision d'architecture réseau — actée

Ce runbook est écrit pour un **réseau isolé Host‑Only `10.10.10.0/24`**. C'est le choix par
défaut d'un lab AD offensif : il rend le trafic d'attaque de la section 7 confiné, et il rend
le DHCP du DC **déterministe** (le DC devient le seul serveur DHCP de son réseau). L'état de
départ constaté — les VM en **pont sur `192.168.1.0/24`** — et la migration vers l'isolation
sont documentés en §2.1. Si tu choisis finalement de rester en pont, **seules les adresses
changent** : remplace `10.10.10.x` par les adresses `192.168.1.x` réelles et applique en plus
les garde‑fous DHCP de §6.2.

Plan d'adressage cible :

| Hôte | Rôle | IP | Origine | DNS |
|------|------|----|---------|-----|
| `SRV-AG` | DC, DNS, DHCP | `10.10.10.5` | Fixe | `127.0.0.1` |
| `WAZUH` | Manager + indexer + dashboard + Suricata | `10.10.10.10` | Fixe | `10.10.10.5` |
| `SOAR` | TheHive / Cortex / Shuffle | `10.10.10.15` | Fixe | `10.10.10.5` |
| `ZABBIX` | Serveur de supervision (Zabbix + MariaDB + frontend) | `10.10.10.20` | Fixe | `10.10.10.5` |
| `WIN-CLIENT` | Poste supervisé + Sysmon | `10.10.10.100‑200` | DHCP du DC | `10.10.10.5` (option 006) |

**Pourquoi les serveurs sont en IP fixe posée sur l'OS, et pas en réservation DHCP.** Les
deux mécanismes garantissent qu'une machine garde toujours la même adresse, mais pas de la
même façon :

| | IP fixe sur l'OS (retenu) | Réservation DHCP |
|---|---|---|
| Où c'est configuré | Sur la machine elle-même (`netplan`, TCP/IPv4) | Dans la console DHCP du DC, liée à la MAC |
| Dépend du service DHCP pour démarrer | Non | Oui — bail à obtenir à chaque démarrage |
| Fonctionne si le DHCP est arrêté | Oui | Non |

Ce runbook **arrête volontairement le service DHCP entre deux sessions de lab** (§6.2.4,
`Stop-Service DHCPServer` + démarrage manuel) — bonne pratique pour ne pas laisser tourner un
service inutilisé. Si `WAZUH` et `SOAR` étaient en réservation DHCP, ils dépendraient de ce
service à chaque démarrage : la moindre fois où le DHCP n'est pas encore relancé (ou que
`Wazuh` démarre avant `SRV-AG`), le serveur SIEM se retrouve sans IP exploitable — dashboard
inaccessible, agents qui ne remontent plus rien, sans lien évident avec la cause réelle. En IP
fixe posée sur l'OS, `WAZUH` et `SOAR` ont leur adresse **quel que soit l'état du DHCP** —
cohérent avec leur rôle d'infrastructure censée être toujours joignable. La plage `.100‑.200`
reste donc réservée **exclusivement** à `WIN-CLIENT`, le seul poste qui doit recevoir son
adressage dynamiquement, comme un vrai poste utilisateur.

---

## 1. Préparation de l'environnement

Objectif : disposer d'un hôte capable de faire tourner 3 à 4 VM simultanées et d'avoir sous
la main les binaires d'instrumentation avant de couper l'accès Internet.

### 1.1 Prérequis matériels (hôte)

| Ressource | Socle (WIN + Wazuh + SRV‑AG) | Complet (+ Soar) | Commentaire |
|-----------|-----------------------------|------------------|-------------|
| CPU | 4 cœurs | 6 cœurs | Virtualisation matérielle activée (VT‑x/AMD‑V) |
| RAM | 12 Go | 18–20 Go | L'indexer Wazuh et la stack SOAR sont les postes gourmands |
| Stockage | 120 Go SSD | 200 Go SSD | Index Wazuh + snapshots grossissent vite |
| Réseau | Host‑Only `10.10.10.0/24` | idem | Migration depuis le pont actuel — §2.1 |

### 1.2 Vérifier la virtualisation et l'inventaire

```powershell
# Sur l'hôte Windows : virtualisation matérielle exposée ?
Get-ComputerInfo -Property "HyperVRequirementVirtualizationFirmwareEnabled","CsNumberOfLogicalProcessors"
```
Vérification : `HyperVRequirementVirtualizationFirmwareEnabled = True`. Si `False`, activer
VT‑x/AMD‑V dans le BIOS/UEFI (et désactiver Hyper‑V/WSL2, qui peuvent brider VirtualBox).

```
VBoxManage list vms
VBoxManage list runningvms
```
Vérification : `WIN10`, `SRV-AG`, `Wazuh`, `Soar` apparaissent. Noter lesquelles tournent.

### 1.3 Binaires d'instrumentation à rapatrier

La liste est courte, justement parce que l'infrastructure existe déjà. Rapatrier avant de
couper la NAT :

1. **Sysmon** (Sysinternals, dernière version) — la brique réellement nouvelle du projet.
2. Une configuration Sysmon de référence (base **SwiftOnSecurity**), versionnée pour ce lab
   dans `sysmon/sysmonconfig.xml`.
3. **Agent Wazuh** pour Windows (MSI), version **alignée sur le manager déjà installé** :
   ```bash
   # Sur la VM Wazuh
   /var/ossec/bin/wazuh-control info
   ```
   Vérification : noter `WAZUH_VERSION`. Un agent plus récent que son manager n'est pas
   supporté — cause classique d'un agent qui reste `Never connected`.

Ni ISO Ubuntu, ni installeur Wazuh, ni média Windows Server : **rien n'est à réinstaller**.

---

## 2. Réseau isolé et vérification du socle existant

> ⚠️ **Ordre à respecter, validé sur ce lab après incident réel.** Si le renommage du DC en
> `SRV-AG` (§6.1) n'est **pas encore terminé et vérifié** (`hostname` = `SRV-AG`, `dcdiag`
> entièrement vert, reconnexion domaine propre), faites-le **maintenant**, pendant que le
> réseau est encore dans son état stable actuel — **avant** de commencer la migration
> ci-dessous. Sur ce lab, faire les deux en même temps (changer l'IP puis renommer par-dessus)
> a cassé la relation de confiance du DC (incident détaillé en §6.1). La récupération est
> passée par une restauration de snapshot VirtualBox — évitable en respectant l'ordre.

### 2.1 Isoler le lab sur un réseau Host‑Only

**État constaté.** Les VM sont en **pont sur la carte Wi‑Fi de l'hôte**, donc sur le réseau
domestique `192.168.1.0/24` — le même que la box et les appareils personnels. Une isolation
Host‑Only avait été testée puis annulée ; on la remet en place proprement.

Relever d'abord la configuration réelle, notamment les **adresses MAC** (elles servent au
filtrage DHCP de §6.2) :
```
VBoxManage showvminfo "SRV-AG" --machinereadable | findstr /I "nic bridgeadapter macaddress"
VBoxManage showvminfo "Wazuh"  --machinereadable | findstr /I "nic bridgeadapter macaddress"
VBoxManage showvminfo "WIN10"  --machinereadable | findstr /I "nic bridgeadapter macaddress"
VBoxManage showvminfo "Soar"   --machinereadable | findstr /I "nic bridgeadapter macaddress"
```
Vérification : chaque MAC commence par `08:00:27` (OUI VirtualBox). Les noter.

Créer le réseau Host‑Only avec le **DHCP intégré de VirtualBox désactivé** — sans quoi il
entre en concurrence avec le DHCP du DC :
```
VBoxManage hostonlyif create
VBoxManage hostonlyif ipconfig vboxnet0 --ip 10.10.10.1 --netmask 255.255.255.0
VBoxManage dhcpserver modify --interface vboxnet0 --disable
VBoxManage list hostonlyifs
```
Vérification : `vboxnet0` en `10.10.10.1/24`, serveur DHCP VirtualBox associé `Enabled: No`.

Rattacher chaque VM (carte 1 = Host‑Only isolé, carte 2 = NAT temporaire pour les mises à
jour, à couper avant la section 7) :
```
VBoxManage modifyvm "SRV-AG" --nic1 hostonly --hostonlyadapter1 vboxnet0 --nic2 nat
VBoxManage modifyvm "Wazuh"  --nic1 hostonly --hostonlyadapter1 vboxnet0 --nic2 nat
VBoxManage modifyvm "WIN10"  --nic1 hostonly --hostonlyadapter1 vboxnet0 --nic2 nat
VBoxManage modifyvm "Soar"   --nic1 hostonly --hostonlyadapter1 vboxnet0 --nic2 nat
```
Vérification : après démarrage, les VM d'un même Host‑Only se pingent, et Internet n'est
joignable que par la carte NAT.

> **Incident type.** Après bascule, le DC ne résout plus `lab.local` : l'IP a changé mais la
> zone DNS AD pointe encore l'ancienne. Cause racine : les enregistrements A/SRV du DC sont
> liés à l'ancienne adresse. Résolution : figer l'IP du DC (§6.1), puis
> `ipconfig /registerdns` et `Restart-Service Netlogon` pour réinscrire les SRV.

### 2.2 Serveur Wazuh — vérifier la stack existante

> **Wazuh et Suricata sont déjà installés et fonctionnels** sur la VM `Wazuh` (manager,
> indexer, dashboard, IDS). **Vérification d'état, pas installation.** Ne jamais rejouer
> `wazuh-install.sh` : il régénère certificats et mots de passe internes et casse
> l'enrôlement des agents.

État des services et version du manager :
```bash
systemctl status wazuh-manager wazuh-indexer wazuh-dashboard suricata --no-pager | grep -E "●|Active:"
/var/ossec/bin/wazuh-control info
```
Vérification : les quatre services en `active (running)`, version du manager notée (§1.3).

Écoute réseau — détermine si les agents pourront s'enrôler et remonter :
```bash
ss -lntup | grep -E ":1514|:1515|:443|:9200"
```
Vérification : `1514/tcp` (collecte agents), `1515/tcp` (enrôlement), `443/tcp` (dashboard),
`9200/tcp` (indexer). Si `1515` n'écoute pas, `wazuh-authd` est désactivé (corrigé en §4.1).

Santé de l'indexer et index d'alertes :
```bash
curl -sk -u admin:<mot_de_passe> https://localhost:9200/_cluster/health?pretty
curl -sk -u admin:<mot_de_passe> https://localhost:9200/_cat/indices/wazuh-alerts-*?v
```
Vérification : `status` `green` ou `yellow` (`yellow` normal en mono‑nœud), au moins un index
`wazuh-alerts-4.x-*`.

Adressage du serveur : IP **fixe** (inscrite en dur dans le `ossec.conf` des agents, §4.2).
```bash
ip -4 addr show | grep -v 127.0.0.1
```
Vérification : l'adresse est celle du plan (`10.10.10.10`) et statique (`/etc/netplan/*.yaml`,
`dhcp4: false`).

### 2.3 Préparer la VM cliente (`WIN10` → `WIN-CLIENT`)

Pas de réinstallation : on démarre `WIN10` et on la prépare. Le poste reste en **DHCP** — il
sert à valider que le rôle DHCP du DC distribue bien l'option 006 et permet la jonction (§6.3).

Relever l'état réel avant modification :
```powershell
Get-NetAdapter | Format-Table Name, InterfaceDescription, Status, MacAddress
Get-NetIPConfiguration | Format-List InterfaceAlias, IPv4Address, IPv4DefaultGateway, DnsServer
Get-CimInstance Win32_ComputerSystem | Select-Object Name, Domain, PartOfDomain
```
Vérification : noter l'`InterfaceAlias` actif, la MAC (préfixe `08:00:27`), le DNS reçu, et le
nom d'ordinateur.

Renommer avant la jonction (un renommage après jonction oblige à recréer le compte machine) :
```powershell
Rename-Computer -NewName "WIN-CLIENT" -Restart
```
Vérification après redémarrage : `hostname` renvoie `WIN-CLIENT`.

**Incident type.** `WIN-CLIENT` ne pinge pas `WAZUH` au premier boot. Cause racine : le
pare‑feu bloque l'ICMP entrant et le profil réseau est en « Public ». Résolution :
```powershell
Set-NetConnectionProfile -InterfaceAlias "Ethernet" -NetworkCategory Private
New-NetFirewallRule -DisplayName "Lab-ICMP-In" -Protocol ICMPv4 -IcmpType 8 -Direction Inbound -Action Allow
```
Vérification : `Test-Connection 10.10.10.10 -Count 2` répond dans les deux sens.

---

## 3. Installation et configuration Sysmon

Objectif : instrumenter `WIN-CLIENT` pour produire des logs process/réseau/registre
exploitables. C'est la brique **nouvelle** par rapport aux projets Wazuh précédents (qui
s'appuyaient sur les logs natifs et le FIM). Sysmon fournit la télémétrie EDR‑like que Wazuh
ne génère pas seul.

### 3.1 Récupérer Sysmon et la configuration

```powershell
mkdir C:\lab\sysmon; cd C:\lab\sysmon
Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile Sysmon.zip
Expand-Archive Sysmon.zip -DestinationPath .
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml" -OutFile sysmonconfig.xml
```
Vérification : `Sysmon64.exe` et `sysmonconfig.xml` présents (`dir C:\lab\sysmon`).

> Télécharger pendant que la NAT est active, ou copier via un dossier partagé VirtualBox
> (**Périphériques → Dossiers partagés**), puis couper la NAT avant la section 7. La config
> retenue est versionnée dans `sysmon/sysmonconfig.xml`.

### 3.2 Installer Sysmon avec la configuration

```powershell
cd C:\lab\sysmon
.\Sysmon64.exe -accepteula -i sysmonconfig.xml
```
Vérification :
```powershell
Get-Service Sysmon64
Get-WinEvent -ListLog "Microsoft-Windows-Sysmon/Operational" | Select LogName,RecordCount
```
Le service `Sysmon64` est `Running`, le journal existe avec un `RecordCount` qui augmente.

### 3.3 Générer et vérifier les premiers événements

```powershell
whoami
Test-NetConnection 10.10.10.10 -Port 1514
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 5 |
  Format-Table TimeCreated, Id, @{n='Msg';e={$_.Message.Split("`n")[0]}}
```
Vérification : événements `Id 1` (Process Create) et `Id 3` (Network Connect). IDs clés :
**1** (process), **3** (réseau), **7** (image loaded), **8** (CreateRemoteThread), **10**
(ProcessAccess), **11** (FileCreate), **12/13/14** (registre), **22** (DNS).

**Incident type.** Sur Windows 11, la config SwiftOnSecurity a rejeté un schéma trop ancien
(`Sysmon config schema version mismatch`). Cause racine : version de schéma de la config
inférieure au binaire. Résolution : aligner `<Sysmon schemaversion="...">` sur la version
affichée par `.\Sysmon64.exe -? config`, puis `.\Sysmon64.exe -c sysmonconfig.xml`.

#### Validation réelle — Sysmon n'était en fait pas installé du tout, découvert tardivement

**Constat.** L'absence de Sysmon sur `WIN-CLIENT` n'a été détectée que lors du test de la
règle `100171` (clé Run, §7.5), quand `Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational"`
a renvoyé *« Il n'existe aucun journal … qui corresponde »* — le journal n'existait pas, donc
le service non plus. **Toutes** les règles endpoint dépendant de Sysmon (`100100` PowerShell
encodé, `100110` LSASS, `100111`, `100112`, `100171` clé Run) étaient donc silencieuses depuis
le début, indépendamment de leur exactitude — un agent Wazuh actif remontant le journal
`Security` ne compense pas l'absence de Sysmon, qui alimente un canal distinct.

**Procédure d'installation réellement validée** (Sysmon **v15.21**, sur `WIN-CLIENT` Win11,
NAT temporairement actif — les deux téléchargements sont nécessaires : le `.zip` fournit le
**binaire** `Sysmon64.exe`, l'autre la **config**) :
```powershell
Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile "$env:TEMP\Sysmon.zip"
Expand-Archive "$env:TEMP\Sysmon.zip" "$env:TEMP\Sysmon" -Force
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml" -OutFile "$env:TEMP\Sysmon\sysmonconfig.xml"
cd "$env:TEMP\Sysmon"
.\Sysmon64.exe -accepteula -i sysmonconfig.xml
```
Sortie attendue : `Configuration file validated.` puis `Sysmon64 installed. … Sysmon64 started.`

> **Note schéma (contredit l'« Incident type » ci-dessus).** Dans les faits, une config en
> **schéma 4.50** a été acceptée **sans erreur** par un binaire en schéma **4.91**
> (`Configuration file validated.`) — le binaire Sysmon accepte un schéma de config plus ancien
> que le sien. Le mismatch décrit plus haut n'est donc pas systématique ; il survient surtout
> avec des configs très anciennes ou un `schemaversion` incohérent. Ne pas « corriger »
> préventivement le schéma tant que `-i`/`-c` valide sans erreur.

> **Rappel du dépôt privé.** `sysmon/sysmonconfig.xml` est versionné dans ce dépôt, mais comme
> le dépôt est **privé**, un `Invoke-WebRequest` direct sur l'URL raw GitHub échoue (404 sans
> authentification). Sur `WIN-CLIENT`, partir de la config publique SwiftOnSecurity (ci-dessus)
> ou copier le fichier via un dossier partagé VirtualBox — pas via l'URL raw du dépôt.

---

## 4. Agent Wazuh et remontée du canal Sysmon

Objectif : enrôler `WIN-CLIENT` et faire remonter Sysmon jusqu'au SIEM.

### 4.1 Serveur Wazuh — préparer l'enrôlement

> **Rien à installer** : la stack a été vérifiée en §2.2. On prépare seulement ce dont les
> agents ont besoin.

`wazuh-authd` (port `1515/tcp`) permet l'enrôlement automatique. Souvent laissé désactivé, il
bloque alors les agents en `Never connected` sans erreur explicite.
```bash
grep -A6 "<auth>" /var/ossec/etc/ossec.conf | grep -E "disabled|use_password"
```
Vérification : `<disabled>no</disabled>`. Sinon :
```bash
sudo sed -i '/<auth>/,/<\/auth>/ s|<disabled>yes</disabled>|<disabled>no</disabled>|' /var/ossec/etc/ossec.conf
sudo systemctl restart wazuh-manager
ss -lntp | grep 1515
```
Vérification : le port `1515` écoute.

Ouvrir les ports agents si un pare‑feu est actif :
```bash
sudo ufw status
sudo ufw allow 1514/tcp comment 'Wazuh agents'
sudo ufw allow 1515/tcp comment 'Wazuh enrollment'
```
Vérification : les deux règles listées, ou `Status: inactive`.

**Incident type.** `wazuh-indexer` refuse de démarrer après reboot :
`max virtual memory areas vm.max_map_count [65530] is too low`. Cause racine : paramètre posé
en runtime mais jamais persisté. Résolution :
```bash
sudo sysctl -w vm.max_map_count=262144
echo 'vm.max_map_count=262144' | sudo tee /etc/sysctl.d/99-wazuh.conf
sudo systemctl restart wazuh-indexer
sysctl vm.max_map_count
```
Vérification : renvoie `262144`, service `active (running)`. Le vrai test est un `reboot`.

### 4.2 Installer l'agent sur `WIN-CLIENT`

```powershell
cd C:\lab
msiexec.exe /i wazuh-agent.msi /q WAZUH_MANAGER="10.10.10.10" WAZUH_AGENT_NAME="WIN-CLIENT"
Start-Service WazuhSvc
```
Vérification côté serveur :
```bash
sudo /var/ossec/bin/agent_control -l
```
`WIN-CLIENT` apparaît en `Active`.

**Incident type.** Agent `Never connected`. Cause racine la plus fréquente : version d'agent
> version de manager, ou `WAZUH_MANAGER` erroné. Résolution : réinstaller le MSI dans la
version du manager (§1.3), vérifier l'IP dans `C:\Program Files (x86)\ossec-agent\ossec.conf`,
`Restart-Service WazuhSvc`.

### 4.3 Faire remonter le canal Sysmon

Ajouter dans `ossec.conf` de l'agent, dans `<ossec_config>` (référence :
`wazuh/agent/ossec.conf.snippet`) :
```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```
Puis :
```powershell
Restart-Service WazuhSvc
```
Vérification, les événements Sysmon arrivent :
```bash
sudo tail -f /var/ossec/logs/archives/archives.json | grep -m1 "Sysmon"
```
> `archives.json` n'existe que si `<logall_json>yes</logall_json>` est actif. Sinon valider
> dans **Discover → `data.win.system.channel: "Microsoft-Windows-Sysmon/Operational"`**.

### 4.4 Incident réel — trois blocages avant que l'endpoint remonte enfin

En conditions réelles, faire remonter Sysmon depuis `WIN-CLIENT` a buté sur trois problèmes
distincts, chacun cohérent avec le fil rouge de tout ce lab (le dépôt documente l'état *prévu*,
pas l'état *déployé*).

**a. Agent enrôlé sous un mauvais nom (`SRV-AD` au lieu de `WIN-CLIENT`).** Le poste Win11
avait bien un agent Wazuh actif, mais enrôlé par erreur sous le nom `SRV-AD` (faute de frappe
au déploiement — `AD` au lieu de `WIN-CLIENT`). Symptôme trompeur : le dashboard montrait des
événements « SRV-AD » qu'on ne reliait pas au bon poste. Wazuh ne renomme pas un agent en
place — il faut **supprimer + ré-enrôler** :
```bash
# Sur WAZUH : supprimer l'ancien
/var/ossec/bin/manage_agents      # → R, entrer l'ID de SRV-AD, confirmer, Q
```
```powershell
# Sur WIN-CLIENT (PowerShell admin) : ré-enrôler sous le bon nom
Stop-Service WazuhSvc
Remove-Item "C:\Program Files (x86)\ossec-agent\client.keys" -Force
& "C:\Program Files (x86)\ossec-agent\agent-auth.exe" -m 10.10.10.10 -A "WIN-CLIENT"
Start-Service WazuhSvc
```
> **Effet de bord observé** : entre la suppression et le ré-enrôlement manuel, l'enrôlement
> automatique (`authd`) a recréé un agent orphelin `SRV-AD` (nouvel ID). Le supprimer aussi via
> `manage_agents` (R). Vérifier l'état final avec `agent_control -l` : ne doivent rester que
> `SRV-AG` et `WIN-CLIENT`.

**b. Le canal Sysmon n'était pas collecté dans `ossec.conf`.** Même avec Sysmon installé et
fonctionnel (EID 1/22 visibles localement), **aucun** événement Sysmon n'atteignait Wazuh :
le bloc `<localfile>…Microsoft-Windows-Sysmon/Operational…</localfile>` (§4.3) était **absent**
de la config de l'agent. Sans lui, l'agent remonte `Application`/`Security`/`System` mais pas
le canal Sysmon. Insertion fiable en une commande (PowerShell admin), puis redémarrage :
```powershell
$f = "C:\Program Files (x86)\ossec-agent\ossec.conf"
$c = Get-Content $f -Raw
$block = "`r`n  <localfile>`r`n    <location>Microsoft-Windows-Sysmon/Operational</location>`r`n    <log_format>eventchannel</log_format>`r`n  </localfile>"
$c2 = ([regex]"</localfile>").Replace($c, "</localfile>$block", 1)
Set-Content -Path $f -Value $c2 -Encoding UTF8
Restart-Service WazuhSvc
```
Confirmation immédiate : les `rule.id 100112` (Sysmon DNS) puis `92057`/`92213` (natives)
apparaissent pour `WIN-CLIENT` dans le dashboard.

> **Piège de lecture du journal Sysmon en local.** `Get-WinEvent -LogName
> "Microsoft-Windows-Sysmon/Operational"` exige une console **administrateur** : sans
> élévation, elle renvoie *« Tentative d'exécution d'une opération non autorisée »* — à ne pas
> confondre avec « Sysmon ne capture rien ». Vérifier toujours dans une fenêtre élevée.

**c. Fuseau horaire faux sur `WIN-CLIENT` (Tokyo au lieu de Paris).** `Get-TimeZone` renvoyait
`Tokyo Standard Time (UTC+09:00)`, décalant l'heure locale affichée de +7 h. **Nuance
importante** : l'horloge **UTC** sous-jacente, elle, était correctement synchronisée depuis le
DC (`w32tm /query /status` → source `SRV-AG.lab.local`, dérive nulle) — donc **Kerberos n'était
pas menacé** (il travaille en UTC), c'était purement l'affichage local. Mais un fuseau
incohérent entre VM fausse la lecture de la timeline de détection (§13). Correction :
```powershell
Set-TimeZone -Id "Romance Standard Time"   # Paris/Bruxelles
```
> Pour la mesure des délais de détection, travailler de toute façon en **UTC** (déjà recommandé
> §13) élimine ce type d'écart de fuseau entre postes.

---

## 5. Règles de détection Windows (endpoint)

Objectif : écrire les premières règles custom orientées endpoint et prouver que chacune se
déclenche. Fichier versionné : `wazuh/rules/local_rules.xml` (aucun décodeur custom : Windows et Sysmon sont décodés nativement).
Wazuh décode nativement les eventchannel Windows ; on s'appuie sur `data.win.system.*` et
`data.win.eventdata.*`. IDs custom à partir de **100000** pour éviter les collisions.

### 5.1 PowerShell encodé (Sysmon EID 1 — T1059.001)

```xml
<group name="sysmon,windows,attack,">
  <rule id="100100" level="12">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.commandLine" type="pcre2">(?i)-enc(odedcommand)?\s</field>
    <description>Sysmon: PowerShell avec commande encodée (T1059.001)</description>
    <mitre><id>T1059.001</id></mitre>
  </rule>
</group>
```
Test (commande bénigne encodée) :
```powershell
$b=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Get-Date"))
powershell.exe -EncodedCommand $b
```
Vérification : **Security events**, `rule.id: 100100` → alerte niveau 12 avec la ligne décodée.

### 5.2 Accès mémoire vers LSASS (Sysmon EID 10 — T1003.001)

```xml
<group name="sysmon,windows,attack,">
  <rule id="100110" level="13">
    <if_group>sysmon_event_10</if_group>
    <field name="win.eventdata.targetImage" type="pcre2">(?i)\\lsass\.exe$</field>
    <field name="win.eventdata.grantedAccess" type="pcre2">0x1010|0x1410|0x1438|0x143a|0x1fffff</field>
    <description>Sysmon: accès mémoire suspect vers LSASS (T1003.001)</description>
    <mitre><id>T1003.001</id></mitre>
  </rule>
</group>
```
Test avec un outil légitime (Sysinternals `procdump`, cadre éthique du lab) :
```powershell
.\procdump.exe -accepteula -ma lsass.exe C:\lab\lsass.dmp
```
Vérification : alerte `rule.id: 100110` niveau 13. Supprimer le dump ensuite
(`Remove-Item C:\lab\lsass.dmp`).

### 5.3 Recharger et valider

```bash
sudo /var/ossec/bin/wazuh-logtest      # coller un log Sysmon brut, vérifier l'ID de règle
sudo systemctl restart wazuh-manager
```
Vérification : `wazuh-logtest` renvoie `id: 100100` / `100110` sur les logs correspondants ;
si le manager refuse de redémarrer, `xmllint --noout /var/ossec/etc/rules/local_rules.xml`
pointe la ligne XML fautive.

### 5.4 Finding clé — règles custom endpoint vs ruleset natif de Wazuh

**Constat en test réel.** Après avoir rejoué le PowerShell encodé (test de `100100`) sur
`WIN-CLIENT`, un `grep '"id":"100100"'` sur `alerts.json` renvoyait **vide** — alors que le
dashboard montrait bien la détection, mais sous **`rule.id: 92057`** (*« Powershell.exe spawned
a powershell process which executed a base64 encoded command »*), une **règle native de Wazuh**.
Idem pour le dépôt d'exécutable (`92213`, natif). La clé Run relève d'une variante du même
mécanisme, résolue autrement (§7.5) : la native existe mais en **niveau 0**, on la réhausse.

**Cause / mécanisme.** Le ruleset Wazuh officiel (dossier `ruleset/rules/`, fichiers
`09xx-win-sysmon_rules.xml`) **couvre déjà les techniques endpoint génériques** : PowerShell
encodé, accès LSASS, dépôt en dossier suspect, clé Run, etc. Nos règles `100100` / `100110`
ciblent exactement les mêmes événements. Or **Wazuh n'émet qu'une seule alerte par événement**
(celle que l'arbre de règles résout comme la plus spécifique) : quand une native équivalente
existe, c'est elle qui « gagne », et la règle custom de niveau égal ne produit pas d'alerte
distincte. Les règles custom endpoint sont donc **redondantes**, pas cassées.

**Le contraste qui donne la vraie leçon.** Les règles **AD-spécifiques** custom, elles, se
déclenchent bien sous leur propre ID — `100120` (recon), `100130` (Kerberoasting), `100140`
(DCSync), `100202` (corrélation) — **parce que Wazuh n'a pas de règle native équivalente** pour
ces techniques. C'est exactement là qu'une règle custom apporte une valeur unique.

> **Principe de detection engineering retenu.** On n'écrit pas une règle custom pour tout : le
> ruleset natif couvre l'endpoint générique (PowerShell, LSASS, dépôts suspects) **et certaines
> modifications AD sensibles** (ajout à un groupe privilégié — voir ci-dessous). La valeur du
> custom est là où le natif est réellement absent — ici les attaques **Active Directory** sans
> équivalent natif (Kerberoasting, DCSync, reconnaissance LDAP) et surtout la **corrélation de
> chaînes** (§8). Vérifier l'existence d'une règle native
> (`grep -ri "<technique>" /var/ossec/ruleset/rules/`) **avant** d'écrire une règle custom évite
> le doublon.

**Troisième cas confirmé — `100150` (ajout à un groupe privilégié) supplanté par le natif
`60159`, avec un piège de localisation en prime.** L'ajout de `test-dcsync` à `Admins du
domaine` a bien été détecté, mais par la règle **native `60159`** (*« Domain Admins Group
Changed »*, niveau 12, MITRE `T1484`) — `grep '"id":"100150"'` reste vide. Deux leçons ici :
- **Supersession, comme pour l'endpoint** : le natif couvre déjà les modifications de groupes
  privilégiés, la custom `100150` est redondante.
- **Piège de localisation** : la custom `100150` matche sur des **noms de groupes en anglais**
  (`Domain Admins|Enterprise Admins|…`), or sur un AD **français** l'événement `4728` porte
  `targetUserName = "Admins du domaine"`. La règle n'aurait donc **jamais** matché, même sans
  supersession. À l'inverse, la native `60159` s'appuie sur le **SID/RID** du groupe
  (`…-512`, champ `targetSid`), **indépendant de la langue** — c'est la bonne pratique : pour
  toute règle AD ciblant un groupe/compte connu, **matcher par RID plutôt que par nom localisé**
  (`512` Domain Admins, `519` Enterprise Admins, `518` Schema Admins, `500` Administrateur).

**Conséquence pratique pour ce lab.** Les règles `100100`/`100150` sont conservées à titre
pédagogique (elles montrent comment écrire une règle Sysmon / Security), mais **la détection
réellement opérationnelle de ces techniques passe par les règles natives** (`92057`, `92213`,
`60159`, …). Deux exceptions **opérationnelles** parmi les customs endpoint : `100110` (LSASS)
gagne réellement grâce à un masque `grantedAccess` plus large que la native, et `100171` (clé Run)
applique justement la stratégie de la fin de section — elle **réhausse** la native silencieuse
`92300` (niveau 0) via `if_sid` pour la rendre actionnable (niveau 8, §7.5). Pour la timeline (§13) et les captures, on référence l'ID
effectivement déclenché (natif ou custom), pas l'ID « prévu ». Deux options si l'on tient à voir
sa propre règle gagner : monter son niveau **au-dessus** de la native équivalente, ou la cibler
sur un pattern que la native ne couvre pas — mais pour ce projet, s'appuyer sur le natif (et
réserver le custom à l'AD sans équivalent) est le choix le plus mûr.

### 5.5 Finding — Windows Defender bloque le dump LSASS *avant* le SIEM (défense en profondeur)

**Constat.** Le test de `100110` (dump LSASS via `procdump -ma lsass.exe`) **échoue au niveau de
l'endpoint** : `procdump` renvoie *« Accès refusé »* et une notification *« Sécurité Windows —
Menaces détectées »* apparaît. **Windows Defender bloque l'accès mémoire à LSASS** (protection
anti-vol d'identifiants) — l'attaque n'aboutit pas, et aucun dump n'est produit.

**C'est un résultat, pas un échec.** C'est de la **défense en profondeur** : sur un Windows à
jour, la technique de credential dumping classique est neutralisée *au niveau du poste*, sans
que le SIEM ait besoin d'intervenir. **Trois couches défensives distinctes** se sont
manifestées, révélées une par une :
1. **Defender / protection LSASS** bloque `procdump` (détection « Menaces détectées »,
   `Accès refusé`) — l'attaque ne démarre même pas.
2. **Tamper Protection** empêche de désactiver Defender par script :
   `Set-MpPreference -DisableRealtimeMonitoring $true` **n'a aucun effet** (le dump reste
   bloqué après). Volontaire — Defender ne se désactive que **manuellement dans l'interface**,
   jamais par une commande qu'un attaquant pourrait scripter.
3. **LSASS en processus protégé (RunAsPPL / Protected Process Light)** : même Defender désactivé,
   `procdump` échoue avec `Error opening lsass.exe (888): Accès refusé (0x5)`. LSASS tourne en
   PPL — sa mémoire est inaccessible même à un administrateur avec `SeDebugPrivilege`. État
   vérifiable :
   ```powershell
   Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name RunAsPPL
   # RunAsPPL = 1 : activé avec verrou UEFI ; = 2 : activé sans verrou UEFI (désactivable par registre)
   ```

Ces trois points sont un **excellent contenu défensif** : l'attaque échoue par design à trois
niveaux, et même la tentative de neutraliser l'AV est verrouillée. Sur un poste durci, le
credential dumping « à la Mimikatz/procdump » ne passe pas — le SIEM voit alors surtout *les
tentatives* (via Defender/EID 10 si la couche est levée), pas le vol réussi.

**Voie 1 — assumer le blocage (recommandé pour la narration).** On documente que LSASS dumping
est stoppé nativement, on note que c'est la posture réaliste d'un poste durci, et on passe.

**Voie 2 — valider quand même la règle SIEM `100110`** (en lab isolé contrôlé uniquement).
**Réalisée et validée.** Ce qu'il a fallu faire, dans l'ordre exact qui a fonctionné :

1. **Désactiver Tamper Protection à la main** — *Sécurité Windows → Protection contre les virus
   et menaces → Gérer les paramètres → Protection contre les falsifications → Désactivé*. **Non
   scriptable**. C'est le verrou : tant qu'elle est active, Defender **se réarme** et annule
   toute désactivation par script (symptôme : le dump remarche un instant puis rebloque).
2. Lever le reste des couches (PowerShell **admin**) — la règle **ASR anti-vol LSASS** est une
   protection séparée qui bloque même temps réel off :
   ```powershell
   Set-MpPreference -DisableRealtimeMonitoring $true
   Add-MpPreference -AttackSurfaceReductionRules_Ids 9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2 -AttackSurfaceReductionRules_Actions Disabled
   Add-MpPreference -ExclusionPath "$env:TEMP","C:\lab"
   Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name RunAsPPL -Value 0   # reboot requis
   Get-MpComputerStatus | Select-Object IsTamperProtected, RealTimeProtectionEnabled   # les DEUX = False avant de dumper
   ```
3. **Faire capturer l'accès LSASS par Sysmon** — piège majeur : la config **SwiftOnSecurity ne
   loggue PAS `ProcessAccess` (EID 10) vers lsass**. Le dump réussissait (85 Mo écrits) mais
   **aucun EID 10** n'apparaissait. Il faut une config qui inclut explicitement lsass :
   ```powershell
   @'
   <Sysmon schemaversion="4.90">
     <HashAlgorithms>SHA256</HashAlgorithms>
     <EventFiltering>
       <ProcessAccess onmatch="include">
         <TargetImage condition="image">lsass.exe</TargetImage>
       </ProcessAccess>
     </EventFiltering>
   </Sysmon>
   '@ | Set-Content "$env:TEMP\sysmon-lsass.xml" -Encoding ASCII
   & "$env:TEMP\Sysmon\Sysmon64.exe" -c "$env:TEMP\sysmon-lsass.xml"
   ```
4. **Le dump + résultat** :
   ```powershell
   & "$env:TEMP\Procdump\procdump.exe" -accepteula -ma lsass.exe C:\lab\lsass.dmp
   ```
   **Résultat confirmé** : la règle **custom `100110`** se déclenche (niveau 13, MITRE
   `T1003.001` / LSASS Memory), `sourceImage: procdump.exe` → `targetImage: lsass.exe`,
   `grantedAccess: 0x1FFFFF`, `sourceUser: LAB\Administrateur`. Ici la **custom gagne** sur la
   native (contrairement à l'endpoint générique, §5.4) grâce au masque d'accès spécifique
   `0x1FFFFF`.
5. **Nettoyage éthique + remise en état durci** (obligatoire) :
   ```powershell
   Remove-Item C:\lab\*.dmp -Force
   Set-MpPreference -DisableRealtimeMonitoring $false
   Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name RunAsPPL -Value 2
   # puis RÉACTIVER Tamper Protection dans l'interface, reboot
   ```

> **Piège de lecture rencontré** : dans une des fenêtres, `Get-WinEvent … Sysmon/Operational`
> a renvoyé *« aucun journal … »* alors que Sysmon tournait — soit fenêtre non élevée (§4.4),
> soit requête lancée avant que le service ait réécrit le canal. Toujours vérifier dans une
> console **admin** et laisser quelques secondes après une action.

> **Idée d'amélioration (dette)** : collecter le canal `Microsoft-Windows-Windows Defender/Operational`
> côté agent (`<localfile>`) permettrait de **remonter le blocage Defender lui-même** dans Wazuh
> (EID 1116/1117) — on détecterait alors *la tentative* de dump même quand elle échoue. À ajouter.

---

## 6. Active Directory — vérification, DHCP, jonction, audit

Objectif : s'appuyer sur le domaine existant, y joindre le client, et activer l'audit AD qui
alimente les détections de la section 7. Bloc **nouveau** du projet : identité, Windows
Security Event Logs AD, politique d'audit.

### 6.1 Vérifier le contrôleur de domaine existant

> **Le domaine existe déjà.** `SRV-AG` est un DC actif pour `lab.local` / `LAB` (DNS + DHCP).
> **Aucune promotion.** Ne jamais exécuter `Install-ADDSForest` ici ni sur un clone :
> ça créerait une **seconde forêt**, avec deux DNS autoritaires concurrents.

État du domaine, des services et des rôles FSMO :
```powershell
Get-ADDomain | Select-Object DNSRoot, NetBIOSName, DomainMode, PDCEmulator, InfrastructureMaster
Get-ADForest | Select-Object Name, ForestMode, SchemaMaster, DomainNamingMaster
Get-Service NTDS, DNS, Netlogon, KDC, W32Time | Format-Table Name, Status, StartType
```
Vérification : `DNSRoot = lab.local`, `NetBIOSName = LAB`, cinq services `Running`, cinq
rôles FSMO portés par `SRV-AG`.

Santé de la réplication et des SRV (ce qui casse en premier sur un DC souvent éteint) :
```powershell
dcdiag /test:services /test:replications /test:advertising
nltest /dsgetdc:lab.local
Resolve-DnsName -Name _ldap._tcp.dc._msdcs.lab.local -Type SRV
```
Vérification : `dcdiag` `passed` sur les trois tests, `nltest` retourne le DC avec les
drapeaux `PDC`/`GC`/`DS`, la requête SRV renvoie `_ldap`.

#### Incident — le nom d'ordinateur du DC n'est pas `SRV-AG`

**Constat.** Dans la console DHCP, le nœud serveur s'affiche `win-ost6aoffepn.lab.local` :
nom généré à l'installation, jamais changé. `SRV-AG` est le nom de la **VM**, pas le nom
d'ordinateur Windows. Conséquence : DNS, SPN du compte machine, nom d'agent Wazuh et règles
qui filtrent dessus ne portent pas le nom attendu.

**Cause racine.** VM promue DC sans renommage préalable. Un DC ne se renomme pas avec
`Rename-Computer` (refusé) : il faut `netdom computername`, qui ajoute le nom en alias, le
bascule en principal, puis retire l'ancien.

Constater le nom réel :
```powershell
hostname
(Get-CimInstance Win32_ComputerSystem).Name
```

**Résolution — renommer le DC en `SRV-AG` (option retenue) :**
```powershell
netdom computername win-ost6aoffepn.lab.local /add:SRV-AG.lab.local
netdom computername win-ost6aoffepn.lab.local /makeprimary:SRV-AG.lab.local
Restart-Computer -Force
```
Après redémarrage, retirer l'ancien nom et forcer la réinscription DNS :
```powershell
netdom computername SRV-AG.lab.local /remove:win-ost6aoffepn.lab.local
ipconfig /registerdns
Restart-Service Netlogon
dcdiag /test:dns /DnsRecordRegistration
```
Vérification : `hostname` = `SRV-AG`, `Resolve-DnsName srv-ag.lab.local` répond, `dcdiag` ne
signale plus d'enregistrement manquant.

> Le renommage casse ce qui pointait sur l'ancien nom : **autorisation DHCP dans AD** (à
> refaire, §6.2), agent Zabbix, agent Wazuh si déjà enrôlé (réenrôler avec le nouveau nom).
> C'est pour ça qu'on le fait **maintenant**, avant d'instrumenter. Le nom d'agent Wazuh reste
> fixé à l'enrôlement (`WAZUH_AGENT_NAME="SRV-AG"`) et est indépendant du nom d'ordinateur.

#### Incident réel — relation de confiance cassée après renommage concurrent au changement d'IP

**Constat.** Lors de la première tentative sur ce lab, le changement d'IP du DC (§2.1,
`192.168.1.51` → `10.10.10.5`, `ipconfig /registerdns`, `Restart-Service Netlogon`) et le
renommage en `SRV-AG` ont été enchaînés sans vérifier chaque étape séparément. Au
redémarrage suivant, l'ouverture de session `LAB\Administrateur` a échoué avec : *« La base
de données de sécurité du serveur n'a pas de compte d'ordinateur pour la relation
d'approbation avec cette station de travail »*.

**Cause racine.** Empiler deux changements d'identité de la machine (adresse réseau **et**
nom) sans valider le premier avant d'attaquer le second a désynchronisé le canal Netlogon.
Impossible de diagnostiquer lequel des deux changements est en cause quand ils sont faits
ensemble — c'est exactement le genre de situation qu'un DC de lab unique ne pardonne pas
(pas d'autre DC pour rattraper via réplication).

**Résolution.** Restauration d'un snapshot VirtualBox antérieur au changement d'IP (état
`win-ost6aoffepn` / `192.168.1.51`, domaine sain confirmé par `dcdiag`), puis reprise dans
le **bon ordre** : renommage complet et vérifié sur le réseau encore stable (§6.1 ci-dessus),
**puis seulement ensuite** la migration réseau (§2.1). Cette fois, aucune erreur de confiance.

**Leçon retenue, appliquée dans ce runbook.** Un seul changement d'identité machine à la
fois, chacun vérifié (`hostname`, `Get-ADDomainController`, `dcdiag`, reconnexion domaine)
avant de passer au suivant. D'où l'avertissement en tête de la section 2.

#### Incident réel — délégation DNS `_msdcs` orpheline après renommage

**Constat.** Une fois le renommage terminé et `Resolve-DnsName srv-ag.lab.local` répondant
correctement, `dcdiag /test:dns` échouait quand même sur la colonne **`Del`**
(Delegations) : *« serveur DNS : win-ost6aoffepn.lab.local. IP :192.168.1.51 [Broken
delegated domain _msdcs.lab.local.] »*.

**Cause racine.** `netdom computername` met à jour le nom de la machine et ses
enregistrements DNS principaux, mais **pas** le nœud de délégation `_msdcs` à l'intérieur de
la zone `lab.local` : celui-ci gardait un enregistrement NS pointant l'ancien nom, avec son
enregistrement A (glue) associé toujours présent.
```powershell
Get-DnsServerResourceRecord -ZoneName "lab.local" -RRType Ns
Get-DnsServerResourceRecord -ZoneName "lab.local" -RRType A | Where-Object HostName -like "*ost6aoffepn*"
```
Confirmait : NS `_msdcs` → `win-ost6aoffepn.lab.local.` (orphelin), A `win-ost6aoffepn` →
`192.168.1.51` (glue orpheline) — alors que les NS `@` des deux zones (`lab.local` et
`_msdcs.lab.local`) pointaient déjà correctement vers `srv-ag.lab.local.`.

**Résolution.**
```powershell
Remove-DnsServerResourceRecord -ZoneName "lab.local" -RRType Ns -Name "_msdcs" -RecordData "win-ost6aoffepn.lab.local." -Force
Add-DnsServerResourceRecord -Ns -ZoneName "lab.local" -Name "_msdcs" -NameServer "srv-ag.lab.local."
Remove-DnsServerResourceRecord -ZoneName "lab.local" -RRType A -Name "win-ost6aoffepn" -RecordData "192.168.1.51" -Force
```
Vérification : `dcdiag /test:dns /test:advertising` — les six colonnes (`Auth`, `Basc`,
`Forw`, `Del`, `Dyn`, `RReg`) passent `PASS`.

> À vérifier systématiquement après tout renommage de DC : le nettoyage NS/A ne se limite
> pas à la zone principale, la délégation `_msdcs` doit être contrôlée séparément.

### 6.2 Finaliser le rôle DHCP sur le DC

> **Rôle déjà installé, étendue déjà créée.** On constate, on comble les manques, on encadre.
> Ne pas rejouer `Install-WindowsFeature DHCP` ni `Add-DhcpServerv4Scope`.

#### 6.2.1 État constaté (avant migration réseau)

Relevé effectué dans la console DHCP, quand les VM étaient encore en pont :

| Élément | Valeur constatée | Statut |
|---|---|---|
| Serveur | `win-ost6aoffepn.lab.local` | Rôle installé, service démarré |
| Étendue | `[192.168.1.0] LAN-Lab` | **Active** |
| Pool | `192.168.1.52` → `192.168.1.200` | Défini |
| Option 006 — Serveurs DNS | `192.168.1.51` (le DC) | Correcte |
| Option 015 — Nom de domaine DNS | `lab.local` | Correcte |
| Option 003 — Routeur | *absente* | Manquante |
| Baux | *aucun* | À expliquer |
| Réservations / Stratégies / Filtres | *aucun* | Non configurés |

Sur l'absence de baux : une étendue active qui n'a jamais servi une adresse s'explique le plus
souvent par un **serveur non autorisé dans AD** — un serveur DHCP Windows membre d'un domaine
vérifie son autorisation au démarrage et **refuse de répondre** sinon. `Get-DhcpServerInDC`
tranche : sortie vide = pas autorisé.

#### 6.2.2 Pourquoi l'isolation règle le problème de fond

En pont, deux serveurs DHCP (la box et le DC) coexistent sur le même domaine de diffusion
sans arbitrage : le client retient le premier `DHCPOFFER`. Trois conséquences — bail parasite
vers le foyer, jonction de domaine **non déterministe** pour `WIN-CLIENT`, collision
d'adresses (les pools se recouvrent). **La migration Host‑Only de §2.1 supprime les trois** :
le DC devient le seul DHCP de `10.10.10.0/24`.

#### 6.2.3 Reconfigurer l'étendue sur le réseau isolé

L'ancienne étendue `192.168.1.0` n'a plus lieu d'être sur le réseau isolé. La désactiver, en
créer une sur `10.10.10.0/24` :
```powershell
Set-DhcpServerv4Scope -ScopeId 192.168.1.0 -State InActive
Add-DhcpServerv4Scope -Name "LAB-10" -StartRange 10.10.10.100 -EndRange 10.10.10.200 -SubnetMask 255.255.255.0
Set-DhcpServerv4OptionValue -ScopeId 10.10.10.0 -DnsServer 10.10.10.5 -DnsDomain "lab.local"
```
Vérification :
```powershell
Get-DhcpServerv4Scope | Format-Table ScopeId,StartRange,EndRange,State
Get-DhcpServerv4OptionValue -ScopeId 10.10.10.0 | Where-Object OptionId -in 6,15
```
La nouvelle étendue est `Active`, options 006 = `10.10.10.5` et 015 = `lab.local`. Pas
d'option 003 (routeur) : le réseau est volontairement sans passerelle pendant la section 7.

#### 6.2.4 Autoriser dans AD et durcir

Autoriser le serveur (indispensable pour qu'il réponde) :
```powershell
netsh dhcp add securitygroups
Restart-Service DHCPServer
Add-DhcpServerInDC -DnsName "srv-ag.lab.local" -IPAddress 10.10.10.5
Get-DhcpServerInDC
```
Vérification : `Get-DhcpServerInDC` liste le serveur avec son FQDN et son IP. Journal :
**Event ID 1044** dans `Microsoft → Windows → DHCP-Server`.

Détection de conflit + filtre sur les MAC VirtualBox (seules les VM du lab peuvent obtenir un
bail) :
```powershell
Set-DhcpServerSetting -ConflictDetectionAttempts 2
Add-DhcpServerv4Filter -List Allow -MacAddress "08-00-27-*" -Description "VM VirtualBox du lab"
Set-DhcpServerv4DnsSetting -DynamicUpdates "Always" -DeleteDnsRRonLeaseExpiry $true
Get-DhcpServerv4Filter -List Allow | Format-Table MacAddress,Description
```
Vérification : `ConflictDetectionAttempts = 2`, filtre `Allow` présent. Attention : une liste
d'autorisation **bloque tout ce qui n'y figure pas** — la MAC de `WIN-CLIENT` doit être en
`08:00:27`.

#### Incident réel — doublon d'autorisation DHCP après le renommage du DC

**Constat.** Après avoir autorisé le serveur DHCP sous son nouveau nom (`srv-ag.lab.local` /
`10.10.10.5`, §6.2.4), `Get-DhcpServerInDC` listait **deux** entrées :
```
10.10.10.5    srv-ag.lab.local
192.168.1.51  win-ost6aoffepn.lab.local
```

**Cause racine.** L'autorisation AD est indexée par la paire nom+IP, pas par la machine
physique. Ré-autoriser sous une nouvelle identité (après renommage du DC, §6.1, et migration
réseau, §2.1) **ajoute** une entrée, ne remplace pas l'ancienne — celle-ci reste en orpheline,
pointant un nom et une IP qui n'existent plus.

**Résolution :**
```powershell
Remove-DhcpServerInDC -DnsName "win-ost6aoffepn.lab.local" -IPAddress 192.168.1.51
Get-DhcpServerInDC
```
Vérification : une seule entrée doit rester, `srv-ag.lab.local` / `10.10.10.5`.

### 6.3 Joindre `WIN-CLIENT` au domaine

Le client reçoit son IP et son DNS du DC :
```powershell
Set-NetIPInterface -InterfaceAlias "Ethernet" -Dhcp Enabled
Set-DnsClientServerAddress -InterfaceAlias "Ethernet" -ResetServerAddresses
ipconfig /renew
ipconfig /all      # verifier : IP en 10.10.10.1xx, DNS = 10.10.10.5
```
Puis joindre :
```powershell
nltest /dsgetdc:lab.local
Add-Computer -DomainName "lab.local" -Credential (Get-Credential LAB\Administrator) -Restart
```
Vérification après reboot : ouverture de session avec un compte du domaine, puis
`(Get-CimInstance Win32_ComputerSystem).Domain` → `lab.local`.

#### Équivalent en interface graphique (Windows 11)

> ⚠️ **Prérequis bloquant** : la jonction à un domaine AD ne fonctionne que sur **Windows 11
> Pro / Enterprise / Education**, jamais sur **Home**. Vérifier avant tout le reste :
> **Paramètres → Système → Informations système** → ligne **Édition** sous « Spécifications
> Windows ». Si `Home`, il faut une licence Pro avant de continuer — aucune des étapes
> suivantes n'aboutira sinon (l'option de jonction est absente, `Add-Computer` échoue).

1. **Renommer en `WIN-CLIENT`** (avant de joindre, pas après) : **Paramètres → Système →
   Informations système** → section « Spécifications de l'appareil » → **Renommer ce PC** →
   `WIN-CLIENT` → **Suivant** → **Redémarrer maintenant**.
2. **Vérifier le réseau** : **Paramètres → Réseau et Internet** → clic sur la connexion
   Ethernet active → propriétés de la connexion. Contrôler trois lignes : Adresse IPv4
   (`10.10.10.1xx`), Serveur DHCP (`10.10.10.5` — la preuve que c'est le DC qui a servi),
   Serveur DNS (`10.10.10.5`). Ne pas continuer si l'une des trois ne correspond pas.
3. **Rejoindre le domaine** : recherche Windows → « Voir le nom de cet ordinateur » → dans la
   fenêtre **Système**, **Modifier les paramètres** → onglet **Nom de l'ordinateur** →
   **Modifier...** → cocher **Domaine**, taper `lab.local` → **OK** → identifiants
   `LAB\Administrateur` → **OK**. Message **« Bienvenue dans le domaine lab.local »** attendu
   → **Redémarrer maintenant**.
4. **Vérifier** : à la reconnexion, **Autre utilisateur** → `LAB\` + compte du domaine. Puis
   **Paramètres → Système → Informations système** → le domaine `lab.local` doit apparaître à
   la place du groupe de travail.

> **Incident type.** Pas de message de bienvenue, mais « impossible de contacter un contrôleur
> de domaine » → ne pas retenter immédiatement, revenir à l'étape 2 : c'est presque toujours le
> DNS qui ne pointe pas (encore) vers `10.10.10.5`.

Créer les comptes de test et un compte de service (support Kerberoasting) :
```powershell
# Sur SRV-AG
New-ADUser -Name "svc_sql" -SamAccountName "svc_sql" `
  -ServicePrincipalNames "MSSQLSvc/srv-ag.lab.local:1433" `
  -Enabled $true -AccountPassword (Read-Host -AsSecureString) -PasswordNeverExpires $true
New-ADUser -Name "j.dupont" -SamAccountName "j.dupont" -Enabled $true -AccountPassword (Read-Host -AsSecureString)
```
Vérification : `Get-ADUser svc_sql -Properties ServicePrincipalNames` montre le SPN.

**Incident type.** Le client obtient une IP mais un DNS ≠ `10.10.10.5` → jonction en échec
(« impossible de contacter un contrôleur de domaine »). Cause racine : bail résiduel ou option
006 non poussée. Résolution : `ipconfig /release; ipconfig /renew; ipconfig /flushdns`, et
vérifier l'option 006 (§6.2.3).

### 6.4 Activer l'audit AD

Sans audit avancé, la plupart des attaques AD ne laissent pas de trace exploitable. Sur
`SRV-AG` :
On active **par GUID** (et non par nom) : sur un Windows **français** les noms de sous-catégories
sont traduits et un `auditpol /set /subcategory:"Kerberos..."` échoue silencieusement. Les GUID
sont identiques quelle que soit la langue (même principe que le matching par SID/RID côté règles).
C'est ce que fait `setup-dc.ps1` ; les 7 sous-catégories couvrent **toutes** les détections AD de
ce lab :
```powershell
# 4769 Kerberos Service Ticket Operations (Kerberoasting 100130)
auditpol /set /subcategory:"{0CCE9240-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable
# 4768 Kerberos Authentication Service (AS-REP Roasting 100131, TGT)
auditpol /set /subcategory:"{0CCE9242-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable
# 4662 Directory Service Access (reconnaissance 100120 / DCSync 100140) - SACL requise en plus, cf. §7.6
auditpol /set /subcategory:"{0CCE923B-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable
# 4776 Credential Validation (NTLM)
auditpol /set /subcategory:"{0CCE923F-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable
# 4728/4732 Security Group Management (ajout groupe privilégié - natif 60159)
auditpol /set /subcategory:"{0CCE9237-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable
# 4624/4625 Logon (logon réseau NTLM 100160, bruteforce)
auditpol /set /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable
# 4698 Other Object Access Events (tâche planifiée 100170)
auditpol /set /subcategory:"{0CCE9227-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable
```
Enrôler l'agent Wazuh sur `SRV-AG` (comme §4.2, `WAZUH_AGENT_NAME="SRV-AG"`) et remonter le
journal `Security` :
```xml
<localfile>
  <location>Security</location>
  <log_format>eventchannel</log_format>
</localfile>
```
Vérification :
```powershell
auditpol /get /category:* | findstr /i "Kerberos Directory Credential Logon"
```
Sous‑catégories en `Success and Failure`. Côté Wazuh : `agent_control -l` liste `SRV-AG`
`Active`, un login domaine génère `4624`/`4768` visibles dans Discover.

#### Reproductibilité — scripts idempotents (chantier « lab reproductible »)

La campagne de validation a révélé plusieurs **dérives de configuration** qui rendaient les tests
non reproductibles (config Sysmon écrasée par un test précédent, `svc_sql` repassé en AES, sous-
catégorie d'audit absente, canal System non collecté). Pour qu'un redéploiement du lab reparte
d'un état correct **sans re-diagnostiquer**, trois scripts versionnés (`scripts/`) :

| Script | Machine | Rôle |
|--------|---------|------|
| `setup-dc.ps1` | SRV-AG | Configure le DC de façon **idempotente** : sous-catégories d'audit **par GUID** (locale-indépendant), `svc_sql` RC4-capable (`msDS-SupportedEncryptionTypes=4`). |
| `healthcheck-dc.ps1` | SRV-AG | Vérifie (lecture seule) que l'audit et `svc_sql` sont dans l'état attendu — détecte une dérive avant de lancer un scénario. |
| `validate-pipeline.ps1` | WIN-CLIENT | Vérifie l'endpoint : Sysmon actif, **config Sysmon complète** (LSASS EID 10 **et** clés Run EID 13 — pas une config partielle), agent Wazuh, canal Sysmon **et** canal System collectés. |

> **Point de méthode important — l'audit par GUID.** Sur un Windows **français**, les noms de
> sous-catégories `auditpol` sont **traduits** (« Ouverture de session », « Accès au service
> d'annuaire »…). Un script qui les active par **nom anglais** échoue silencieusement. Les scripts
> ci-dessus utilisent donc les **GUID** (identiques quelle que soit la langue) — même leçon que le
> matching par SID/RID côté règles (§5.4). Les GUID utilisés : `{0CCE9240…}` (4769), `{0CCE9242…}`
> (4768), `{0CCE923B…}` (4662), `{0CCE923F…}` (4776), `{0CCE9237…}` (4728/4732), `{0CCE9215…}`
> (4624/4625), `{0CCE9227…}` (4698).

> **Config Sysmon canonique.** Le fichier `sysmon/sysmonconfig.xml` du dépôt couvre **tous** les
> EID nécessaires (1, 3, 8, 10-LSASS, 11, 13-Run, 22). **Ne jamais** pousser une config partielle
> de test (ex. `ProcessAccess`-only) sur l'hôte : elle **remplace** la config complète et casse
> les autres détections (piège vécu sur `100171`, §7.5). Toujours redéployer depuis ce fichier.

**Validation du healthcheck — un second piège de locale (« Réussite »).** Au premier passage,
`healthcheck-dc.ps1` signalait 5 sous-catégories `OFF` alors que `100120`/`100130`/`100140`
venaient de remonter — donc l'audit **était** actif. Cause : sur un Windows **FR**, `auditpol`
affiche le succès sous le libellé **« Réussite »** (et non « Succès »). Le test cherchait `Succès`/
`Success` → faux négatif. C'est la **même famille de piège que les noms de sous-catégories** : ne
jamais parser un libellé localisé. Le script teste désormais un motif tolérant
(`succ|ussite` pour le succès, `failure|[eé]chec` pour l'échec) et distingue « succès » de
« succès+échec ». Prérequis de détection = audit en **succès** (nos events sont des succès) ;
l'**échec** n'est utile que pour les scénarios d'échec (bruteforce `4625`, AS-REP `4768` KO — voir
extension MITRE). `setup-dc.ps1` active les deux par sécurité.

---

## 7. Scénarios de détection AD (défensif, contrôlé, isolé)

Cadre : lab isolé, comptes jetables, réseau sans route externe (NAT coupée). Pour chaque
scénario : déclencheur, ce qu'on observe, règle d'appui, documentation. Les règles vivent dans
`wazuh/rules/local_rules.xml`.

### 7.1 Reconnaissance AD — SharpHound / BloodHound (T1087, T1069)

- **Déclencheur** : collecte SharpHound depuis `WIN-CLIENT` avec un compte du domaine.
- **Observé** : rafale de requêtes LDAP et de sessions vers le DC ; Sysmon EID 3 (389/445) et
  EID 1 (processus de collecte) ; volume d'événements `4662` (Directory Service Access).
- **Règle** : corrélation `4662` en rafale + processus non listé.

```xml
<rule id="100120" level="10" frequency="30" timeframe="60">
  <if_matched_group>windows_security</if_matched_group>
  <field name="win.system.eventID">^4662$</field>
  <description>AD: reconnaissance LDAP massive - possible BloodHound (T1087)</description>
  <mitre><id>T1087.002</id></mitre>
  <group>ad_recon,</group>
</rule>
```
- **Documentation** : capture du pic LDAP dans Discover + requête `rule.groups: ad_recon`.

### 7.2 Kerberoasting (T1558.003)

- **Déclencheur** : demande de tickets de service pour le SPN `MSSQLSvc/...` de `svc_sql`, en
  chiffrement RC4.
- **Observé** : **4769** avec `Ticket Encryption Type = 0x17` (RC4) pour un compte
  utilisateur — signature classique.

```xml
<rule id="100130" level="12">
  <if_group>windows_security</if_group>
  <field name="win.system.eventID">^4769$</field>
  <field name="win.eventdata.ticketEncryptionType">^0x17$</field>
  <description>AD: possible Kerberoasting - ticket service RC4 (T1558.003)</description>
  <mitre><id>T1558.003</id></mitre>
</rule>
```
- **Documentation** : `rule.id: 100130`, capture de `ticketEncryptionType: 0x17` et `serviceName`.

#### Prérequis réel — `svc_sql` doit être RC4-capable, sinon le DC délivre de l'AES (pas de match)

**Constat.** En rejouant le Kerberoasting, `100130` **ne se déclenchait plus** alors que la
demande de ticket aboutissait. Vérification dans `archives.json` : le `4769` obtenu portait
`ticketEncryptionType = **0x12**` (AES256), pas `0x17` (RC4). Or `100130` cible `0x17` — le
chiffrement **faible** qui rend un ticket crackable hors-ligne, donc la vraie signature du
Kerberoasting.

**Cause racine.** L'attribut `msDS-SupportedEncryptionTypes` de `svc_sql` était **vide**. Sur un
DC Windows Server 2022, un compte sans préférence explicite se voit délivrer un ticket **AES par
défaut**. Sans compte de service « faible », il n'y a mécaniquement **rien à Kerberoaster** — et
`100130` ne peut pas remonter. (C'est un cas de **dérive de configuration** : l'attribut avait été
posé lors de la 1re validation puis s'est retrouvé vide — voir chantier « lab reproductible ».)

**Résolution.** Rendre `svc_sql` RC4-capable — ce qui reproduit fidèlement un compte de service
legacy, la cible typique du Kerberoasting :
```powershell
Set-ADUser svc_sql -Replace @{"msDS-SupportedEncryptionTypes"=4}   # 4 = RC4-HMAC
klist purge   # vider le cache Kerberos pour forcer une demande fraîche
# puis redemander le ticket : le 4769 repart en 0x17, 100130 se déclenche
```
> **À figer dans la config de base** (`svc_sql` créé **avec** `msDS-SupportedEncryptionTypes=4`),
> pour que le scénario Kerberoasting soit reproductible sans re-diagnostiquer l'enctype.

### 7.3 DCSync (T1003.006)

- **Déclencheur** : réplication de secrets depuis `WIN-CLIENT` avec un compte disposant
  (volontairement, pour le test) des droits de réplication.
- **Observé** : **4662** avec les GUID de propriété étendue `DS-Replication-Get-Changes`
  (`1131f6aa-...`) / `...-All`, déclenché par un principal qui n'est pas un DC.

```xml
<rule id="100140" level="14">
  <if_group>windows_security</if_group>
  <field name="win.system.eventID">^4662$</field>
  <field name="win.eventdata.properties" type="pcre2">1131f6aa-9c07-11d1-f79f-00c04fc2dcd2</field>
  <description>AD: DCSync - réplication de secrets par un non-DC (T1003.006)</description>
  <mitre><id>T1003.006</id></mitre>
</rule>
```
- **Documentation** : alerte + capture du GUID et du compte source.

**Choix d'outil : DSInternals, pas Mimikatz/Impacket.** Pour simuler le DCSync, ce lab utilise
[DSInternals](https://github.com/MichaelGrafnetter/DSInternals), un module PowerShell **public
et légitime**, conçu pour l'audit de sécurité AD (détection de mots de passe faibles, etc.) —
cohérent avec le positionnement strictement défensif du projet, et qui évite les alertes
antivirus/EDR que déclenche presque systématiquement Mimikatz sur un Windows Server à jour.
Contrepartie : DSInternals réplique le schéma AD lui-même avant de répliquer un compte (les
outils "attaquants" classiques utilisent un schéma précompilé et n'ont pas ce problème) — voir
l'incident ci-dessous, qui en découle directement.

#### Incident réel — DCSync avec un compte à faible privilège, trois causes en cascade

**Constat.** `Get-ADReplAccount -SamAccountName krbtgt -Server srv-ag.lab.local -Credential
$cred` échouait systématiquement, avec trois erreurs différentes selon l'étape corrigée —
classique effet d'oignon où chaque couche masque la suivante.

**Cause 1 — mot de passe du compte de test jamais confirmé.** Le compte `test-dcsync` avait
été créé via l'assistant graphique (ADUC), où l'opérateur choisit son propre mot de passe —
mais ce mot de passe n'a jamais été communiqué/confirmé, et un mot de passe par défaut supposé
(non reproduit ici) a été utilisé par erreur pour tous les tests suivants. Résultat : un échec
au tout premier appel RPC (`DrsConnection.Bind`, "Accès refusé"), qui ressemble à s'y méprendre
à un problème de droits alors que c'est un problème d'identifiants. **Piège associé** :
`PrincipalContext.ValidateCredentials()` a renvoyé un **faux négatif** même pour le compte
`Administrateur` (dont les identifiants sont pourtant corrects et fonctionnaient déjà par
ailleurs) — ne pas se fier à cette méthode pour diagnostiquer un mot de passe dans cet
environnement. Le test fiable est une vraie tentative d'ouverture de session :
```powershell
runas /user:LAB\test-dcsync cmd
```
Une fenêtre `cmd` qui s'ouvre confirme un mot de passe valide ; l'erreur `1326` confirme un
mot de passe invalide — sans ambiguïté, contrairement à `ValidateCredentials`.
Correction (sur `SRV-AG`) :
```powershell
Set-ADAccountPassword -Identity test-dcsync -Reset -NewPassword (Read-Host "Nouveau mot de passe" -AsSecureString)
```

**Cause 2 — DNS pollué par une IPv6 résiduelle sur `WIN-CLIENT`.** Après un basculement
NAT on/off (pour installer le module DSInternals, réseau isolé oblige — voir plus bas),
l'interface a récupéré un serveur DNS IPv6 parasite (`2a01:cb1c:...`, probablement une
annonce de routeur IPv6 côté FAI), en plus du DNS IPv4 correct (`10.10.10.5`). Windows
préfère IPv6 par défaut quand les deux sont présents sur une interface : `srv-ag.lab.local`
devenait alors injoignable ("Hôte inconnu"), sans lien apparent avec la cause. Correction
(PowerShell **en administrateur local**, sinon "Accès refusé") :
```powershell
Disable-NetAdapterBinding -Name "Ethernet" -ComponentID ms_tcpip6
ipconfig /flushdns
```
Repéré au passage (dette technique, non bloquante) : `SRV-AG` avait aussi un enregistrement
DNS résiduel `10.0.3.15` (ancienne IP NAT) en plus du bon `10.10.10.5` — à nettoyer avec
`Remove-DnsServerResourceRecord -ZoneName "lab.local" -Name "srv-ag" -RRType A -RecordData "10.0.3.15" -Force`.

**Cause 3 — DSInternals réplique le schéma AD avant le compte cible, sur une partition à
part.** Une fois le mot de passe et le DNS corrigés, l'erreur change et devient précise :
*"L'accès à la réplication a été refusé"*, avec la pile d'appels pointant vers
`FetchFullSchema` → `GetNCChanges`. `Get-ADReplAccount` a besoin de répliquer le **schéma
Active Directory** avant de pouvoir interpréter les attributs du compte demandé — et le
schéma vit dans sa **propre partition de réplication** (`CN=Schema,CN=Configuration,...`),
distincte du domaine (`DC=lab,DC=local`) *et* de la partition Configuration
(`CN=Configuration,...`) elle-même : accorder les droits sur l'une ne les propage **pas**
automatiquement aux autres (pas d'héritage entre partitions). Il faut donc les trois :
```powershell
# Sur SRV-AG, à répéter pour chacun des trois chemins :
#   AD:\DC=lab,DC=local
#   AD:\CN=Configuration,DC=lab,DC=local
#   AD:\CN=Schema,CN=Configuration,DC=lab,DC=local
$path = "AD:\CN=Schema,CN=Configuration,DC=lab,DC=local"   # exemple pour le schéma
$acl = Get-Acl $path
$sid = New-Object System.Security.Principal.SecurityIdentifier((Get-ADUser test-dcsync).SID)
$guid1 = New-Object Guid "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"   # DS-Replication-Get-Changes
$guid2 = New-Object Guid "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"   # DS-Replication-Get-Changes-All
$rule1 = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($sid, "ExtendedRight", "Allow", $guid1)
$rule2 = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($sid, "ExtendedRight", "Allow", $guid2)
$acl.AddAccessRule($rule1)
$acl.AddAccessRule($rule2)
Set-Acl -Path $path -AclObject $acl
```
**Note pour `dsacls` (piège de syntaxe, distinct de tout ce qui précède)** : le code de
permission pour un droit étendu est `CA` (Control Access), pas `CR` — `dsacls "DC=lab,DC=local"
/G "LAB\test-dcsync:CA;1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"` fonctionne, la variante `CR`
renvoie systématiquement "Paramètre incorrect". La méthode PowerShell/.NET ci-dessus reste
préférable : plus fiable et plus facile à relire.

**Prérequis d'installation de DSInternals** (réseau isolé, nécessite le NAT temporairement) :
```powershell
Install-Module DSInternals -Force -Scope CurrentUser
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser -Force
```
Sans ce deuxième réglage, `Import-Module DSInternals` échoue avec `PSSecurityException:
UnauthorizedAccess` — la politique d'exécution PowerShell par défaut bloque le chargement des
fichiers `.ps1xml` du module, indépendamment des invites "éditeur non approuvé" (qui, elles,
doivent être acceptées séparément, une fois par fichier signé par un éditeur inconnu).

**Résolution validée.** Une fois les trois causes corrigées :
```powershell
Import-Module DSInternals
$cred = Get-Credential   # LAB\test-dcsync
Get-ADReplAccount -SamAccountName "krbtgt" -Server "srv-ag.lab.local" -Credential $cred
```
s'exécute avec succès, générant les `4662` attendus côté `SRV-AG`, avec `subjectUserName:
test-dcsync` (compte à faible privilège, conforme au scénario) et les GUID de réplication
dans `properties`.

**Point important pour la suite — réflexe post-incident réaliste.** Ce test a réellement
extrait les secrets de `krbtgt` (hachages inclus) via `Get-ADReplAccount`, même en lab isolé —
ce n'est pas une simulation à blanc, la valeur secrète a effectivement transité. Dans un vrai
incident DCSync, la remédiation standard est de faire **tourner deux fois de suite** le mot de
passe `krbtgt` (une rotation simple ne suffit pas : l'historique à deux versions de Kerberos
fait que l'ancien hash reste valable tant qu'un deuxième changement n'a pas eu lieu). C'est
déjà prévu dans le nettoyage de fin de lab (§16), mais ça vaut la peine de le relier
explicitement à ce test précis plutôt que de le traiter comme une case à cocher générique :
```powershell
# Sur SRV-AG, à exécuter deux fois avec un intervalle (pas à la suite immédiate)
Reset-KrbtgtKeyInteractive.ps1   # script Microsoft officiel, recommandé plutôt qu'un simple Set-ADAccountPassword
```

### 7.4 Mouvement latéral — PsExec / WMI / WinRM (T1021, T1570)

- **Déclencheur** : exécution distante depuis `WIN-CLIENT` vers `SRV-AG` (Sysinternals
  `PsExec`, ou `Invoke-Command` WinRM) avec un compte compromis pour le test.
- **Observé** : côté DC, **4624 type 3** (logon réseau) suivi de **7045** (service créé par
  PsExec `PSEXESVC`) ou **4688** d'un `wsmprovhost.exe` (WinRM) ; côté client, Sysmon EID 1 +
  EID 3 vers 445/5985.

```xml
<group name="windows,attack,lateral_movement,">
  <rule id="100160" level="12">
    <if_group>windows_security</if_group>
    <field name="win.system.eventID">^7045$</field>
    <field name="win.eventdata.serviceName" type="pcre2">(?i)psexesvc|paexec</field>
    <description>Windows: service PsExec créé - mouvement latéral (T1021.002)</description>
    <mitre><id>T1021.002</id></mitre>
  </rule>
  <rule id="100161" level="10">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.image" type="pcre2">(?i)\\wsmprovhost\.exe$</field>
    <description>Windows: exécution WinRM distante (T1021.006)</description>
    <mitre><id>T1021.006</id></mitre>
  </rule>
</group>
```
- **Documentation** : chaîne `4624 type 3` → `7045`, capture du compte et de l'IP source.

> **Note d'implémentation.** Les règles `100160`/`100161` **réellement déployées** (voir
> `wazuh/rules/local_rules.xml`) diffèrent du gabarit ci-dessus : `100160` cible le **logon
> réseau NTLM** (`4624` type 3, package NTLM — Pass-the-Hash) et `100161` l'**installation de
> service à distance** (`7045`/`4697`). Le gabarit ci-dessus (service `PSEXESVC`, WinRM
> `wsmprovhost`) reste une variante pédagogique.

#### Incident réel — mouvement latéral : PsExec bloqué, contourné en NTLM, puis piège de champ sur `100160`

**Constat 1 — le chemin PsExec vers le DC est bloqué.** `PsExec \\SRV-AG` échoue en **erreur
1385** (*« logon type not granted »*). Les droits d'ouverture de session ont été audités
(`secedit /export /areas USER_RIGHTS` : `SeNetworkLogonRight`, `SeBatchLogonRight`,
`SeRemoteInteractiveLogonRight` incluent bien `Administrators` ; le compte n'est pas dans
`Protected Users`), sans cause racine trouvée — durcissement résiduel du DC. **On ne force pas ce
chemin** : il n'est pas nécessaire pour générer la télémétrie de détection.

**Constat 2 — on génère le `4624` NTLM autrement (sans PsExec).** Accéder à un partage du DC
**par IP** force NTLM (Kerberos exige un SPN, indisponible pour une IP), et l'accès au partage est
un **logon réseau type 3**. Depuis `WIN-CLIENT` :
```powershell
net use \\10.10.10.5\IPC$ /delete 2>$null
net use \\10.10.10.5\IPC$ /user:LAB\Administrateur *   # mot de passe au prompt
net use \\10.10.10.5\IPC$ /delete 2>$null
```
L'événement arrive bien (vérifié dans `archives.json`, décodé `windows_eventchannel`, agent
SRV-AG) : `targetUserName=Administrateur`, `logonType=3`, `authenticationPackageName=NTLM`,
`ipAddress=10.10.10.100`.

**Constat 3 — cause racine : `100160` visait le mauvais champ.** Malgré l'événement parfait,
**aucune alerte** `100160`. Dans un `4624` de **logon réseau**, le compte « Objet » qui a demandé
la session vaut `S-1-0-0` / « - » → **`subjectUserName` est absent**. Le compte qui se connecte
est dans **`targetUserName`**. Or la règle filtrait `subjectUserName negate=$` → sur un champ
absent la condition ne matche jamais. **Même piège de champ que `100120`** (SACL/4662) : la règle
est structurellement correcte mais pointe le mauvais champ eventdata.

**Résolution — filtrer `targetUserName` (le compte qui se connecte), en excluant les comptes
machine `$`** (pour ne pas alerter sur le trafic Kerberos machine `WIN11$`/`SRV-AG$`) :
```xml
<field name="win.eventdata.authenticationPackageName" type="pcre2">(?i)^NTLM$</field>
<field name="win.eventdata.targetUserName" negate="yes" type="pcre2">\$$</field>
```
Après ce fix, l'accès NTLM par IP fait remonter `100160` — **validé en live** : action à
`22:23:5x` → alerte `rule.id 100160` niveau 8, `targetUserName=Administrateur`, `pkg=NTLM`, à
`22:23:56` (T1550.002). **Leçon réutilisable** : pour toute règle sur `4624`/`4625`, l'identité
de l'acteur est dans `targetUserName`, jamais dans `subjectUserName` (qui décrit le processus
local demandeur).

**Re-validé le 2026-11-19 avec un compte utilisateur standard** (`a.garnier`, et non plus
`Administrateur`) — cas Pass-the-Hash plus réaliste. Première tentative volontairement en
mot de passe erroné → **erreur 1326** (logon **échoué**, `4625`, ne déclenche pas `100160` qui
exige un `4624` réussi) ; le `net use … /delete` qui suit répond « connexion réseau introuvable »
car aucune session n'a été créée — comportement normal. Deuxième tentative avec le bon mot de
passe → « La commande s'est terminée correctement », puis `/delete` → « a été supprimée ».
Côté DC (agent `SRV-AG` / `003`, index `wazuh-alerts-4.x-2026.11.19`), le `4624` type 3 —
`authenticationPackageName=NTLM`, `lmPackageName=NTLM V2`, `targetUserName=a.garnier`,
`ipAddress=10.10.10.100`, `workstationName=WIN11` — fait remonter **`100160` niveau 8**
(2 occurrences, ~10:56 et ~10:57, `T1550.002`, `rule.firedtimes=2`). Confirme que le correctif
de champ tient aussi pour un compte **non privilégié**, pas seulement pour `Administrateur`.

**Constat 4 — `100161` (installation de service, `7045`) : piège de canal + réhaussement ciblé.**
Le RPC distant est bloqué côté client (erreur **1722**, pare-feu Win11) : DC→client ne passe pas
non plus. Or PsExec dépose son service **sur la cible**, et le `7045` est journalisé là où le
service est créé — un `sc.exe create` **local** sur `WIN-CLIENT` génère donc le *même* `7045`.
- *Piège de canal* : le `7045` arrive par le canal **System**, pas Security. La règle chaînait
  sur `if_sid 60103` (base **Security**) → jamais de match, alors que l'événement était bien
  collecté (vérifié `archives.json` : `channel=System`, `serviceName=…`).
- *Réhaussement ciblé* : la native **`61138`** (*« New Windows Service Created »*, niveau 5)
  fire déjà pour le `7045` (elle chaîne sur `61100`, base System). On la **réhausse** via
  `<if_sid>61138</if_sid>`, mais **uniquement pour les noms de service de type PsExec**
  (`psexesvc|paexec|remcom|…`) : un `7045` seul ne distingue pas un service légitime (d'où le
  niveau 5 natif) ; la signature latérale réelle est le service que PsExec dépose sur la cible.
- *Validé en live* : un service nommé `PSEXESVC` créé localement → alerte `100161` niveau 10
  (T1021.002) à `21:33:44`, `serviceName=PSEXESVC`.

### 7.5 Persistence — tâche planifiée / clé Run / nouveau compte privilégié (T1053, T1547, T1136)

- **Déclencheur** : création d'une tâche planifiée (`schtasks /create`), d'une valeur
  `HKCU\...\Run`, ou d'un nouveau compte ajouté à un groupe sensible.
- **Observé** : **4698** (tâche planifiée créée), Sysmon **EID 13** (registre Run), **4720**
  (compte créé) + **4728/4732** (ajout à `Domain Admins`/groupe local privilégié).

```xml
<group name="windows,attack,persistence,">
  <rule id="100170" level="10">
    <if_group>windows_security</if_group>
    <field name="win.system.eventID">^4698$</field>
    <description>Windows: tâche planifiée créée - persistence (T1053.005)</description>
    <mitre><id>T1053.005</id></mitre>
  </rule>
  <rule id="100171" level="8">
    <!-- réhausse la native 92300 (niveau 0) au lieu de la concurrencer - cf. §7.5 -->
    <if_sid>92300</if_sid>
    <description>Sysmon: écriture clé Run - persistence (T1547.001)</description>
    <mitre><id>T1547.001</id></mitre>
  </rule>
  <rule id="100150" level="13">
    <if_group>windows_security</if_group>
    <field name="win.system.eventID">^4728$|^4732$</field>
    <field name="win.eventdata.targetUserName" type="pcre2">(?i)Domain Admins|Administrators|Enterprise Admins</field>
    <description>AD: ajout à un groupe privilégié - élévation/persistence (T1098)</description>
    <mitre><id>T1098</id></mitre>
  </rule>
</group>
```
- **Documentation** : pour l'ajout au groupe, la chaîne « qui a ajouté qui à quel groupe ».

#### Incident réel — la persistence par tâche planifiée (`100170`) n'audite pas l'`4698` par défaut

**Constat.** Après création d'une tâche planifiée sur `SRV-AG`
(`schtasks /create /tn "LabPersist" /tr "cmd.exe" /sc onstart /ru SYSTEM`), la règle `100170`
ne remontait **aucune** alerte. Vérification côté Windows : `Get-WinEvent -Id 4698` renvoyait
*« Aucun événement correspondant »* — l'événement n'était même pas généré localement.

**Cause racine.** L'audit avancé de §6.4 activait Kerberos, Directory Service Access, Logon,
Credential Validation et Security Group Management — mais **pas** la sous-catégorie *« Other
Object Access Events »* (Autres événements d'accès à l'objet), qui est celle qui produit les
`4698`/`4699`/`4700`/`4701` liés aux tâches planifiées. C'est **le même piège que la SACL pour
`4662`** (§7.6) : la règle Wazuh est correcte, mais Windows ne génère jamais l'événement source
tant que la bonne sous-catégorie d'audit n'est pas activée. Ces `4698` ne sont **pas** couverts
par les sous-catégories d'audit AD « classiques » que l'on active spontanément.

**Résolution.** On active la sous-catégorie par son **GUID** (indépendant de la langue de
l'OS — le nom littéral varie entre un Windows FR et EN, source d'échec fréquent) :
```powershell
auditpol /set /subcategory:"{0CCE9227-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable
auditpol /get /subcategory:"{0CCE9227-69AE-11D9-BED3-505054503030}"   # doit afficher "Succès et échec"
```
Puis recréer la tâche pour générer un `4698` frais :
```powershell
schtasks /delete /tn "LabPersist" /f 2>$null
schtasks /create /tn "LabPersist" /tr "cmd.exe" /sc onstart /ru SYSTEM
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4698} -MaxEvents 3 | Select-Object TimeCreated, Id
```
L'`4698` apparaît alors localement, puis remonte dans Wazuh sur `rule.id: 100170`.

> **À généraliser.** Cette sous-catégorie devrait rejoindre la liste `auditpol` de §6.4, de
> sorte qu'une installation « propre » du lab audite `4698` dès le départ sans repasser par cet
> incident. Idem à surveiller pour d'autres IDs de persistence dépendant d'audits spécifiques
> (`4720` création de compte, `4697` installation de service : sous-catégories distinctes).

#### Incident réel — `100171` (clé Run, Sysmon EID 13) : la native niveau 0 éteignait l'alerte

**Constat.** Une fois Sysmon configuré pour capter `RegistryEvent`
(`<RegistryEvent onmatch="include"><TargetObject condition="contains">\CurrentVersion\Run</TargetObject></RegistryEvent>`),
l'EID 13 **arrivait bien dans le SIEM** — visible dans `archives.json` (`logall_json`), décodé
`windows_eventchannel`, sous l'agent WIN-CLIENT, avec le bon `targetObject`
(`...\\CurrentVersion\\Run\\LabPersist13`). **Mais aucune alerte `100171`**, malgré un regex
correct et un chargement de règles propre — alors que `100110` (EID 10, structure identique)
fonctionne.

**Diagnostic — deux pièges superposés.**
1. **Faux départ (config drift).** Les premières tentatives ne généraient en réalité **aucun**
   EID 13 : la config Sysmon avait été écrasée par la config `ProcessAccess`-only poussée pour le
   test LSASS (§5.5). On testait le chaînage contre du vide. Repartir d'une config Sysmon qui
   inclut bien `RegistryEvent \CurrentVersion\Run`, et vérifier que l'EID 13 est **frais**
   (`TimeCreated` collé à `Get-Date`) est le prérequis.
2. **Cause racine.** Wazuh a **déjà** une règle native pour cette technique : la **`92300`**
   (`ruleset/rules/0860-sysmon_id_13.xml`), `if_group sysmon_event_13`, même regex
   `...CURRENTVERSION\\RUN`, même MITRE **T1547.001** — **mais en niveau 0** (silencieuse). Or
   Wazuh **n'émet qu'une alerte par événement** et, entre règles-sœurs d'un même `if_group`, c'est
   **la première chargée** qui gagne la branche. La native `92300` (chargée avant
   `local_rules.xml`) matche, gagne, et étant niveau 0 **elle éteint l'alerte**. Une `100171`
   écrite en `if_group sysmon_event_13` — même avec le bon regex — ne remonte donc jamais.

**Résolution — réhausser la native au lieu de la concurrencer.** On chaîne `100171` sur
`if_sid 92300` : dès que le moteur natif détecte la clé Run (92300), notre règle fire **par-dessus**
et remonte le niveau à 8. Détection alignée sur le moteur natif, pas sur un regex maison.
```xml
<rule id="100171" level="8">
  <if_sid>92300</if_sid>
  <description>Sysmon: cle de demarrage Run ajoutee (persistance) - eleve l'alerte native 92300 (niveau 0)</description>
  <mitre><id>T1547.001</id></mitre>
</rule>
```
Résultat live : action `HKCU:\...\CurrentVersion\Run` à `22:02:40`, alerte `rule.id 100171`
niveau 8, T1547.001, à `22:02:41` (~1 s). **C'est le même finding que le cœur du projet
(natif vs custom, §5.4)** : ici la native existe mais est volontairement silencieuse — la valeur
ajoutée du custom est de la *réhausser* à un niveau actionnable, pas de la dupliquer.

> **À généraliser.** Avant d'écrire une règle Sysmon custom, chercher la native équivalente
> (`grep -rn 'sysmon_event_NN' /var/ossec/ruleset/rules/`). Si elle existe en niveau 0, chaîner
> dessus via `if_sid` plutôt que de recréer un `if_group` concurrent qui perdra la branche.

**Rappel éthique.** Après chaque scénario : retirer les droits accordés, désactiver les
comptes jetables, ne jamais rejouer ces techniques hors du lab isolé.

### 7.6 Incident réel — validation de la reconnaissance AD, quatre blocages en cascade

**Constat.** Le premier test de la règle `100120` (reconnaissance AD, `4662`) ne remontait
aucune alerte, alors que la configuration semblait correcte sur le papier. Quatre causes
distinctes se sont empilées, chacune masquant la suivante une fois résolue.

**Cause racine 1 — IP du manager non migrée sur l'agent `SRV-AG`.** L'agent avait été enrôlé
avant la migration réseau (§2.1) et son `ossec.conf` pointait toujours vers l'ancienne IP
(`192.168.1.50`) au lieu de `10.10.10.10`. Contrairement au balayage exhaustif de §9.3 (qui
couvre Wazuh/Soar/Suricata), la config de l'agent Windows lui-même n'avait jamais été vérifiée.
Résolution :
```powershell
(Get-Content "C:\Program Files (x86)\ossec-agent\ossec.conf") -replace '192\.168\.1\.50','10.10.10.10' | Set-Content "C:\Program Files (x86)\ossec-agent\ossec.conf"
Restart-Service Wazuh
```
L'agent s'est ré-enrôlé automatiquement (nouvel ID, l'ancien étant réattribué à un autre agent
côté manager) — aucune intervention manuelle sur `client.keys` n'a été nécessaire.

**Cause racine 2 — SACL absente sur l'annuaire.** `auditpol` (§6.4) active la catégorie
d'audit, mais Windows ne génère `4662` que si une **SACL** est en plus posée sur l'objet visé.
Sans elle, `auditpol` seul ne produit aucun événement, sans message d'erreur. Résolution
(PowerShell, sur `SRV-AG`, le lecteur `AD:` nécessite `Import-Module ActiveDirectory`) :
```powershell
Import-Module ActiveDirectory
$path = "AD:\DC=lab,DC=local"
$acl = Get-Acl $path -Audit
$sid = New-Object System.Security.Principal.SecurityIdentifier("S-1-1-0")
$rights = [System.DirectoryServices.ActiveDirectoryRights]"ReadProperty, WriteProperty, ExtendedRight"
$auditFlags = [System.Security.AccessControl.AuditFlags]"Success"
$inheritance = [System.DirectoryServices.ActiveDirectorySecurityInheritance]"All"
$auditRule = New-Object System.DirectoryServices.ActiveDirectoryAuditRule($sid, $rights, $auditFlags, $inheritance)
$acl.AddAuditRule($auditRule)
Set-Acl -Path $path -AclObject $acl
```
`(Get-Acl $path -Audit).Audit` doit ensuite montrer une entrée `Tout le monde` /
`ReadProperty, WriteProperty, ExtendedRight` / `All` / `Success`.

> **Compromis de volume (à assumer).** Cette SACL audite `ReadProperty + WriteProperty +
> ExtendedRight` pour **Tout le monde** (`S-1-1-0`) avec héritage **complet** sur la racine du
> domaine → elle génère **un gros volume de `4662`** (c'est ce bruit qu'on filtre ensuite côté
> règles : exclusion `$`, GUID de réplication). Choix **assumé pour un lab** : on veut voir
> *toute* l'activité annuaire pour construire et déboguer les règles (`100120` recon **et**
> `100140` DCSync sur la même SACL). **En production**, pour ne cibler que le DCSync et limiter le
> volume, on resserre à **`ExtendedRight` seul** et idéalement sur les objets/propriétés de
> réplication (les *control access rights* `DS-Replication-Get-Changes` / `-All`) plutôt que sur
> tout l'annuaire :
> ```powershell
> $rights = [System.DirectoryServices.ActiveDirectoryRights]"ExtendedRight"   # pas Read/WriteProperty
> ```
> La règle `100140` (filtre sur les GUID `1131f6aa` / `1131f6ad` / `19195a5b`) reste identique ;
> seul le volume d'événements bruts baisse.

**Cause racine 3 — bruit de fond du compte machine.** Une fois la SACL posée, les premiers
`4662` observés venaient tous de `SRV-AG$` (le compte machine du DC, activité interne
continue — réplication, DFSR/SYSVOL). Ce n'est pas un bug : la règle `100120` exclut
volontairement les comptes finissant par `$`. Piège associé : `Get-ADUser` (cmdlets du module
`ActiveDirectory`) passe par le service **ADWS**, qui exécute la requête sous l'identité de
la **machine**, pas de l'utilisateur interactif — inutilisable pour tester cette règle. Une
requête LDAP directe fonctionne :
```powershell
$searcher = [adsisearcher]"(&(objectClass=user)(sAMAccountName=j.dupont))"
$null = $searcher.FindOne()
```

**Cause racine 4 — le fichier de règles n'était jamais déployé sur le serveur, et contenait
un bug.** `wazuh/rules/local_rules.xml` existait dans le dépôt Git mais n'avait **jamais été
copié** sur `/var/ossec/etc/rules/local_rules.xml` du serveur réel — le dépôt documente l'état
prévu, pas l'état déployé. Une fois copié, `analysisd` refusait de démarrer :
```
ERROR: rules_op: Invalid frequency: 1. Must be higher than 1 and lower than 10000.
CRITICAL: Error loading the rules: 'etc/rules/local_rules.xml'.
```
Les règles de corrélation `100200-100202` portaient `frequency="1"`, invalide (Wazuh exige
`> 1`) et de toute façon inutile ici : `if_matched_sid` suffit à exprimer « l'autre règle a
déjà été vue dans la fenêtre de temps », sans compter de répétitions. Corrigé dans le dépôt et
sur le serveur en retirant l'attribut. (Avertissement bénin à noter, non bloquant : le groupe
`sysmon_event_8` est introuvable dans le décodeur installé, ce qui désactive la règle `100111`
seule. **Corrigé le 2026-10-20** : le groupe natif s'écrit `sysmon_event8`, sans tiret bas, dans
`0595-win-sysmon_rules.xml` — le ruleset n'est pas cohérent (`sysmon_event1`, `sysmon_event8` mais
`sysmon_event_10`, `sysmon_event_22`). Leçon : lire les WARNING de `wazuh-analysisd -t`, une règle
ignorée ne bloque pas le chargement. Appliqué sur le serveur le même jour : `sed` ciblé, `wazuh-analysisd -t`
→ code 0 **sans** l'avertissement 7610, redémarrage à 21:37:55 — règle chargée et active ; 0 alerte
ensuite, faute de CreateRemoteThread ; contrôle du 21/10 : 0 alerte spontanée → pas de bruit. **Validée en conditions réelles le 21/10 à
22:50** par un test de déclenchement contrôlé (CreateRemoteThread via API Windows sur un `notepad`
jetable, DLL système `kernel32`) : alerte 100111 niveau 12 sous WIN-CLIENT (015). Il a fallu DEUX
correctifs pour y arriver — le groupe `if_group` (`sysmon_event8`) **et** la config Sysmon du poste,
qui ne journalisait pas l'EID 8 : la version installée sur WIN-CLIENT n'avait aucune règle
`CreateRemoteThread`, l'événement n'était donc jamais produit. Rechargée depuis `sysmon/sysmonconfig.xml`
(`Sysmon64.exe -c`), l'EID 8 remonte. **Leçon : une détection ne vaut que si la source produit
l'événement** — vérifier l'audit/la config endpoint avant d'incriminer la règle. *Corollaire,
vécu dans la foulée* : après rechargement, la config Sysmon avec `DnsQuery onmatch="exclude"` vide
faisait remonter **chaque** résolution DNS → plusieurs alertes `100112` par seconde, tableau de bord
noyé. Une config endpoint **trop permissive noie le SIEM**, **trop restrictive aveugle la
détection** ; le bon réglage cible l'utile (EID 8 complet, DNS/réseau limités au DC et à quelques
TLD à risque). `sysmon/sysmonconfig.xml` du dépôt a été corrigé en ce sens.)

**Résolution validée.** Après les quatre corrections, `rule.id: 100120` se déclenche
correctement sur un `4662` porté par un compte utilisateur réel (`subjectUserName` hors `$`).

**Portée.** Les causes 1 et 4 affectaient potentiellement **toutes** les règles AD
(`100130`-`100202`), pas seulement `100120` — chacune reste à valider individuellement avant
de les considérer opérationnelles (§7.2 à §7.5, §8).

### 7.7 Journal de session — 01/09/2026 : les deux derniers blocages levés (matrice 100 % verte)

Cette session a fermé les **deux derniers scénarios** non validés. Dans les deux cas, la donnée
arrivait bien dans le SIEM ; le blocage était **une erreur de règle** (chaînage ou champ) que
seul un test live pouvait révéler. Détail complet en §7.5 (clé Run) et §7.4 (mouvement latéral) ;
voici le récapitulatif de ce qui a **marché** et *pourquoi*.

**1. `100171` — persistence par clé Run (Sysmon EID 13) → ✅ niveau 8.**
- *Symptôme* : l'EID 13 arrivait (visible `archives.json`, décodé `windows_eventchannel`, bon
  `targetObject`), regex correct, mais **aucune alerte**.
- *Cause réelle* : Wazuh a **déjà** une règle native pour la clé Run — la `92300`
  (`ruleset/rules/0860-sysmon_id_13.xml`), même technique, même MITRE T1547.001 — **mais en
  niveau 0 (silencieuse)**. Comme Wazuh n'émet qu'une alerte par événement et prend, entre
  règles-sœurs d'un même `if_group`, **la première chargée** (la native), la `92300` gagnait la
  branche et l'éteignait. Notre `100171` en `if_group sysmon_event_13` ne passait jamais.
- *Ce qui a marché* : **réhausser** la native au lieu de la concurrencer → `<if_sid>92300</if_sid>`.
  Dès que le moteur natif détecte la clé Run, notre règle fire par-dessus et remonte à niveau 8.
- *Prérequis piège* : les premiers essais ne généraient **aucun** EID 13 car la config Sysmon
  avait été écrasée par la config `ProcessAccess`-only du test LSASS. Toujours vérifier que
  l'événement est **frais** (`TimeCreated` collé à `Get-Date`) avant d'accuser la règle.

**2. `100160` — mouvement latéral / logon NTLM (Pass-the-Hash) → ✅ niveau 8.**
- *Contexte* : le chemin PsExec→DC est bloqué (erreur 1385, logon type refusé — durcissement
  résiduel du DC). On le **contourne** : accéder à `\\10.10.10.5\IPC$` **par IP** force NTLM
  (pas de SPN pour une IP → pas de Kerberos) et l'accès au partage est un logon réseau **type 3**.
- *Symptôme* : le `4624` type 3 NTLM arrivait parfaitement (`archives.json`), mais **aucune
  alerte**.
- *Cause réelle* : dans un `4624` de logon **réseau**, le compte « Objet » demandeur vaut
  `S-1-0-0` / « - » → **`subjectUserName` est absent**. Le compte qui se connecte est dans
  **`targetUserName`**. Or la règle filtrait `subjectUserName` → champ absent, jamais de match.
  **Même piège de champ que `100120`.**
- *Ce qui a marché* : filtrer **`targetUserName`** (en excluant les comptes machine `$`). Alerte
  `100160` niveau 8 à `22:23:56`, `targetUserName=Administrateur`, `pkg=NTLM`.

**3. Leçon transverse — l'agent porteur de l'alerte (piège de dashboard).** `100160` remonte sous
l'agent **SRV-AG (003)**, pas WIN-CLIENT, alors que la commande a été lancée **depuis Win11**.
C'est normal : un `4624` est journalisé sur la **cible** (la ressource accédée), pas sur la
source. Le DC voit « quelqu'un depuis `10.10.10.100` s'est connecté en NTLM comme
`Administrateur` » — le SIEM voit l'attaque du **point de vue de la cible**, là où elle compte.
Règle de lecture des captures : **les événements `4624`/`4662`/`4769`/DCSync sont sous l'agent du
DC (SRV-AG / 003)** ; seuls les événements Sysmon endpoint (LSASS `100110`, clé Run `100171`) sont
sous WIN-CLIENT (015).

*Les deux bouts de la même connexion (vérifié le 2026-10-20).* Côté **source**, la même action
laisse une trace distincte : Sysmon voit `net.exe` lancé depuis PowerShell, et la native **`92037`**
le signale sous **WIN-CLIENT** au **niveau 3** — volontairement bas, `net.exe` vers une ressource
distante étant courant. Les deux vues se relient par l'alerte `100160`, qui porte le poste source :
```bash
grep '"id":"100160"' /var/ossec/logs/alerts/alerts.json | tail -1 | grep -oE '"ipAddress":"[^"]*"|"workstationName":"[^"]*"'
# "workstationName":"WIN11"   "ipAddress":"10.10.10.100"
```
**Le DC dit *qui* s'est connecté, le poste dit *quel processus* l'a fait.** Attention à la
lecture : `WIN11` est le **nom d'hôte Windows** du poste enrôlé comme agent **`WIN-CLIENT`** —
même machine, deux noms.

**Deux findings réutilisables** confirmés ce soir, tous deux du même esprit *« la donnée arrive,
c'est la règle qui vise mal »* :
- Face au natif : **doublonner** (inutile) / **écrire du neuf** (AD sans équivalent) /
  **réhausser une native trop discrète** via `if_sid` (clé Run).
- Sur `4624`/`4625` : l'identité de l'acteur est dans **`targetUserName`**, jamais dans
  `subjectUserName` (qui décrit le processus local demandeur).
- **Piège de canal** : les événements `7045` (service installé) arrivent par le canal **System**,
  pas Security — chaîner sur la base Security (`60103`) ne matche jamais ; utiliser la base System
  (`61100`) ou réhausser la native System concernée (`61138`).

**Matrice 100 % complète — `100161` inclus.** L'installation de service (`7045`) a aussi été
validée : réhaussement ciblé de la native `61138` (canal System) pour les services type PsExec,
service `PSEXESVC` local → alerte niveau 10 (§7.4, constat 4).

### 7.8 Extension de couverture MITRE — techniques additionnelles

Au-delà du cœur AD, on élargit le mapping ATT&CK. Méthode systématique appliquée ici : **avant
d'écrire une règle custom, `grep` le ruleset natif** — si le natif couvre déjà, on ne double pas
(finding §5.4).

#### Bruteforce / password spraying (T1110) — couvert nativement par `60204`

**Test.** Depuis `WIN-CLIENT`, 8 tentatives d'authentification en échec vers le DC (compte
inexistant, pas de risque de lockout) :
```powershell
1..8 | ForEach-Object { cmd /c "net use \\10.10.10.5\IPC$ /user:LAB\bruteforce_test badpass$_ 2>nul" }
```
**Résultat.** Chaque échec génère un `4625` sur le DC (agent SRV-AG), capté par la native `60122`
(*« Logon Failure - Unknown user or bad password »*, niveau 5, ×14). Surtout, la native **`60204`**
(*« Multiple Windows Logon Failures »*, **niveau 10**) s'est déclenchée — c'est la **détection
bruteforce native** de Wazuh (agrégation par fréquence). Alerte validée le 04/09 à `23:20:25`.

**Finding (récurrent).** Une règle custom `4625` fréquentielle serait **redondante** avec `60204`
— et une custom sœur perd d'ailleurs la branche `60103` face à la native `60122` (même supersession
que §5.4/§7.5). **Décision : pas de règle custom**, on référence `60204` pour T1110.

**Prérequis.** L'audit d'échec de la sous-catégorie *Logon* (activé au chantier reproductibilité,
`setup-dc.ps1`) : sans lui, aucun `4625`, donc pas de détection. C'est le pendant « échec » de
l'audit — d'où l'intérêt de l'avoir activé en `/failure:enable`.

#### AS-REP Roasting (T1558.004) — règle custom `100131` (pas d'équivalent natif)

**Contexte.** À l'inverse du bruteforce, l'AS-REP Roasting **n'a pas de règle native ciblée** :
c'est donc un cas où le custom apporte une vraie valeur. La technique cible les comptes avec
*« Do not require Kerberos preauthentication »* : sans préauth, n'importe qui peut demander leur
AS-REP et le cracker hors-ligne. La signature côté DC est un **`4768` avec `preAuthType=0`** (pas
de `PA-ENC-TIMESTAMP`).

**Règle.**
```xml
<rule id="100131" level="12">
  <if_sid>60103</if_sid>
  <field name="win.system.eventID">^4768$</field>
  <field name="win.eventdata.preAuthType">^0$</field>
  <description>AD: possible AS-REP Roasting - TGT demande sans pre-authentification</description>
  <mitre><id>T1558.004</id></mitre>
</rule>
```
Un `4768` normal porte `preAuthType=2` (timestamp chiffré) ; filtrer `^0$` isole exactement les
comptes roastables → **très peu de faux positifs**.

**Test.**
```powershell
# SRV-AG : compte de test roastable
Set-ADAccountControl -Identity svc_asrep -DoesNotRequirePreAuth $true
# WIN-CLIENT : authentification Kerberos en tant que svc_asrep -> AS-REQ sans preauth
$cred = Get-Credential LAB\svc_asrep   # mot de passe du compte de test saisi au prompt
Start-Process cmd.exe -Credential $cred -ArgumentList "/c exit"
```
**Résultat validé.** `4768` `svc_asrep` avec `preAuthType=0`, `enc=0x12` → alerte `100131`
niveau 12, MITRE T1558.004, le 04/09 à `23:36:58`.

**Nettoyage.** Retirer le flag après le test : `Set-ADAccountControl -Identity svc_asrep -DoesNotRequirePreAuth $false`
(un compte roastable est une vraie faiblesse — ne pas le laisser en l'état).

#### Effacement du journal Security (T1070.001) — règle custom `100180` (réhausse la native `63103`)

**Contexte.** Effacer le journal d'événements Security est une manœuvre **anti-forensic** typique.
Wazuh détecte le `1102` (*« The audit log was cleared »*) via la native **`63103`** — **mais en
niveau 5**, bien trop bas pour une action de cette gravité (même problème que la clé Run `92300`).

**Test + finding.** `wevtutil cl Security` sur le DC génère un `1102` (canal Security), capté par
`63103` niveau 5. Une custom sœur sur `60103` perd la branche (supersession). **Solution : réhausser**
la native via `if_sid 63103` → niveau 12.
```xml
<rule id="100180" level="12">
  <if_sid>63103</if_sid>
  <description>AD: journal de securite efface (anti-forensic) - eleve la native 63103 (niveau 5)</description>
  <mitre><id>T1070.001</id></mitre>
</rule>
```
**Résultat validé.** `1102` reçu (agent SRV-AG) → alerte `100180` niveau 12, T1070.001, le 05/09 à
`16:03:00`. C'est la **2ᵉ réhausse d'une native trop discrète** du lab (après la clé Run), une des
trois postures face au natif (§5.4).

#### Golden Ticket (T1558.001) — pourquoi il n'y a *pas* de règle custom (et c'est le bon choix)

**Le point de maturité detection engineering du lab.** Contrairement aux autres techniques, le
Golden Ticket ne reçoit **pas** de règle `100xxx` — et c'est **délibéré**. Un bon analyste sait
*ce qui n'est pas détectable de façon fiable, et pourquoi* ; prétendre le contraire avec une règle
fragile décrédibilise toute la détection.

**Pourquoi c'est (presque) indétectable à la forge.** Un Golden Ticket est un **TGT forgé
hors-ligne** avec le hash **krbtgt**. La forge **ne contacte jamais le KDC** → **aucun `4768`**
(AS-REQ) n'est généré. Il n'existe donc **aucun événement de création** à détecter. Le ticket est
ensuite injecté en mémoire et utilisé directement.

**Les signaux d'usage — tous imparfaits.**
| Signal | Idée | Limite |
|--------|------|--------|
| `4769` sans `4768` préalable | le TGT n'a jamais été demandé | corrélation d'**absence** — Wazuh la gère mal, faux positifs élevés (tickets en cache, delegation) |
| Downgrade RC4 (`0x17`) | mimikatz forge en RC4 par défaut | **collisionne** avec le Kerberoasting (`100130`) ; inefficace si l'attaquant forge en AES |
| Compte inexistant / mismatch SID-nom | golden ticket avec un faux `targetUserName` | nécessite une liste des comptes valides ; contournable (l'attaquant met un vrai nom) |
| Durée de vie anormale (10 ans) | valeur par défaut mimikatz | **absente des journaux** Windows |

**Où se joue vraiment la défense : le précurseur et la contre-mesure.**
1. **Détecter l'extraction du krbtgt.** On ne forge pas un Golden Ticket sans le hash krbtgt, et
   l'obtenir passe par un **DCSync** ou un dump NTDS — que l'on **détecte déjà** : règle `100140`
   niveau 15 (§7.3), validée en live. **C'est là qu'on arrête l'attaque**, avant la forge.
2. **Rotation krbtgt ×2.** Après toute suspicion de compromission krbtgt, faire tourner **deux
   fois** le mot de passe krbtgt invalide tous les Golden Tickets existants (cf. nettoyage §7.3,
   §16). C'est la seule contre-mesure réellement efficace.
3. **Chasse comportementale**, pas règle temps réel : rechercher périodiquement les `4769` sans
   `4768` corrélé, les TGS RC4 hors comptes de service, les logons de comptes désactivés/inconnus.

**Formulation pour la doc/l'article.** *« Le Golden Ticket illustre une vérité SOC : certaines
techniques ne se détectent pas à l'acte, mais à leur préparation. Notre lab détecte le DCSync
(`100140`) qui fournit le krbtgt, impose la rotation krbtgt, et documente les indicateurs de chasse
— plutôt qu'une alerte temps réel qui donnerait un faux sentiment de sécurité. »* C'est un argument
défensif plus fort qu'une règle qui « marche » en démo mais s'effondre en production.

### 7.9 Journal de session — chantiers d'amélioration (corrélations, reproductibilité, MITRE)

Une seconde passe d'amélioration a porté trois chantiers, tous validés en live.

**Récapitulatif de la session (vue d'ensemble).**

| Chantier | Action | Résultat | Réf. |
|----------|--------|----------|------|
| 1 Corrélations | Valider `100200` (recon→Kerberoasting) | ✅ niveau 14, 03/09 21:49:50 | §8.2 |
| 1 Corrélations | Valider `100201` (Kerberoasting→latéral) | ✅ niveau 14, 03/09 22:28:00 | §8.2 |
| 1 Corrélations | Finding : `svc_sql` doit être RC4 (`msDS-SupportedEncryptionTypes=4`) | ✅ documenté | §7.2 |
| 1 Corrélations | Finding : `if_matched_sid` ignore une base escaladée | ✅ documenté | §8.2 |
| 2 Reproductible | `setup-dc.ps1` (audit par GUID + `svc_sql` RC4, idempotent) | ✅ testé en autonome | §6.4 |
| 2 Reproductible | `healthcheck-dc.ps1` + `validate-pipeline.ps1` enrichi | ✅ versionnés | §6.4 |
| 2 Reproductible | 2 pièges de locale : noms de sous-catégories + « Réussite » | ✅ corrigés (motif tolérant) | §6.4 |
| 3 MITRE | Bruteforce/spraying (T1110) | ✅ natif `60204` niveau 10, 04/09 23:20:25 | §7.8 |
| 3 MITRE | AS-REP Roasting (T1558.004) | ✅ custom `100131` niveau 12, 04/09 23:36:58 | §7.8 |
| 3 MITRE | Effacement journal Security (T1070.001) | ✅ `100180` niveau 12 (réhausse `63103`), 05/09 16:03:00 | §7.8 |
| 3 MITRE | **Golden Ticket (T1558.001)** | 📘 **documenté sans règle** — précurseur DCSync `100140` + rotation krbtgt | §7.8 |

**Chantier 1 — les trois corrélations validées.** `100200` (recon→Kerberoasting) et `100201`
(Kerberoasting→mouvement latéral) rejoignent `100202` (§8.2). Findings :
- **`svc_sql` doit être RC4-capable** (`msDS-SupportedEncryptionTypes=4`) sinon le DC 2022 délivre
  de l'AES `0x12` et `100130` reste muette (§7.2).
- **`if_matched_sid` ne compte que la règle de base qui a émis SA propre alerte** : un `100130`
  escaladé en `100200` n'est pas vu par `100201`. Il faut un `100130` **standalone** (§8.2).

**Chantier 2 — lab reproductible.** Trois scripts idempotents versionnés (`scripts/setup-dc.ps1`,
`healthcheck-dc.ps1`, `validate-pipeline.ps1` enrichi) figent l'état dont dépendent les détections
(audit par GUID, `svc_sql` RC4, config Sysmon complète, canaux Sysmon+System). **Deux pièges de
locale** documentés (§6.4) : les **noms** de sous-catégories `auditpol` sont traduits sur un
Windows FR (→ utiliser les **GUID**), et le succès s'y affiche **« Réussite »** (→ parser un motif
tolérant, pas `Succès`). Même leçon que le matching par SID/RID côté règles.

**Chantier 3 — extension MITRE** (§7.8), trois techniques : **Bruteforce/spraying** (T1110) déjà
couvert par le natif `60204` (pas de custom) ; **AS-REP Roasting** (T1558.004) ajouté en custom
`100131` (pas d'équivalent natif) ; **Effacement du journal Security** (T1070.001) réhaussé via
`100180`/`if_sid 63103` (la native `63103` détecte mais en niveau 5, trop bas). La méthode se
confirme : `grep` le ruleset natif avant d'écrire une custom, puis choisir entre les trois
postures (doubler / écrire du neuf / réhausser). Enfin, le **Golden Ticket** (T1558.001) est
traité *sans* règle — **choix assumé** : indétectable à la forge, il se défend par son précurseur
(DCSync `100140`, validé) et la rotation krbtgt. Savoir ce qui n'est pas détectable est aussi un
livrable (§7.8).

**Fil rouge de toute la campagne.** La grande majorité des blocages n'étaient **pas** des règles
fausses mais des **pièges d'environnement/de moteur** — la donnée arrivait, la règle visait mal :
mauvais **champ** (`subjectUserName`→`targetUserName`), mauvais **canal** (`7045` System vs
Security), **supersession** par une native (clé Run `92300` niveau 0, bruteforce `60204`),
**escalade** composite qui masque la règle de base, **casse de champ** eventchannel, **noms
localisés** (groupes AD, sous-catégories audit, « Réussite »). C'est ce raisonnement de
detection engineer — pas les règles elles-mêmes — qui fait la valeur du lab.

---

## 8. Corrélation des chaînes d'attaque et mapping MITRE ATT&CK

Une alerte isolée a peu de valeur en SOC ; la valeur est dans la **chaîne**. On écrit des
règles composites qui remontent d'un cran quand plusieurs signaux d'un même acteur
s'enchaînent dans une fenêtre de temps.

### 8.1 Chaîne type reconstituée dans ce lab

```
Recon (BloodHound)  ->  Kerberoasting        ->  Mouvement latéral   ->  DCSync / Persistence
100120 (4662 rafale)    100130 (4769 RC4)        100160/161 (7045/WinRM)  100140 / 100150
T1087.002               T1558.003                T1021                    T1003.006 / T1098
```

### 8.2 Règle de corrélation (escalade de sévérité)

Wazuh corrèle par `if_matched_sid` sur une fenêtre glissante. Exemple : recon suivie d'un
Kerberoasting depuis le même agent en moins de 5 minutes → incident haute sévérité.
```xml
<rule id="100200" level="15" timeframe="300">
  <if_matched_sid>100130</if_matched_sid>
  <if_sid>100120</if_sid>
  <same_source_ip />
  <description>AD: chaîne recon -> Kerberoasting corrélée (escalade)</description>
  <mitre><id>T1558.003</id></mitre>
  <group>attack_chain,</group>
</rule>
```
Vérification : rejouer 7.1 puis 7.2 dans la fenêtre → une alerte `rule.id: 100200` niveau 15
apparaît. C'est elle qu'on remonte au SOAR (§10).

#### Validation réelle — la corrélation `100202` (DCSync → persistence) a fonctionné de bout en bout

**Ce qui a été observé.** Un test DCSync (§7.3, règle `100140`) suivi, moins de 10 minutes
après, de la création d'une tâche planifiée (§7.5, règle `100170`) a déclenché la règle de
corrélation **`100202`** (`DCSync -> persistance/élévation dans les 10 minutes`), niveau **15**,
avec le double mapping MITRE `T1003.006` (DCSync) + `T1098` (Account Manipulation). Vérifié dans
`alerts.json` et le dashboard : l'événement source est bien le `4698` de la tâche `\LabPersist`,
mais l'alerte finale porte l'ID de la règle **composite**, pas celui de `100170`.

**Point de compréhension important sur le moteur Wazuh.** Quand une règle composite
(`if_sid` + `if_matched_sid`) escalade un événement, l'alerte émise porte le numéro de la
**règle de corrélation** (`100202`), et **non** celui de la règle de base (`100170`). Un
`grep '"id":"100170"'` sur `alerts.json` renvoie donc **vide** pour cet événement précis —
non pas parce que la règle de base a échoué (elle a bien matché, c'est la condition d'entrée de
`100202`), mais parce que son alerte a été « promue ». Pour obtenir un `100170` **isolé** (utile
pour la timeline et la capture unitaire de §7.5), il faut générer un `4698` **hors** de la
fenêtre de 10 minutes suivant un DCSync — sinon il est systématiquement escaladé.

**Pourquoi c'est le résultat clé du lab.** C'est la matérialisation concrète de la thèse « la
valeur SOC est dans la chaîne, pas dans l'alerte isolée » (README) :
deux techniques distinctes, corrélées automatiquement par fenêtre de temps en un **seul incident
haute sévérité**, sur de vrais événements Windows — pas une simulation à blanc.

#### Validation réelle — la corrélation `100200` (reconnaissance → Kerberoasting)

**Ce qui a été observé.** Une reconnaissance AD (`100120`, énumération d'objets par un compte
utilisateur) suivie **dans les 5 minutes** d'un Kerberoasting RC4 (`100130`) a déclenché la règle
composite **`100200`** (`chaîne reconnaissance -> Kerberoasting dans les 5 minutes`), niveau **14**,
double MITRE `T1087` + `T1558.003`. Séquence chronométrée : recon à `21:49:45` → Kerberoasting →
alerte `100200` à `21:49:50`.

**Même comportement d'escalade composite que `100202`.** Un `grep '"id":"100130"'` sur
`alerts.json` renvoie **vide** pour cet événement : `100130` a bien matché (c'est la condition
d'entrée `if_sid 100130` de `100200`), mais son alerte a été **promue** en `100200`. L'absence de
`100130` isolé n'est donc **pas** un échec — c'est la preuve que l'escalade a fonctionné. Pour une
capture unitaire de `100130`, générer un Kerberoasting **hors** de la fenêtre de 5 min suivant une
reconnaissance.

**Prérequis.** Cette validation n'a été possible qu'après avoir rendu `svc_sql` RC4-capable
(§7.2) : sans ticket `0x17`, `100130` ne matche pas et la chaîne ne peut pas se former.

#### Validation réelle — la corrélation `100201` (Kerberoasting → mouvement latéral)

**Ce qui a été observé.** Un Kerberoasting (`100130`, ticket RC4) suivi **dans les 10 minutes**
d'un logon réseau NTLM (`100160`) a déclenché la règle composite **`100201`**
(`chaîne Kerberoasting -> mouvement latéral`), niveau **14**, double MITRE `T1558.003` +
`T1550.002`. Séquence : `100130` à `22:23:14` → logon NTLM → alerte `100201` à `22:28:00`.

**Finding subtil — `if_matched_sid` ne compte que la règle de base qui a émis SA propre alerte.**
Première tentative en échec alors que la règle et les timeframes étaient corrects. Cause : le seul
`100130` récent avait été **escaladé en `100200`** (une reconnaissance l'avait précédé) — il
n'avait donc jamais émis d'alerte `100130` isolée, et **`if_matched_sid 100130` ne « voit » pas un
`100130` qui a été promu dans un composite supérieur**. Autrement dit, une même règle de base ne
peut pas alimenter deux corrélations si la première la « consomme » par escalade.
- *Ce qui a marché* : générer un `100130` **standalone** — un Kerberoasting **sans reconnaissance
  dans les 5 min qui précèdent** (sinon promotion en `100200`) — pour qu'il apparaisse comme
  alerte `100130` à part entière, visible par `if_matched_sid`.
- *Piège secondaire* : la demande de ticket doit générer un **nouveau `4769`**. Si un TGS pour le
  SPN est déjà en cache, aucune requête ne part au KDC → pas de `100130`. Faire `klist purge`
  dans la **même** session avant la demande, et vérifier localement le `4769` frais
  (`Get-WinEvent -Id 4769`).

#### Corrélation **multi-sources** — recon réseau (Suricata) → logon NTLM (`100203`)

Les trois corrélations ci-dessus croisent toutes des événements **Windows** (endpoint). La
quatrième franchit une frontière de plus : elle corrèle une étape **réseau** (Suricata, `eve.json`)
avec une étape **endpoint** (Security `4624`). C'est la seule chaîne du lab qui matérialise la
**défense en profondeur** — deux capteurs de nature différente qui voient le même acteur.

**Scénario.** Depuis `WIN11`, un scan de ports vers le DC (`10.10.10.5`) est détecté par Suricata,
puis — dans les 5 minutes — un **logon réseau NTLM** réussi sur le DC depuis la même machine
(`100160`, §7.4). Pris isolément :
le scan est du bruit (nouvelle règle d'ancrage **`100190`**, niveau 6, `T1046`) et le logon NTLM
est « à investiguer » (`100160`, niveau 8). Enchaînés **dans le bon ordre** et dans la fenêtre, ils
dessinent une **reconnaissance réseau suivie d'un accès** → règle composite **`100203`** niveau
**13**, double MITRE `T1046` + `T1550.002`.

```xml
<!-- ancrage lisible de l'alerte Suricata, pour pouvoir la chaîner -->
<rule id="100190" level="6">
  <if_group>ids</if_group>
  <field name="alert.signature" type="pcre2">(?i)portscan</field>   <!-- champ SANS prefixe data. (cf. piege ci-dessous) -->
  <description>Suricata: scan de ports vers le reseau interne (reconnaissance)</description>
  <mitre><id>T1046</id></mitre>
</rule>
<!-- corrélation réseau -> endpoint -->
<rule id="100203" level="13" timeframe="300">
  <if_sid>100160</if_sid>
  <if_matched_sid>100190</if_matched_sid>
  <description>AD: chaine recon reseau (Suricata) -> logon NTLM sur le DC dans les 5 min</description>
  <mitre><id>T1046</id><id>T1550.002</id></mitre>
</rule>
```

**Prérequis Suricata — un piège `HOME_NET` à connaître.** La signature de scan existante
(`sid:9000001` « ET SCAN Portscan detected », §9.4) est `alert tcp **!$HOME_NET** any -> $HOME_NET` :
elle ne lève que pour un scan venant de l'**extérieur** du réseau interne. Or l'acteur du lab
(`WIN11`, `10.10.10.100`) est **dans** `HOME_NET` → son scan ne matche **jamais** `9000001`. Pour
rendre la chaîne jouable depuis un hôte interne (le cas réaliste « poste compromis qui scanne puis
se connecte »), on ajoute une signature de scan **interne→interne** `sid:9000003` (§9.4). Comme
`100190` matche tout `data.alert.signature` contenant « portscan », il ancre indifféremment la
signature externe (`9000001`) **et** la signature interne (`9000003`) — aucune modification de
`100190` nécessaire.

**Procédure de validation (à rejouer en live).**
1. **Serveur WAZUH** — déployer les 2 règles Wazuh (`100190`, `100203`) dans
   `/var/ossec/etc/rules/local_rules.xml`, tester la syntaxe (`/var/ossec/bin/wazuh-analysisd -t`
   → code 0), puis `systemctl restart wazuh-manager`.
2. **Serveur WAZUH** — ajouter la signature de scan interne `9000003` aux règles Suricata, puis
   recharger Suricata (cf. §9.4 pour le fichier et la commande de reload).
3. **WIN11** — générer le scan vers le DC jusqu'à voir **`rule.id:100190`** (niveau 6) dans Wazuh.
4. **Dans les 5 minutes**, rejouer le logon NTLM réussi de §7.4 depuis `WIN11` :
   `net use \\10.10.10.5\IPC$ /user:LAB\a.garnier <motdepasse>` puis `net use … /delete`.
5. Attendu : au `4624`, l'alerte **`100203`** niveau 13 (`chaine recon reseau -> logon NTLM`) —
   et, comme pour `100200/201/202`, l'événement est **promu** : le `100160` isolé n'apparaît pas
   séparément s'il a servi d'entrée à `100203` (cf. le comportement d'escalade documenté plus haut).

**Finding réel (2026-11-19) — piège de nom de champ sur `100190`.** Au premier test, le scan a bien
levé la native **`86601`** (« Suricata: Alert - LAB Internal Portscan detected », groupes
`ids,suricata`, niveau 3), avec `alert.signature_id=9000003`, `src_ip=10.10.10.100`,
`dest_ip=10.10.10.5` — **la visibilité est-ouest fonctionne** (Suricata voit le trafic inter-VM,
pas besoin de SPAN ni de mode promiscuous particulier ici). Mais **`100190` ne se greffait pas**.
Cause : la première version filtrait `data.alert.signature`, or **dans les règles Wazuh le préfixe
`data.` n'existe pas** — c'est la convention d'indexation OpenSearch (ce qu'affiche le dashboard),
pas celle du moteur `analysisd`. La native `86601` lit `alert.signature` (son titre interpole
`$(alert.signature)`), exactement comme nos règles Windows lisent `win.eventdata.logonType` et non
`data.win.eventdata.logonType`. **Correctif** : `data.alert.signature` → `alert.signature`. Même
famille de piège que `100120`/`100160` (§7.4) : règle structurellement correcte, mais pointant un
champ inexistant côté moteur. **Leçon réutilisable** : dans un `<field name="...">`, utiliser le
chemin **sans** `data.` ; le préfixe visible dans le dashboard n'est qu'un artefact d'affichage.

**Note d'ingénierie — la clé de jointure (le vrai défi d'une corrélation multi-sources).**
Comme `100200/201/202`, `100203` s'appuie sur la **fenêtre de temps**, pas sur une égalité stricte
d'**IP source**. La raison est instructive : l'IP de l'acteur ne porte **pas le même nom de champ**
des deux côtés — Suricata l'expose en `data.src_ip` (normalisée `srcip`), tandis que le `4624`
Windows la place dans `data.win.eventdata.ipAddress`. Un `<same_srcip/>` (comme le `<same_source_ip />`
illustré en §8.2) échouerait donc silencieusement : le champ `srcip` est absent côté Windows, la
condition ne matcherait jamais, et la règle **ne firerait pas**. Sur ce lab **mono-client**, la
fenêtre de temps suffit (un seul acteur possible). **Pour durcir en multi-hôtes**, il faut d'abord
**normaliser** l'IP côté Windows — un décodeur qui recopie `win.eventdata.ipAddress` dans `srcip`
pour les `4624`/`4625` — **puis** ajouter `<same_srcip/>` à `100203`. C'est exactement le même type
de « piège de champ » que `100120`/`100160` (§7.4) : une corrélation multi-sources n'est robuste
qu'avec une **clé de jointure normalisée**.

> **Résultat du rejeu live (2026-12-12).** La brique réseau **`100190` est validée** : un scan
> depuis `WIN-CLIENT` (`10.10.10.100`) vers le DC fait lever `9000003` → Wazuh `100190` niveau 6
> (`T1046`, agent `000`/capteur Suricata). Le logon NTLM fait bien lever **`100160` niveau 8** côté
> DC (agent `003`). **Mais `100203` ne s'est pas déclenchée**, alors même que l'ordre et la fenêtre
> étaient corrects (scan `15:46:33` → logon `15:48:03`, soit 90 s, < 5 min) : le `100160` apparaît
> **non promu**, donc le composite ne s'est pas formé.
>
> **Limite assumée.** La différence avec `100200/201/202` (qui fonctionnent) est que celles-ci
> corrèlent des événements du **même agent** (le DC, à quelques secondes d'intervalle), tandis que
> `100203` croise **deux agents** (`000` Suricata + `003` DC) avec ~90 s et un fort volume
> d'événements intercalés — deux facteurs qui, sur `if_matched_sid`, empêchent la chaîne de se
> former de façon fiable. **Pistes de correction** (non retenues pour ne pas sur-promettre) :
> (a) normaliser l'IP source des deux côtés puis corréler sur `<same_srcip/>` plutôt que sur la
> seule fenêtre de temps ; (b) rapprocher les deux étapes et réduire le bruit intercalé ;
> (c) porter la corrélation hors du moteur de règles (requête SIEM / SOAR) où la jointure
> multi-agents est native. `100190` reste une **vraie détection réseau validée** ; `100203` est
> **déployée et conservée pour référence**, pas comptée comme détection validée en moteur de
> règles — cohérent avec la logique « je sais ce que ça ne couvre pas » (§8.6). La **corrélation**
> elle-même est réalisée et validée côté SOAR (ci-dessous) : dans les documentations, la ligne
> `100203` renvoie au §12.4 et porte le statut ✅ depuis le 2026-12-16.
>
> **Correctif retenu, implémenté et validé (2026-12-16) : piste (c), côté SOAR.** La corrélation
> réseau↔endpoint est portée dans un workflow **Shuffle** qui joint `100190` et `100160` sur la
> **clé commune = l'IP source** (ce que le moteur de règles ne sait pas faire cross-schéma). Après
> correction de deux défauts relevés en test (faux positif #272 : conditions posées sur le nœud et non
> sur la branche ; doublons #273/#274 puis #287/#288 : course entre les runs du scan et du logon), une
> paire réelle (10.10.10.100) ouvre **un seul** case TheHive (#289) avec l'IP en observable, et les
> scans isolés n'en ouvrent aucun. Détail : `active-response/soar-correlation-reseau-endpoint.md`,
> RUNBOOK **§9.7.3**, et §12.4 des deux documentations Word (Fig. 48 à 51). Bilan : `100190`
> détection réseau validée ✅ · `100203` limite du moteur de règles (documentée) · corrélation
> réseau↔endpoint **validée côté SOAR** ✅.

> **Les trois corrélations endpoint du lab sont validées** : `100200` (recon→Kerberoasting, niveau 14),
> `100201` (Kerberoasting→mouvement latéral, niveau 14) et `100202` (DCSync→persistence, niveau 15).
> C'est la démonstration complète de la thèse « la valeur SOC est dans la chaîne, pas dans l'alerte
> isolée » sur trois enchaînements distincts et sur de vrais événements Windows. La quatrième,
> `100203`, **tente** d'étendre cette thèse au croisement réseau↔endpoint (défense en profondeur) :
> elle est déployée, mais non validée en l'état (voir le résultat de rejeu et la limite ci-dessus).

### 8.3 Tableau de synthèse ATT&CK

| Tactique | Technique | ID | Source d'événement | Règle |
|----------|-----------|----|--------------------|-------|
| Execution | PowerShell | T1059.001 | Sysmon EID 1 | 100100 (natif `92057`) |
| Credential Access | LSASS dump | T1003.001 | Sysmon EID 10 | 100110 |
| Discovery | Account/Group discovery | T1087.002 | 4662 | 100120 |
| Credential Access | Kerberoasting | T1558.003 | 4769 (RC4) | 100130 |
| Credential Access | **AS-REP Roasting** | **T1558.004** | **4768 (`preAuthType=0`)** | **100131** |
| Credential Access | DCSync | T1003.006 | 4662 (GUID repl.) | 100140 |
| Credential Access | **Bruteforce / spraying** | **T1110** | **4625 (rafale)** | **natif `60204`** |
| Lateral Movement | NTLM PtH / service PsExec | T1550.002 / T1021.002 | 4624 NTLM, 7045 System | 100160 / 100161 |
| Persistence | Scheduled task, Run key | T1053.005 / T1547.001 | 4698, Sysmon EID 13 | 100170 / 100171 (via `92300`) |
| Privilege Esc. | Account manipulation | T1098 | 4728/4732 | natif `60159` (par SID) |
| Defense Evasion | Effacement journal Security | T1070.001 | 1102 | 100180 (via natif `63103`) |
| Persistence | Golden Ticket | T1558.001 | — (forge hors-ligne) | **pas de règle** — détecté via précurseur DCSync `100140` + rotation krbtgt (§7.8) |
| Discovery | **Network scanning** (réseau) | **T1046** | **Suricata `eve.json` (`sid:9000001` ext., `9000003` interne)** | **100190** |
| Correlation | Chaînes d'attaque (endpoint) | multi | multi | 100200 / 100201 / 100202 |
| Correlation | **Recon réseau → accès** (multi-sources) | **T1046 + T1550.002** | **Suricata + 4624** | **100203** (moteur de règles : limite) → **corrélation validée via le SOAR** (§9.7.3) |

### 8.4 Couche Sigma — détections portables (pas à pas)

**Pourquoi.** Les règles Wazuh sont **spécifiques au moteur**. Pour un portfolio et pour la
portabilité (déployer la même détection sur Splunk, Elastic, Sentinel…), on ajoute une couche au
format **[Sigma](https://sigmahq.io/)**, le standard générique. On applique une **stratégie
hybride** : Sigma pour l'**atomique** (un événement → des champs), Wazuh natif pour la
**corrélation** et le **tuning moteur** — que Sigma n'exprime pas. Tout est dans `sigma/`.

**Étape 1 — écrire les règles atomiques en Sigma.** Un fichier `.yml` par technique
(`sigma/win_ad_*.yml`), mappé sur nos règles `100xxx` : Kerberoasting, AS-REP, DCSync, LSASS,
clé Run, effacement de journal. Structure Sigma standard (`logsource`, `detection`, `condition`,
`tags` MITRE, `level`).

**Étape 2 — convertir vers un langage de requête (threat hunting).** On convertit avec `pySigma`
vers Lucene (le langage du Wazuh indexer / OpenSearch) :
```bash
pip install pysigma pysigma-backend-elasticsearch pysigma-pipeline-windows
python3 - <<'PY'
from sigma.collection import SigmaCollection
from sigma.backends.elasticsearch import LuceneBackend
from sigma.pipelines.windows import windows_logsource_pipeline
backend = LuceneBackend(windows_logsource_pipeline())
print(backend.convert(SigmaCollection.load_ruleset(["sigma/win_ad_kerberoasting.yml"]))[0])
PY
# -> Channel:Security AND (EventID:4769 AND TicketEncryptionType:0x17) AND (NOT ServiceName:*$)
```
**Piège de mapping (finding).** Le pipeline générique produit `EventID`/`Channel`, mais le Wazuh
indexer stocke `data.win.system.*` / `data.win.eventdata.*` (1re lettre des `eventdata` en
minuscule — **même piège que §5.4**). Les requêtes ré-alignées, prêtes à coller dans **Discover**,
sont dans `sigma/converted-queries.md`. Exemple (Kerberoasting) :
```text
data.win.system.eventID:4769 and data.win.eventdata.ticketEncryptionType:"0x17" and not data.win.eventdata.serviceName:*\$
```

**Étape 3 — convertir vers une règle Wazuh XML.** **Il n'existe pas de backend pySigma officiel
pour Wazuh** (vérifié : `pysigma-backend-wazuh` absent de PyPI). On fournit donc un convertisseur
maison pour l'atomique :
```bash
python3 sigma/sigma_to_wazuh.py sigma/win_ad_*.yml > /tmp/wazuh-generated-rules.xml   # ébauche à relire, non versionnée
```

**Le finding décisif.** Les règles **auto-générées** sont syntaxiquement correctes mais **deux ne
se déclencheraient jamais** en production :
- `100304` (clé Run) sort en `if_group sysmon_event_13` → **éteinte par la native `92300`** (§7.5) ;
- `100305` (log-clear) en `if_sid 60103` → **superseded par la native `63103`** (§7.8).

Nos versions validées à la main (`100171 → if_sid 92300`, `100180 → if_sid 63103`) corrigent
justement ça. **Conclusion : Sigma exprime *quoi* détecter, pas *comment* le moteur résout l'arbre
de règles (supersession, canal, réhausse). L'auto-conversion ne suffit pas — le tuning humain qui
connaît le moteur reste indispensable.** C'est la valeur du detection engineer, démontrée de bout
en bout.

**Ce qui reste natif Wazuh :** les corrélations `100200/201/202` (`if_matched_sid` + `timeframe`
+ escalade) — Sigma ne chaîne pas. Détail et tableau de correspondance : `sigma/README.md`.

### 8.5 Couverture MITRE ATT&CK — couche Navigator

**Pourquoi.** Pour visualiser la couverture d'un coup d'œil et l'inclure au portfolio, on génère
une **couche pour le [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)** :
`mitre/attack-navigator-layer.json`. Chaque technique validée est colorée selon *comment* elle est
détectée.

**Comment.** Navigator → *Open Existing Layer → Upload* → `attack-navigator-layer.json`. Légende :
🟩 règle custom validée · 🟦 couvert par le natif · 🟧 documenté (précurseur). 15 techniques
couvertes sur 10 tactiques ; les corrélations relient plusieurs cases par fenêtre de temps.

### 8.6 Revue par un pair — corrections et limites assumées

Une relecture technique externe a soulevé des écarts entre ce qui était **décrit** et ce qui est
**déployé**, et plusieurs **limites** à énoncer honnêtement. Les règles de `local_rules.xml` font
foi ; ci-dessous les corrections et les limites assumées (le vrai signe de maturité d'un projet de
détection n'est pas « tout marche » mais « je sais ce que ça ne couvre pas »).

**a) Honnêteté sur les labels de détection.**
- **`100160` n'est pas une preuve de Pass-the-Hash.** Un `4624` logonType 3 + NTLM est un logon
  réseau NTLM **ordinaire** : un `net use \\cible /user:... <mot_de_passe>` le produit à
  l'identique. La règle est donc un **candidat PtH à investiguer**, pas une détection ferme
  (description corrigée en ce sens). Pour trancher : corréler l'absence de `4768/4769` préalable
  (pas de Kerberos ⇒ hash rejoué), le processus source, ou un poste inattendu.
  *Redéployé et revalidé le 2026-10-20* : description modifiée sur le serveur (`sed` ciblé,
  `wazuh-analysisd -t` → code 0), puis `net use \\10.10.10.5\IPC$ /user:LAB\a.garnier *` depuis
  WIN-CLIENT → `100160` à 21:30:06, « candidat Pass-the-Hash (a investiguer) »,
  `targetUserName = a.garnier`. Le serveur et le dépôt portaient alors les mêmes 19 règles
  (ids/niveaux) ; le dépôt en compte **21** depuis l'ajout de la corrélation réseau↔endpoint
  (`100190` + `100203`, §8.2), redéployées sur le serveur le 2026-12-12 : `100190` validée en live,
  `100203` limite documentée, corrélation réalisée et validée côté SOAR (§9.7.3).
- **`100161` est contournable.** Elle matche des **noms** de service connus (`PSEXESVC`, `paexec`,
  `remcom`…) ; PsExec `-r <nom>` ou Impacket (noms aléatoires) l'évitent. Signal fort mais pas
  exhaustif → durcir en corrélant la création de service (`7045`) avec un `ImagePath` en
  `ADMIN$` / `%TEMP%` / chemin inhabituel.

**b) `100140` (DCSync) — ce que la règle couvre et sa limite.** La règle **exclut** bien les
comptes machine (`subjectUserName` en `$`) et matche les **trois** GUID de réplication
(`1131f6aa` Get-Changes, `1131f6ad` Get-Changes-All, `19195a5b`). **Limite de lab mono-DC** : une
réplication **DC-to-DC légitime** produit le même `4662` ; dans un vrai domaine multi-DC il
faudrait mettre en liste blanche les comptes machine des DC (ce que fait déjà l'exclusion `$`) et
surveiller les sources inattendues. Le lab à un seul DC ne peut pas montrer ce faux positif.

**c) Active Response — garde-fou par RID (et non par nom) + limite d'acteur.** Le script
`disable-ad-user.ps1` identifiait les comptes protégés **par nom** (`Administrateur`, `krbtgt`…),
ce qui contredisait le principe « par RID, jamais par nom » (un admin renommé n'était plus
protégé). Corrigé : il résout le **SID → RID** et refuse les RID `500`/`502` et les membres des
groupes à privilèges par RID (`512`/`518`/`519`/`520`/`544`), avec **fail-safe** (si la résolution
échoue, on ne désactive pas). **Limite assumée et importante** : un DCSync exige des droits de
réplication que portent précisément les comptes privilégiés → le garde-fou les **exclut** de la
désactivation automatique (anti-auto-DoS). Donc pour un DCSync réellement commis par un privilégié
(cas de la Fig. 44, `Administrateur` → *refusé*), la réponse automatique se limite à
**notification + case TheHive** ; la remédiation réelle est **manuelle** : couper le point d'appui,
**rotation krbtgt ×2** (§7.3), investigation. L'AR démontre la boucle de réponse et traite les
comptes non privilégiés — ce n'est pas une remédiation complète d'un compromis AD. Pour voir une
désactivation réelle en DRY-RUN, cibler un compte **non** privilégié :
```powershell
# Simulation d'alerte sur un compte ciblable (svc_sql) - montre le [DRY-RUN] qui désactiverait
$fake = '{"command":"add","parameters":{"alert":{"rule":{"id":"100140"},"data":{"win":{"eventdata":{"subjectUserName":"svc_sql"}}}}}}'
$fake | & "C:\Program Files (x86)\ossec-agent\active-response\bin\disable-ad-user.cmd"
Select-String -Path C:\Windows\Temp\wazuh-ad-response.log -Pattern 'DRY-RUN|protege|ENFORCE' | Select-Object -Last 3
# -> [DRY-RUN] desactiverait le compte 'svc_sql' (journal a chemin fixe, que le script soit lance par Wazuh ou a la main)
(Get-ADUser svc_sql).Enabled   # True : rien n'a ete desactive
```
**Validé le 2026-10-15** (script par RID déployé sur SRV-AG) : `svc_sql` n'appartient qu'à
*Utilisateurs du domaine* (`-513`) → `[DRY-RUN] desactiverait le compte 'svc_sql' (RID 1111, non
privilegie)`, et `Enabled = True`. La même extraction du journal montre la ligne réelle du
30/09 (`compte protege 'Administrateur' -> NON desactive`). Capture : Fig. 44 des documentations.

**d) Volume de la SACL.** Voir §7.6 : la SACL large (Read/Write/ExtendedRight, Everyone, héritage
complet) est un **choix de lab** (voir toute l'activité pour construire les règles) ; en production
on resserre à `ExtendedRight` sur les droits de réplication pour limiter le volume de `4662`.

**e) Reproductibilité.** Dépôt : **https://github.com/AmelieGarnier/AD-Wazuh**. Config Sysmon
canonique : `sysmon/sysmonconfig.xml` (ne jamais pousser une config partielle, §6.4). Corps
complets de toutes les règles custom : `wazuh/rules/local_rules.xml`. Les identifiants, niveaux et
tags MITRE cités dans la doc doivent être **copiés depuis ce fichier**, jamais reformulés.

---

## 9. Suricata + stack SOAR — l'existant déjà construit et validé

> **Ce n'est pas à construire, c'est déjà fait.** `Wazuh`/`Suricata` et la stack SOAR sur
> `Soar` (TheHive 4 + Cortex 3 + Shuffle) forment un projet antérieur, complet et validé
> (4 cas d'usage, KPI mesurés), documenté en détail dans `Documentation_SOAR_AG.docx`. Ce
> runbook n'en reprend que l'essentiel opérationnel — se référer au document source pour le
> détail pas‑à‑pas, les captures d'écran et les matrices de décision complètes. Le travail
> restant pour *ce* projet n'est pas de redéployer, mais de **re-pointer** cette stack sur le
> nouvel adressage `10.10.10.0/24` (§9.3) et de l'étendre aux détections AD (§9.7).

### 9.1 Architecture réelle

Deux VM, rôles répartis :

| Composant | Rôle | Port | VM | IP (mise à jour) |
|---|---|---|---|---|
| Wazuh Manager | SIEM — corrélation, envoi webhook | 55000 (API), 1514/1515 | `WAZUH` | `10.10.10.10` |
| Suricata 7 | IDS — analyse trafic réseau, génère `eve.json` | N/A | `WAZUH` | `10.10.10.10` |
| Shuffle | Orchestrateur SOAR — workflows | 3443 (HTTPS UI), 3001 (HTTP webhooks) | `SOAR` | `10.10.10.15` |
| TheHive 4 | Gestion des cas de sécurité | 9000 | `SOAR` | `10.10.10.15` |
| Cortex 3 | Enrichissement (AbuseIPDB, VirusTotal) | 9001 | `SOAR` | `10.10.10.15` |
| Elasticsearch | Base TheHive + Cortex | interne | `SOAR` | — |
| OpenSearch | Base Shuffle | interne | `SOAR` | — |

```
[WAZUH 10.10.10.10]
  Suricata → eve.json → Wazuh logcollector → Wazuh Manager
      │
      │  webhook HTTP (port 3001)
      ▼
[SOAR 10.10.10.15]
  Shuffle
    ├──► TheHive (case + observable créés automatiquement)
    ├──► Discord (notification temps réel)
    ├──► AbuseIPDB / VirusTotal (enrichissement)
    ├──► Condition score > 50 ?
    │       ├── OUI → Wazuh API → Active Response (blocage iptables)
    │       └── NON → TheHive (note "IP non malveillante")
    └──► Cortex → analyzer (rapport dans TheHive)
```

> Port 3443 = interface web HTTPS (navigateur uniquement, certificat auto‑signé). Port 3001 =
> réception des webhooks HTTP par les machines. Envoyer un webhook Wazuh vers `:3443` au lieu
> de `:3001` est une erreur silencieuse classique — le webhook n'est simplement jamais reçu.

### 9.2 Pourquoi ces outils (résumé de la matrice de décision)

- **Shuffle** (24/30) plutôt que n8n (17/30) ou XSOAR : connecteurs natifs TheHive/Cortex, open
  source, ~2 Go RAM compatible lab.
- **TheHive 4** plutôt que TheHive 5 : licence AGPL‑3.0 sans limite d'utilisateurs, Elasticsearch
  seul (pas de Cassandra), ~2 Go RAM contre ~6 Go.
- **Wazuh** plutôt que Splunk/QRadar : Active Response native, intégration Suricata native, open
  source sans limite de volume.
- **Cortex** plutôt que des appels HTTP directs partout : traçabilité des analyses dans TheHive
  (Jobs History), 274 analyzers réutilisables — combiné avec du HTTP direct dans Shuffle pour la
  logique de décision (condition score > 50) qui n'a pas besoin de cette traçabilité.

Matrices complètes (pondération par critère, alternatives écartées) : annexes de
`Documentation_SOAR_AG.docx`.

### 9.3 Incident réel — migration réseau et adresses codées en dur

**Constat.** Toute la stack a été construite et validée sur l'ancien réseau ponté, avec
`192.168.1.50` (Wazuh) et `192.168.1.60` (Soar) **codés en dur** à de multiples endroits — pas
seulement l'IP des VM, mais des URLs complètes dans des fichiers de config et dans des nœuds
Shuffle configurés à la main. La bascule vers `10.10.10.0/24` (§2.1) casse silencieusement
chacune de ces références tant qu'elles ne sont pas corrigées une par une.

**Cause racine.** Un webhook, une URL d'API ou un `OUTER_HOSTNAME` mal réglé n'affiche aucune
erreur explicite côté configuration — la requête part, échoue en silence côté réseau (timeout
ou connexion refusée), et le symptôme observé est « le workflow ne se déclenche pas » ou
« Shuffle est injoignable de l'extérieur », sans lien évident avec la cause.

**Résolution — liste exhaustive des points corrigés sur ce lab** (IP cible : `10.10.10.10`
pour Wazuh, `10.10.10.15` pour Soar) :

| Fichier / emplacement | VM | Élément | Ancienne valeur | Nouvelle valeur |
|---|---|---|---|---|
| `/root/soar-stack/shuffle-deploy/.env` | Soar | `OUTER_HOSTNAME` | `192.168.1.60` | `10.10.10.15` |
| `/root/soar-stack/shuffle-deploy/.env` | Soar | `BASE_URL` | `https://192.168.1.60:3443` | `https://10.10.10.15:3443` |
| `/var/ossec/etc/ossec.conf` | Wazuh | `<host>` auto‑référence indexer (ligne ~121, absente du doc source) | `https://192.168.1.50:9200` | `https://10.10.10.10:9200` |
| `/var/ossec/etc/ossec.conf` | Wazuh | `<hook_url>` règles `5763`, `100002` | `http://192.168.1.60:3001/...` | `http://10.10.10.15:3001/...` |
| `/var/ossec/etc/ossec.conf` | Wazuh | `<hook_url>` règle `100003` (DNS exfil) — **cumulait aussi l'erreur `https`/`3443`** (§9.6, note) | `https://192.168.1.60:3443/...` | `http://10.10.10.15:3001/...` |
| `/etc/suricata/threshold.config` | Wazuh | règle `suppress` faux‑positifs Discord (incident 9.6 du doc source) | `ip 192.168.1.60` | `ip 10.10.10.15` |
| `/root/soar-demo.sh` | Wazuh | variables webhooks en tête de script | `192.168.1.60:3001` | `10.10.10.15:3001` |
| Nœuds Shuffle `Wazuh-Auth` / `Wazuh-ActiveResponse` (workflows `wazuh-alert-triage`, `suricata-portscan-triage`, `dns-exfil-triage`) | Shuffle (GUI, pas un fichier) | URL de l'API Wazuh | `https://192.168.1.50:55000/...` | `https://10.10.10.10:55000/...` |

> La supervision Zabbix (VM dédiée `ZABBIX`, pas hébergée sur `SRV-AG` — corrigé après
> vérification) a sa **propre liste d'adresses codées en dur** à migrer, distincte de celle-ci :
> agents, clés d'item `net.tcp.service`, macro `{$ZABBIX.URL}` — détaillée en §11.2.

```bash
# Correction .env (Soar)
sudo sed -i 's/BASE_URL=https:\/\/192\.168\.1\.60:3443/BASE_URL=https:\/\/10.10.10.15:3443/' /root/soar-stack/shuffle-deploy/.env
sudo sed -i 's/OUTER_HOSTNAME=192\.168\.1\.60/OUTER_HOSTNAME=10.10.10.15/' /root/soar-stack/shuffle-deploy/.env
cd /root/soar-stack/shuffle-deploy && docker compose down && docker compose up -d
```
Vérification (attendre l'initialisation d'OpenSearch, plusieurs minutes possibles) :
```bash
sleep 60
curl -k -s https://10.10.10.15:3443/api/v1/health
```
Une réponse JSON (même avec `"success":false` si OpenSearch finit encore son initialisation)
confirme que le réseau fonctionne — c'est different d'un timeout ou d'un `502` persistant.

> **Balayage de sécurité**, à relancer après toute modification réseau future — certains blocs
> de config n'apparaissent que dans l'éditeur Shuffle, pas dans un fichier grep‑able :
> ```bash
> # Sur Wazuh
> grep -rn "192\.168\.1\.\(50\|60\)" /var/ossec/etc/ossec.conf /etc/suricata/*.config /etc/suricata/rules/*.rules /root/soar-demo.sh /etc/wazuh-indexer/opensearch.yml /etc/wazuh-dashboard/opensearch_dashboards.yml /usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml 2>/dev/null
> # Sur Soar
> grep -rn "192\.168\.1\.\(50\|60\)" /root/soar-stack/.env /root/soar-stack/docker-compose.yml /root/soar-stack/shuffle-deploy/.env /root/soar-stack/shuffle-deploy/docker-compose.yml 2>/dev/null
> ```

#### Incident réel — l'installation Wazuh elle‑même avait 3 fichiers de plus, hors du premier balayage

**Constat.** Après avoir corrigé `ossec.conf` et Suricata, le dashboard Wazuh affichait
*« server is not ready yet »*, indéfiniment. Le premier balayage (§9.3, ciblé sur
`ossec.conf`/Suricata/le script de démo) ne couvrait pas les fichiers d'installation propres
de Wazuh lui‑même (indexer, dashboard) — un angle mort du grep initial, pas de l'incident de
migration en tant que tel.

**Cause racine — trois fichiers indépendants, en chaîne de dépendance :**

1. **`/etc/wazuh-indexer/opensearch.yml`** — `network.host: "192.168.1.50"`. L'indexer
   s'auto‑liait à une IP qui n'existe plus sur la machine. `systemctl status` affichait
   pourtant `active (running)` — **trompeur** : ça ne veut dire que « le processus n'a pas
   crashé immédiatement », pas « le service fonctionne ». La vraie erreur était dans
   `journalctl`, pas dans `systemctl status` :
   ```bash
   journalctl -u wazuh-indexer --no-pager -n 40
   # → BindTransportException[Failed to bind to 192.168.1.50:[9300-9400]]
   # → java.net.BindException: Ne peut attribuer l'adresse demandée
   ```
2. **`/etc/wazuh-dashboard/opensearch_dashboards.yml`** — `opensearch.hosts:
   https://192.168.1.50:9200`. Conséquence directe du point 1 : même une fois l'indexer
   réparé, le dashboard cherchait encore à le joindre sur l'ancienne adresse.
3. **`/usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml`** — `url: https://192.168.1.50`
   et `enrollment.dns: "192.168.1.50"`. Config **indépendante des deux précédentes** : la
   liaison dashboard → **API du Manager** (port `55000`), pas dashboard → indexer. Visible
   dans l'UI (**Server APIs → API Connections**) avec un statut `Offline` permanent, malgré
   les deux premières corrections.

**Résolution, dans l'ordre (l'indexer conditionne le reste) :**
```bash
# 1. Indexer — corriger puis attendre l'arrêt complet de l'ancienne instance avant de relancer
sed -i 's/192\.168\.1\.50/10.10.10.10/' /etc/wazuh-indexer/opensearch.yml
systemctl stop wazuh-indexer
sleep 5
systemctl start wazuh-indexer
sleep 60   # l'arrêt de l'ancienne instance + le démarrage complet peuvent dépasser 90 s à eux deux
ss -tlnp | grep 9200   # doit montrer [::ffff:10.10.10.10]:9200, pas 127.0.0.1
curl -k -u admin:admin https://10.10.10.10:9200/_cluster/health?pretty   # PAS localhost : bind spécifique, pas générique

# 2. Dashboard -> indexer
sed -i 's/192\.168\.1\.50/10.10.10.10/' /etc/wazuh-dashboard/opensearch_dashboards.yml
systemctl restart wazuh-dashboard

# 3. Dashboard -> API Manager (deux occurrences dans le même fichier)
sed -i 's/192\.168\.1\.50/10.10.10.10/' /usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml
grep -n "url:\|enrollment.dns" /usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml
systemctl restart wazuh-dashboard
```
Vérification finale : dans l'UI, **Server APIs → API Connections → Check connection** →
statut `Online`.

> **Leçon retenue.** Un `curl localhost:PORT` qui échoue ne prouve pas qu'un service est en
> panne — s'il est lié à une IP spécifique (`network.host` explicite plutôt que `0.0.0.0`),
> `localhost`/`127.0.0.1` ne matchera jamais. Toujours vérifier avec `ss -tlnp` l'adresse
> réelle d'écoute avant de conclure.

### 9.4 Suricata — vérification et règles custom réellement en place

```bash
systemctl status suricata --no-pager | grep Active
grep "HOME_NET" /etc/suricata/suricata.yaml
```
Vérification : sur ce lab, `HOME_NET` était déjà réglé sur une plage RFC1918 large
(`[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]`), qui **couvre déjà** `10.10.10.0/24` — **rien à
changer ici**, contrairement à ce qu'on pourrait supposer après une migration d'IP. Ne corriger
que si `HOME_NET` est explicitement restreint à un `/24` précis qui ne couvre pas le nouveau
réseau.

#### Incident réel — Suricata capturait sur `eth0`, une interface inexistante

**Constat.** Après la migration réseau, `systemctl status suricata` affichait `active
(running)`, mais aucune alerte réseau ne remontait — le service semblait sain en apparence.

**Cause racine.** Le nom de carte réseau réel de la VM est `enp0s3` (nommage prévisible
udev/systemd), mais la section `af-packet:` de `/etc/suricata/suricata.yaml` référençait encore
`eth0` — un nom d'interface qui n'existe pas sur cette machine. `systemctl status` reste
`active (running)` même quand les threads de capture échouent en boucle : **`active` ne veut
pas dire « capture du trafic »**, seulement « le processus principal n'a pas crashé ». La
preuve se trouve dans le journal détaillé, pas dans le statut du service :
```bash
sudo journalctl -u suricata --no-pager -n 30
# → Error: af-packet: eth0: failed to find interface type: No such device
```
Trois occurrences de `eth0` existaient dans le fichier (lignes 622, 819, 2026), dans des
sections de capture différentes (`af-packet`, un backend alternatif, un troisième bloc) — ne
pas corriger à l'aveugle. La bonne section est celle réellement invoquée par le service,
identifiable via son `ExecStart` :
```bash
systemctl cat suricata | grep -i ExecStart
# → ExecStart=/usr/bin/suricata -D --af-packet -c /etc/suricata/suricata.yaml --pidfile ...
```
`--af-packet` sans `-i` explicite confirme que c'est la section `af-packet:` du YAML qui fait
foi (ligne 622 ici) — les deux autres occurrences appartiennent à des backends non invoqués.

**Résolution :**
```bash
sudo sed -n '619,705p' /etc/suricata/suricata.yaml   # confirmer visuellement avant d'éditer
sudo sed -i '622s/eth0/enp0s3/' /etc/suricata/suricata.yaml
sudo systemctl restart suricata
```
**Vérification fiable** — ni `systemctl status` ni `ss -i` ne suffisent ; il faut le nom réel
des threads workers, qui inclut l'interface :
```bash
ps -T -p $(pgrep -f '/usr/bin/suricata -D' | head -1)
```
Attendu : des threads `W#01-enp0s3` à `W#0N-enp0s3` (un par cœur). Toute occurrence de
`W#0N-eth0` signale que la capture est toujours cassée, silencieusement.

Deux règles custom réellement utilisées par la stack (à vérifier présentes) :
```bash
grep -E "9000001|9000002" /var/lib/suricata/rules/suricata.rules
```
```
# sid:9000001 - scan de ports (use case #2)
alert tcp !$HOME_NET any -> $HOME_NET any (msg:"ET SCAN Portscan detected"; flags:S; flow:stateless; threshold: type limit, track by_src, count 1, seconds 60; classtype:attempted-recon; sid:9000001; rev:3;)

# sid:9000002 - exfiltration DNS (use case #3)
alert dns any any -> any 53 (msg:"ET CUSTOM DNS Exfiltration - Long subdomain query"; dns.query; content:"."; pcre:"/^[a-z0-9]{20,}\./i"; threshold: type limit, track by_src, count 1, seconds 60; classtype:trojan-activity; sid:9000002; rev:1;)
```

**Ajout — scan *interne* vers un hôte interne (`sid:9000003`), pour la corrélation réseau↔endpoint
(§8.2).** La `9000001` ci-dessus est volontairement `!$HOME_NET -> $HOME_NET` : elle ne lève que
pour un scan venu de l'**extérieur**. Un poste déjà **dans** le lab (p. ex. `WIN11`
`10.10.10.100`, scénario « poste compromis qui scanne le DC puis s'y connecte ») ne la déclenche
jamais. On ajoute donc une signature interne, bornée par un seuil pour ne pas bruiter sur le trafic
AD normal. Le `msg` contient « Portscan » → la règle Wazuh `100190` l'ancre sans modification.
```
# sid:9000003 - scan de ports INTERNE -> interne (chaine de correlation 100203, use case AD)
alert tcp $HOME_NET any -> $HOME_NET any (msg:"LAB Internal Portscan detected"; flags:S,12; flow:stateless; threshold: type both, track by_src, count 20, seconds 60; classtype:attempted-recon; sid:9000003; rev:1;)
```
Déploiement et rechargement (sans redémarrer le service, via le socket de commande Suricata) :
```bash
# ajouter la ligne au fichier de regles, puis recharger a chaud
grep -q 'sid:9000003' /var/lib/suricata/rules/suricata.rules || \
  printf '%s\n' 'alert tcp $HOME_NET any -> $HOME_NET any (msg:"LAB Internal Portscan detected"; flags:S,12; flow:stateless; threshold: type both, track by_src, count 20, seconds 60; classtype:attempted-recon; sid:9000003; rev:1;)' \
  >> /var/lib/suricata/rules/suricata.rules
suricatasc -c reload-rules            # rechargement a chaud ; sinon : systemctl restart suricata
suricatasc -c ruleset-stats | head    # verifier que le nombre de regles chargees a augmente
```
> **Seuil à ajuster.** `count 20 / 60 s` par IP source suffit à distinguer un balayage (`nmap`,
> `Test-NetConnection` en boucle, ou un connect-scan .NET sur plusieurs dizaines de ports) du
> trafic AD légitime. Si le trafic normal du poste le fait lever, monter le `count` ; pour le
> **test** de validation (§8.2), un balayage volontaire de 50–200 ports le déclenche largement.

**Faux positif connu de `9000003` : l'hôte d'administration (`10.10.10.1`).** En affichant
l'interface de Shuffle (`10.10.10.15:3001`) ou de TheHive, le navigateur de l'hôte ouvre une rafale
de connexions que `9000003` prend pour un balayage → `100190` (c'était la source du faux positif
#272, §9.7.3). Plutôt que de monter le seuil pour tout le monde, on exclut **cette signature pour
cette seule IP** dans `/etc/suricata/threshold.config` (fichier versionné :
`suricata/threshold.config`) :
```
suppress gen_id 1, sig_id 9000003, track by_src, ip 10.10.10.1
```
Contrepartie assumée : un balayage lancé depuis l'hôte d'administration lui-même ne lève plus
`9000003` ; un scan depuis un poste du domaine (`WIN-CLIENT`) reste détecté. Dans
`suricata.yaml`, la ligne `threshold-file` est commentée : Suricata lit alors le chemin par défaut
`/etc/suricata/threshold.config` (`suricata.log` : « Threshold config parsed »). Ajouté sur le
capteur le 16/12/2026 (Suricata redémarré, « Engine started »). Application : `systemctl
restart suricata`. **Validé le 16/12/2026** : scan depuis `WIN-CLIENT` à 11:18:57 → `9000003`
(`10.10.10.100`) puis `100190`, et aucune `9000003` venant de `10.10.10.1` depuis le redémarrage
de 10:49 malgré la navigation dans Shuffle depuis l'hôte (dernière : 09:48:16). Ce faux positif
étant intermittent, l'absence d'alerte sera confirmée sur la durée.

**Groupes de la règle `100190`.** Jusqu'au 2026-12-16, `100190` était déclarée dans le bloc
`sysmon,windows,adlab` : ses alertes portaient donc `rule.groups: sysmon, windows`, trompeur pour
une alerte réseau. Elle a désormais son propre bloc `adlab,suricata_lab,network_scan` dans
`wazuh/rules/local_rules.xml` (`adlab` conservé pour les dashboards). Pas de groupe `ids` dans ce
bloc : `100190` utilise `<if_group>ids</if_group>` et deviendrait enfant d'elle-même. **Déployé et
validé le 16/12/2026** : modification ciblée du fichier du serveur (21 règles, `wazuh-analysisd -t`
→ code 0, manager redémarré), `wazuh-logtest` sur une `9000003` → `100190` avec ces groupes, puis
alerte live de 11:18:57 : `rule.groups: adlab, suricata_lab, network_scan`, `data.src_ip:
10.10.10.100`.

### 9.5 Active Response Wazuh — configuration réelle (blocage iptables)

Trois blocs distincts dans `/var/ossec/etc/ossec.conf` du **Manager** — le troisième, sans
`<rules_id>`, est **indispensable** pour un déclenchement via l'API (Shuffle) :
```xml
<active-response>
  <command>firewall-drop</command>
  <location>local</location>
  <rules_id>100100</rules_id>
  <timeout>600</timeout>
</active-response>

<active-response>
  <disabled>no</disabled>
  <command>firewall-drop</command>
  <location>local</location>
  <rules_id>5763</rules_id>
  <timeout>600</timeout>
</active-response>

<!-- OBLIGATOIRE pour le déclenchement via API (Shuffle) -->
<active-response>
  <command>firewall-drop</command>
  <location>local</location>
  <timeout>600</timeout>
</active-response>
```
```bash
systemctl restart wazuh-manager
```
Sur l'**agent** ciblé (Linux, ex. `Debian13`) :
```xml
<command>
  <name>firewall-drop</name>
  <executable>firewall-drop</executable>
  <timeout_allowed>yes</timeout_allowed>
</command>
<active-response>
  <command>firewall-drop</command>
  <location>local</location>
  <timeout>600</timeout>
</active-response>
```
```bash
systemctl restart wazuh-agent
which iptables || echo "introuvable"   # sur Debian, souvent /usr/sbin hors PATH du service
```

Test manuel avant de configurer Shuffle (nom de commande `firewall-dropNNN`, `NNN` = timeout) :
```bash
curl -k -s -X PUT \
  -H "Authorization: Bearer $(curl -k -s -u wazuh-wui:wazuh-wui \
    'https://10.10.10.10:55000/security/user/authenticate?raw=true')" \
  -H "Content-Type: application/json" \
  "https://10.10.10.10:55000/active-response?agents_list=003" \
  -d '{"command":"firewall-drop600","arguments":[],"alert":{"data":{"srcip":"1.2.3.4"}}}'
```
Vérification : `{"affected_items": ["003"], ...}`, puis `iptables -L -n | grep 1.2.3.4` → `DROP`.

### 9.6 Webhooks Wazuh → Shuffle — les 3 intégrations réelles

`/var/ossec/etc/ossec.conf`, un bloc par cas d'usage (voir §9.3 pour les `hook_url` corrigés) :
```xml
<!-- Use case #1 - Brute force SSH -> workflow wazuh-alert-triage -->
<integration>
  <name>shuffle</name>
  <hook_url>http://10.10.10.15:3001/api/v1/hooks/webhook_XXXXXXXX</hook_url>
  <rule_id>5763</rule_id>
  <alert_format>json</alert_format>
</integration>

<!-- Use case #2 - Scan de ports -> workflow suricata-portscan-triage -->
<integration>
  <name>shuffle</name>
  <hook_url>http://10.10.10.15:3001/api/v1/hooks/webhook_XXXXXXXX</hook_url>
  <rule_id>100002</rule_id>
  <alert_format>json</alert_format>
</integration>

<!-- Use case #3 - Exfiltration DNS -> workflow dns-exfil-triage -->
<integration>
  <name>shuffle</name>
  <hook_url>http://10.10.10.15:3001/api/v1/hooks/webhook_XXXXXXXX</hook_url>
  <rule_id>100003</rule_id>
  <alert_format>json</alert_format>
</integration>
```
```bash
systemctl restart wazuh-manager && sleep 10
curl http://www.testmyids.com   # génère une alerte Suricata de test
sleep 8
tail -5 /var/ossec/logs/integrations.log
```

> **Trois erreurs déjà rencontrées à éviter** (incidents documentés dans le projet source) :
> webhook envoyé sur `:3443` au lieu de `:3001` (silencieusement ignoré, certificat non
> validé) ; déclencheur sur `<level>3</level>` au lieu de `<rule_id>` précis (`srcip` vide côté
> Shuffle, corriger tous les chemins `$exec.data.*` en `$exec.all_fields.data.*`) ; utiliser le
> `rule_id` de la règle de *confirmation* du blocage (`651`) au lieu de la règle de *détection*.

### 9.7 Étendre ce pipeline aux détections AD (sections 7-8)

Le mécanisme est identique à celui déjà validé pour SSH/scan/DNS : un bloc `<integration>`
supplémentaire dans `ossec.conf`, avec le `rule_id` d'une règle AD (par ex. `100130`
Kerberoasting, ou `100200` la corrélation de chaîne) et un nouveau webhook Shuffle. C'est la
suite naturelle de ce projet AD — brancher les alertes de la section 7/8 sur la même
plateforme de réponse déjà opérationnelle, plutôt que d'en construire une seconde.

#### Réalisation concrète — détection AD → SOAR → réponse identité

Les artefacts sont versionnés dans `active-response/`. On étend le pipeline **et** on ajoute une
réponse adaptée à l'AD.

**1. Envoi des alertes AD vers Shuffle** (`active-response/ad-soar.conf`) : blocs `<integration>`
pour `100140` (DCSync), `100202` (corrélation) et `100130` (Kerberoasting) → workflows Shuffle,
exactement comme les use cases §9.6.

**2. Réponse "identité" en miroir du blocage réseau.** Le SOAR bloque déjà une **IP** sur les
attaques réseau (§9.5). Une attaque AD, elle, se neutralise en **désactivant le compte** : on
ajoute une Active Response `disable-ad-user` qui s'exécute **sur le DC (SRV-AG)**.
```
Wazuh (100140/100202) ──webhook──► Shuffle
                                     ├─► TheHive : case + observables (compte, IP)
                                     ├─► Cortex  : enrichissement
                                     ├─► Discord : notification
                                     └─► si niveau ≥ 15 → API Wazuh /active-response
                                              └─► disable-ad-user.ps1 (désactive le compte)
```
Deux chemins : Active Response **directe** (bloc `<active-response>` de `ad-soar.conf`) ou
**orchestrée par Shuffle** via l'API Wazuh (traçabilité TheHive/Cortex — recommandé).

**Garde-fous.** Le script `disable-ad-user.ps1` est en **DRY-RUN par défaut** (journalise sans
agir ; `AD_AR_ENFORCE=1` pour appliquer) et **refuse** les comptes protégés (`krbtgt`,
`Administrateur`, comptes machine). Après un vrai DCSync, la désactivation ne suffit pas : rotation
krbtgt ×2 (§7.3). Déploiement pas-à-pas et test : `active-response/README.md`.

> C'est la boucle SOC complète du lab : **détecter** (règles §7-8) → **corréler** (§8) →
> **enrichir + tracer** (TheHive/Cortex) → **répondre** (blocage IP réseau *ou* désactivation de
> compte AD). Le tout sur une stack **déjà en place**, simplement étendue.

#### 9.7.1 Mise en service de l'Active Response AD — 3 pièges rencontrés (résolu)

La détection → case TheHive → observables Cortex → notification marchait du premier coup. La
**réponse** `disable-ad-user`, elle, n'écrivait aucun log malgré une alerte `100140` bien levée
(agent connecté, alerte fraîche). Diagnostic et corrections, dans l'ordre où on les a trouvés :

**Piège 1 — Wazuh ne lance pas un `.ps1` brut sous Windows.** `execd` fait un `CreateProcess`
sur le fichier de `<executable>` ; un `.ps1` n'étant pas un binaire, l'appel échoue **en
silence** (aucune entrée dans `active-response\active-responses.log`). *Solution* : un wrapper
`disable-ad-user.cmd` (versionné dans `active-response/`) qui appelle
`powershell.exe -ExecutionPolicy Bypass -File "%~dp0disable-ad-user.ps1"` en héritant du stdin
(l'alerte JSON). Côté Manager, `<executable>disable-ad-user.cmd</executable>`.

**Piège 2 — la commande custom n'était pas propagée à l'agent.** Même après le wrapper, rien.
Cause : l'agent ne lance **que** les commandes présentes dans sa liste AR (poussée via
`shared/merged.mg`). Le Manager l'avait bien générée
(`grep disable-ad-user /var/ossec/etc/shared/ar.conf` → présent) mais l'agent ne re-télécharge
`merged.mg` que si le hash change — et il se croyait à jour. *Diagnostic* : sur l'agent,
`ossec.log` listait `restart-wazuh`, `firewall-drop`… **mais pas** `disable-ad-user`. *Solution* :
forcer la resynchro en supprimant le `merged.mg` local puis redémarrer l'agent :
```powershell
Stop-Service WazuhSvc -Force
Remove-Item "C:\Program Files (x86)\ossec-agent\shared\merged.mg" -Force
Start-Service WazuhSvc      # re-télécharge merged.mg (contient la commande)
Restart-Service WazuhSvc    # 2e redémarrage : execd charge la commande dé-fusionnée
```

**Piège 3 — le service refusait de s'arrêter** (`CouldNotStopService`). *Solution* :
`Stop-Service WazuhSvc -Force` puis, au besoin, `Get-Process wazuh-agent | Stop-Process -Force`
avant `Start-Service`.

**Validation (2026-09-30, 20:06).** `C:\Windows\Temp\wazuh-ad-response.log` (le script tourne en
tant que **SYSTEM**, donc log dans le TEMP de SYSTEM, pas celui de l'utilisateur) :
```
AR recu : {... "program":"active-response/bin/disable-ad-user.cmd" ... "subjectUserName":"Administrateur"}
compte protege 'Administrateur' -> NON desactive (garde-fou)
```
La réponse s'exécute **et** le garde-fou protège le compte critique. Chaîne bouclée :
`4662 → 100140 (L15) → Manager → execd SRV-AG → disable-ad-user.cmd → .ps1 (stdin JSON) → garde-fou`.
Pour une désactivation réelle visible (compte non protégé, ex. `svc_sql`), garder `AD_AR_ENFORCE`
non défini pour le DRY-RUN, ou le passer à `1` pour appliquer.

#### 9.7.2 Workflow Shuffle `ad-alert-triage` — pièges d'orchestration (résolu)

Côté Shuffle, le webhook partait bien (`integrations.log` plein d'envois vers
`webhook_1ce3353f…`) et le workflow était « Running », mais la notification Discord restait vide
puis absente. Trois pièges, du plus trompeur au plus simple :

**Piège A — tester avec « Test Action » / « Run » de l'éditeur.** Ces deux boutons exécutent le
nœud/workflow **sans payload d'alerte**, donc `$exec` est vide → les variables
(`$exec.all_fields.rule.description`…) ne se remplissent pas, et Shuffle réclame même « Provide an
execution argument ». *Règle* : cette chaîne ne se teste **que** par un vrai déclenchement
(rejouer un DCSync) ; on **lit** ensuite le run dans l'historique d'exécution (clic sur la ligne
du run pour l'ouvrir en lecture seule), on ne le **relance** pas.

**Piège B — nœud Discord (HTTP) en mode « Simple ».** En mode *Simple*, le nœud HTTP n'a **pas de
champ Body** → Discord reçoit un POST vide (`204` mais message vide). De plus le header était
`application/x-www-form-urlencoded`. *Solution* : passer le nœud en **Advanced** (le champ **Body**
apparaît), header **`Content-Type: application/json`**, et Body :
```json
{"content":"🚨 $exec.all_fields.rule.description — agent $exec.all_fields.agent.name (règle $exec.all_fields.rule.id, niveau $exec.all_fields.rule.level)"}
```
Rappel : le rapport Wazuh→Shuffle enveloppe toute l'alerte sous **`all_fields`** (+ quelques champs
résumés au-dessus : `title`, `rule_id`, `text`…). Résultat après un vrai DCSync : le message arrive
rempli (`AD: possible DCSync … — agent SRV-AG (règle 100140, niveau 15)`).

**Piège C — nœud TheHive-AddObservable : URL résolue vers le mauvais hôte.** Le run montrait
`success:false` avec `ConnectionError HTTPConnectionPool(host='administrateur', port=80)` : une
variable avait injecté le **nom du compte** (`administrateur`) à la place de l'hôte de l'API.
*Solution* : fixer l'URL sur l'API TheHive + l'ID du case créé à l'étape précédente :
```
POST http://10.10.10.15:9000/api/v1/case/$thehive-createcase.body._id/observable
Headers: Content-Type: application/json ; Authorization: Bearer <API_KEY_THEHIVE>
Body: {"dataType":"other","data":"$exec.all_fields.data.win.eventdata.subjectUserName","message":"Compte implique dans le DCSync"}
```
(vérifier le champ exact de l'ID, `_id` vs `id`, en dépliant `body` du nœud CreateCase dans le run,
ou via la baguette magique de Shuffle).

**État de la chaîne après corrections** (run `FINISHED`, source `webhook`) : `TheHive-CreateCase`
`201` ✓ · `Discord-Notify` `204` + message rempli ✓ · `TheHive-AddObservable` → corrigé ·
réponse Wazuh `disable-ad-user` ✓ (§9.7.1). Le nœud Shuffle `Wazuh-ActiveResponse` (API
`/active-response`) fait **doublon** avec la réponse directe Wazuh : soit le supprimer (réponse
pilotée par Wazuh), soit l'utiliser seul en retirant le bloc `<active-response>` de `ossec.conf`
(réponse pilotée par Shuffle), pour éviter une double désactivation.

#### 9.7.3 Corrélation multi-sources réseau ↔ endpoint dans Shuffle (correctif de `100203`)

**Problème.** La règle composite `100203` (§8.2) ne forme pas la chaîne `100190` (scan Suricata,
agent `000`) + `100160` (logon NTLM, agent `003`) : `if_matched_sid` ne corrèle pas de façon fiable
entre deux agents avec deux schémas où l'IP de l'acteur ne porte pas le même nom de champ
(`data.src_ip` vs `data.win.eventdata.ipAddress`), et on ne peut pas normaliser l'IP côté
eventchannel. Confirmé en test le 2026‑12‑12 (les deux règles tombent, même collées, mais `100203`
reste vide).

**Correctif (méthode SOC réelle).** On corrèle **au‑dessus** du moteur de règles, dans Shuffle, qui
joint les deux sources sur la **clé commune — l'IP source** :

```
Wazuh 100190 (data.src_ip) ─┐
Wazuh 100160 (ipAddress)    ─┴─webhook──► Shuffle  ad-correlation-reseau-endpoint
   set_cache  recon_<IP>:<rule_id> = <rule_id>     (catégorie adcorr, TTL 300 s)
   get_net / get_auth  → branche : 100190 ET 100160 ET run du logon ET clés lues dans adcorr
        └─► consommation des 2 clés ─► TheHive (case + observable IP) ─► Discord
```

- **Wazuh** : deux blocs `<integration>` (`rule_id` `100190` et `100160`) vers le **même** webhook
  (`active-response/ad-soar.conf`, section 3).
- **Shuffle** (version finale, sans script) : `set_cache` → `get_net` → `get_auth` →(5 conditions sur
  la branche : `$get_net.value` = `100190`, `$get_auth.value` = `100160`, `$exec.rule_id` = `100160`,
  `$get_net.category` = `adcorr`, `$get_auth.category` = `adcorr`)→
  `consume_net` → `consume_auth` (Set à `used`) → `thehive_createcase` → `thehive_addobservable` →
  `discord`. L'IP est obtenue par concaténation `$exec.all_fields.data.src_ip$exec.all_fields.data.win.eventdata.ipAddress`
  (un seul des deux champs existe selon la règle). Les pièges A/B/C de §9.7.2 s'appliquent (tester par
  vrai déclenchement, Discord en mode Advanced, URL TheHive fixée).
- **Paramètres complets et test** : `active-response/soar-correlation-reseau-endpoint.md`.
- **Export du workflow** : `active-response/shuffle/` (export JSON nettoyé par `sanitize-workflow.py`
  avant tout commit : identifiant de webhook, clé API TheHive, URL Discord et jetons masqués).

C'est la bonne couche pour une corrélation cross‑sources : les règles atomiques détectent, le SOAR
(ou une recherche de corrélation SIEM) joint les sources hétérogènes. `100190` reste la détection
réseau validée ; `100203` la tentative en moteur de règles (limite assumée) ; **ce workflow est
l'implémentation qui marche.**

**Validation réelle (2026-12-14).** Après fix de la clé (séparateur `:` au lieu de `_`, absorbé par
Shuffle) et de la catégorie de cache (`adcorr` fixe sur les 5 nœuds, sinon la purge échoue et les
cases se dupliquent) : un scan depuis `WIN-CLIENT` puis un logon NTLM sur le DC font monter
`set_cache.key = recon_10.10.10.100:100190`, `get_net.found=true` **et** `get_auth.found=true` →
`thehive_createcase` **201** + `thehive_addobservable` **201**. Résultat dans TheHive : cases
#273/#274 « Recon reseau -> acces AD — 10.10.10.100 » (créés par `shuffle@soc`, observable IP).
Deux leçons réutilisables : (1) un `_` collé à une variable Shuffle est absorbé dans le nom de champ
→ séparer avec un caractère non-identifiant (`:`) ; (2) fixer explicitement la **catégorie** du cache
sur set/get/purge, sinon elle est tirée de l'alerte et les opérations ne s'alignent pas.

**Défauts relevés ensuite, et correctifs (validés le 2026-12-16).**
- *Faux positif* : run 23:02:15, scan venu de `10.10.10.1` (l'hôte : son navigateur ouvrant
  l'interface de Shuffle sur `10.10.10.15:3001` déclenche `9000003`) ; `get_auth.found=false` et
  pourtant `thehive_createcase` **201** → case #272 sans aucun logon NTLM. La porte ET n'était pas
  appliquée : dans Shuffle, les conditions se posent **sur la branche** (clic sur la flèche), pas
  dans le nœud. Vérifié le 15/12 (run 12:25:02, même IP) : `thehive_createcase` **SKIPPED**.
- *Doublons (1)* : `Delete cache value` échoue (`Failed to get key … category 'adcorr'`) alors que
  `Get` trouve la clé ; les clés restent → chaque moitié referme la chaîne (#273 **et** #274).
  Correctif : conditions sur les **valeurs** (`100190` / `100160`, pas `found`) et clés « consommées »
  par deux `Set cache value` écrivant `used`, TTL de 300 s sur la catégorie `adcorr`.
- *Doublons (2), course entre runs* : un run dure ~45 s ; le run du scan relisait la clé du logon une
  fois écrite, et les deux runs ouvraient chacun un case avant consommation (#287/#288, 15/12 12:30).
  Correctif : 3e condition `$exec.rule_id` = `100160` (seul le logon ferme la chaîne, même sens que
  `100203`) et consommation des clés **avant** la création du case. Fenêtre résiduelle de quelques
  secondes (pas de lecture‑écriture atomique dans le cache Shuffle).
- *Validation (16/12)* : scan `100190` 09:36:01 + logon `100160` 09:36:23 depuis `10.10.10.100` →
  run 09:36:27 : 3 conditions vraies, clés consommées, **un seul** case (#289, observable IP), un seul
  message Discord ; scans isolés de 09:28:53 et 09:48:16 → **aucun** case.
- *Clé orpheline sans catégorie (16/12, 11:19)* : sur un scan seul depuis `10.10.10.100`, `get_auth`
  (catégorie `adcorr`) a renvoyé `recon_10.10.10.100:100160 = 100160` avec une **catégorie vide**,
  créée le 14/12 vers 16:10, donc avant que `adcorr` soit fixée sur les nœuds. Le TTL de 300 s
  s'appliquant à la catégorie `adcorr`, cette clé n'expire jamais. Aucun case n'a été ouvert, grâce à
  la 3e condition (le run du scan ne peut pas fermer la chaîne). Mais une clé `…:100190` orpheline
  ferait passer la porte à un logon seul. Une telle clé existait bien (`recon_10.10.10.100:100190 =
  100190`, catégorie *Default*). La suppression depuis Admin → Datastore échoue elle aussi (Shuffle
  cherche `…:100160_`, avec un `_` ajouté). Contournement appliqué : passer la valeur des clés
  orphelines à `used` (`recon_10.10.10.1:100190`, `recon_10.10.10.100:100190`,
  `recon_10.10.10.100:100160`), ce qui les rend inopérantes puisque la porte compare les valeurs.
  **Validé le 16/12/2026** : logon seul depuis `10.10.10.100` (`100160` à 11:36:31) → `get_net`
  renvoie `used` (clé d'une 3e catégorie, `attempted_information_leak`, héritée de la catégorie
  automatique des premiers tests) → `consume_net` **SKIPPED** (« Minimum of one branch's
  conditions must be correct »), aucun case ni message Discord. Constat : `Get cache value` renvoie
  une clé de même nom prise dans une autre catégorie quand elle n'existe pas dans `adcorr`.
- *Durcissement* : deux conditions ajoutées sur la branche, `$get_net.category` = `adcorr` et
  `$get_auth.category` = `adcorr`. Une clé orpheline d'une autre catégorie est ainsi ignorée quelle que
  soit sa valeur, sans dépendre du nettoyage manuel ci-dessus (5 conditions au total).
- *Revalidation d'une paire après ces changements (16/12/2026, 11:50)* : scan depuis `WIN-CLIENT`
  (`100190` à 11:50:00) puis logon NTLM (`100160` à 11:50:07, `ipAddress = 10.10.10.100`) → run
  11:50:09 : `get_net = 100190` et `get_auth = 100160`, tous deux dans la catégorie `adcorr`, clés
  consommées, createcase / addobservable **201**, Discord **204** → **un seul** case (#290).

---

## 10. Déploiement de la stack SOAR sur `Soar` — état réel

> Cette section décrit l'**état réel** de la stack (vérifié par `docker ps`), pas une
> procédure à rejouer. Le socle SOAR est réutilisé tel quel — son déploiement complet
> est documenté une seule fois, au §9 (`Documentation_SOAR_AG.docx`) ; on ne le redétaille
> pas ici.

### 10.1 Composants réellement actifs

```bash
docker ps --format "table {{.Names}}\t{{.Image}}\t{{.Ports}}\t{{.Status}}"
```
Attendu : `elasticsearch` (healthy), `thehive`, `cortex`, `shuffle-frontend`,
`shuffle-backend`, `shuffle-orborus`, `shuffle-opensearch`. Deux arborescences Compose
distinctes, gérées séparément :
```bash
cd /root/soar-stack && docker compose ps            # Elasticsearch + TheHive 4 + Cortex 3
cd /root/soar-stack/shuffle-deploy && docker compose ps   # Shuffle
```

> `vm.max_map_count=262144` est **impératif** (persisté dans `/etc/sysctl.conf`) — sans lui,
> Elasticsearch/OpenSearch refusent de démarrer avec une erreur bootstrap peu explicite dans
> les logs de conteneur. `sysctl vm.max_map_count` pour vérifier.

### 10.2 TheHive + Cortex — liaison déjà configurée

TheHive 4 n'a pas de menu graphique pour se lier à Cortex — la liaison passe uniquement par
`/root/soar-stack/thehive/config/application.conf`, monté dans le conteneur :
```
play.modules.enabled += org.thp.thehive.connector.cortex.CortexModule
cortex {
  servers = [{
    name = local
    url  = "http://cortex:9001"
    auth { type = "bearer", key = "CLE_API_CORTEX" }
  }]
}
```
Organisation TheHive : `SOC-Lab`, utilisateur technique `shuffle@soc.local` (rôle `analyst`,
clé API utilisée par les nœuds Shuffle). Analyzers Cortex activés (`AbuseIPDB`, `VirusTotal`)
depuis le compte **orgadmin** de `SOC-Lab` — le compte admin global ne montre pas cet onglet.

Vérification : **TheHive → Admin → Platform Management** → statut `thehive-cortex = OK`.

### 10.3 Shuffle — particularités de déploiement

Dépôt cloné séparément (`/root/soar-stack/shuffle-deploy`), version d'OpenSearch **fixée à
2.14.0** (la version par défaut du dépôt est incompatible) :
```bash
grep opensearch /root/soar-stack/shuffle-deploy/docker-compose.yml | grep image
# → image: opensearchproject/opensearch:2.14.0
```
`.env` — deux paramètres critiques (corrigés en §9.3 pour la nouvelle IP) :
```bash
grep -E "OUTER_HOSTNAME|BASE_URL" /root/soar-stack/shuffle-deploy/.env
```

### 10.4 Les 3 cas d'usage validés (+ 1 prototype non fonctionnel)

| # | Cas d'usage | Détection | Règle Wazuh | Workflow Shuffle | MITRE ATT&CK |
|---|---|---|---|---|---|
| 1 | Brute force SSH | `sshd` échecs répétés | `5763` | `wazuh-alert-triage` (10 nœuds) | T1110.001 / TA0006 |
| 2 | Scan de ports | Suricata `sid:9000001` | `100002` | `suricata-portscan-triage` | T1046 / TA0007 |
| 3 | Exfiltration DNS | Suricata `sid:9000002` | `100003` | `dns-exfil-triage` | T1048.003 / TA0010 |

> **Correction — 4ᵉ cas d'usage, « Supervision Zabbix ».** Une version antérieure de ce
> runbook affirmait à tort que ce cas d'usage n'avait pas été construit. En réalité, le
> workflow **`zabbix-alert-triage` existe dans Shuffle** (nœuds `SetDatastore` →
> `Severity-Router` → `Discord-Notify-Info` / `TheHiveCreateCase`), mais c'est un
> **prototype non fonctionnel, jamais validé en conditions réelles** :
> - Son unique exécution connue se termine en `ABORTED` (~32 min, contre 1-2 min pour les
>   3 workflows validés ci-dessus).
> - Le payload testé est **synthétique**, pas une vraie alerte Zabbix : `src_ip 192.168.1.55`
>   (ancien réseau, jamais migré ici), `host: server-test`, `event_id: 12346`, règle `Z002`.
> - La branche `TheHiveCreateCase` échoue (« Minimum of one branch's conditions must be
>   correct to continue. Total: 0 of 1 ») — le routage par sévérité du `Severity-Router` est
>   soit mal calibré, soit incomplet. Seule la branche `Discord-Notify-Info` aboutit.
>
> Ce workflow n'est donc **pas raccordé à la VM `ZABBIX`** ni à un déclenchement réel, et ne
> doit pas être compté comme un cas d'usage opérationnel — c'est une ébauche à reprendre.
> Détail réel de la supervision Zabbix (Discord natif, sans Shuffle) : §11.

Workflow #1 en détail (le plus complet, dix nœuds) :
```
[Wazuh-Webhook]
    ├──► [TheHive-CreateCase]    POST /api/v1/case → 201 (tags MITRE)
    ├──► [Discord-Notify]        POST webhook Discord → 204
    ├──► [AbuseIPDB-Score]       GET api.abuseipdb.com → score
    └──► Condition : score > 50 ?
              ├── OUI → [Wazuh-Auth] → [Cortex-AbuseIPDB] → [Wazuh-ActiveResponse]
              └── NON → [TheHive-NoteIPClean]
    └──► [TheHive-AddObservable]  POST /api/case/{id}/artifact → 201
```
Point de vigilance récurrent dans Shuffle : les chemins courts (`$exec.data.srcip`) renvoient
vide — toujours préfixer `$exec.all_fields.*`. Et la variable auto‑complétée d'une condition
peut contenir un suffixe `.0.` parasite (`$abuseipdb-score.0.body...` au lieu de
`$abuseipdb-score.body...`) qui empêche la condition de s'évaluer.

**KPI mesurés (run de validation réel, Hydra brute force SSH)** :

| KPI | Résultat | Cible |
|---|---|---|
| MTTD (détection) | 20 s | < 30 s |
| MTTR (réponse) | < 1 s | < 120 s |
| Taux de blocage automatique | 100 % | > 80 % |
| Disponibilité stack | 100 % | > 99 % |

### 10.5 Incidents réels déjà résolus sur cette stack

**TheHive bloqué sur un reindex job, interface inaccessible.** Cause racine : Elasticsearch en
statut `YELLOW` (normal sur un cluster single‑node avec replicas à 1). Résolution :
```bash
docker exec elasticsearch curl -s -X PUT "http://localhost:9200/_settings" \
  -H 'Content-Type: application/json' -d '{"index":{"number_of_replicas":0}}'
```

**Erreur Active Response 1652 — « commande non définie ».** Cause racine : le bloc
`active-response` sans `<rules_id>` (§9.5) manquant côté Manager. Vérifier
`grep -c "active-response" /var/ossec/etc/ossec.conf` (≥ 3 attendu) et
`cat /var/ossec/etc/shared/ar.conf | grep firewall-drop600`.

**Variables Shuffle vides — payload sans `srcip`.** Cause racine : déclencheur Wazuh sur
`<level>3</level>` au lieu de `<rule_id>5763</rule_id>` — corriger l'intégration et tous les
chemins `$exec.data.*` → `$exec.all_fields.data.*` dans les nœuds Shuffle.

**Cortex worker not found (404).** Cause racine : l'API Cortex exige l'ID hexadécimal interne
de l'analyzer, pas son nom lisible.
```bash
curl -s -H "Authorization: Bearer CLE_API_CORTEX" http://localhost:9001/api/analyzer \
  | jq '[.[] | select(.name | contains("AbuseIPDB")) | {name, id}]'
```

**Faux positifs Discord depuis la VM `Soar`.** Cause racine : Suricata génère `ET INFO
Observed Discord Domain` sur le trafic légitime des notifications. Résolution — voir §9.3 pour
l'IP corrigée (`10.10.10.15`) :
```bash
echo "suppress gen_id 1, track by_src, ip 10.10.10.15" >> /etc/suricata/threshold.config
systemctl restart suricata
```

**Elasticsearch bloqué `unhealthy` en pleine initialisation après activation de la carte NAT.**
`docker compose ps` affichait `elasticsearch ... Up X minutes (unhealthy)`, le healthcheck
interne (`curl localhost:9200`) échouait en boucle (`Connection refused`, 21 échecs
consécutifs). **Diagnostic** — la mémoire (`docker stats`, 1,25 Go/7,76 Go), le CPU et
`vm.max_map_count` (`1048576`, largement au‑dessus du minimum ES `262144`) étaient sains :
donc pas une question de ressources. `docker logs elasticsearch` montrait un premier démarrage
réussi (`23 s`, cluster `RED`→`GREEN`), suivi de **plusieurs redémarrages successifs** dont le
dernier restait bloqué juste après le message `node name [...] roles [...]`, sans jamais
atteindre `started`. Confirmation du blocage :
```bash
docker exec elasticsearch ps aux            # process Java bien vivant (PID 7), pas de crash
docker logs elasticsearch --since 3m        # aucune nouvelle ligne -> figé, pas juste lent
```
**Cause racine** : redémarrage tombé au moment de l'activation de `enp0s8`/`nat-enp0s8` sur
`Soar` (§A.5). Activer une carte réseau via `nmcli` peut faire recharger les règles
`iptables`/`nftables` par NetworkManager — or Docker dépend de ces règles pour le bridge et le
NAT inter‑conteneurs (`br-*`). Un rechargement au mauvais moment a coupé transitoirement la
connectivité interne pendant qu'Elasticsearch initialisait son cluster à un seul nœud, le
laissant figé en attente. **Résolution** — un redémarrage propre du conteneur suffit, la
donnée sur disque n'est pas en cause :
```bash
docker compose restart elasticsearch
docker compose ps                                    # healthy après ~20-30 s
docker exec elasticsearch curl -s http://localhost:9200
```
**Leçon** : sur `Soar`/`Wazuh`, activer ou modifier une carte réseau (NAT ou autre) pendant que
la stack Docker tourne peut perturber transitoirement les conteneurs déjà en cours
d'initialisation. Préférer activer les changements réseau **stack Docker arrêtée**, ou a minima
vérifier `docker compose ps` juste après toute manipulation `nmcli`/VirtualBox sur ces VM.

### 10.6 Healthcheck et procédures d'exploitation

```bash
cat /root/check_stack.sh   # vérifie elasticsearch/thehive/cortex/shuffle/wazuh-api toutes les 5 min (crontab)
crontab -l | grep check_stack
```
> La cible `wazuh-api` de ce script pointe `https://10.10.10.10:55000/` — vérifier qu'elle a
> bien été mise à jour en même temps que le reste (§9.3).

Redémarrage après reboot des VM, dans l'ordre :
```bash
cd /root/soar-stack && docker compose up -d
cd /root/soar-stack/shuffle-deploy && docker compose up -d
sleep 120 && docker ps --format "table {{.Names}}\t{{.Status}}"
# Si elasticsearch reste unhealthy :
docker compose -f /root/soar-stack/docker-compose.yml restart elasticsearch && sleep 60
docker compose -f /root/soar-stack/docker-compose.yml restart thehive
```

### 10.7 Script de démonstration

`/root/soar-demo.sh` (sur `Wazuh`) rejoue les trois premiers cas d'usage sans dépendre
d'Hydra/nmap réels — utile pour une démonstration rapide ou une non‑régression après la
migration réseau (§9.3, IPs webhook à vérifier en tête de script).
```bash
/root/soar-demo.sh all    # ou : ssh | scan | dns
```
> Incident déjà rencontré : sur un système en locale française, `date "+%b"` produit des mois
> en français (« juin ») que le pré‑décodeur syslog de Wazuh ne reconnaît pas — le script doit
> forcer `LANG=C date "+%b %e %H:%M:%S"` pour l'injection de logs de test.

---

## 11. Supervision Zabbix — infrastructure réelle et migration réseau

> **Correction de topologie.** Ce runbook plaçait par erreur Zabbix sur `SRV-AG`. En réalité,
> Zabbix tourne sur une **cinquième VM dédiée** (`ZABBIX`), documentée séparément
> (`Documentation_Zabbix_AG.docx`) et vérifiée après coup — corrigé ici et dans le README. Le choix d'une VM séparée est délibéré : la supervision doit
> continuer à fonctionner même si `Wazuh`, `Soar` ou `SRV-AG` tombe.

### 11.1 Architecture réelle

| VM | OS | Rôle | IP (migrée) |
|----|----|------|-------------|
| `ZABBIX` | Debian 13 (Trixie) | Zabbix Server 7.0 LTS + MariaDB + frontend Apache/PHP | `10.10.10.20` (était `192.168.1.100`) |
| `WAZUH` | Ubuntu 22.04 | Agent Zabbix (supervisé) | `10.10.10.10` (était `192.168.1.50`) |
| `SOAR` | Debian (Docker) | Agent Zabbix (supervisé) | `10.10.10.15` (était `192.168.1.60`) |
| `SRV-AG` | WS 2022 | Agent Zabbix Windows (supervisé) | `10.10.10.5` (était `192.168.1.51`) |

Collecte en mode **passif** sur le port `10050` (le serveur interroge les agents). Les checks de
port TCP (`net.tcp.service`) sont exécutés **directement par le serveur Zabbix**, sans passer
par l'agent — c'est justement ce qui casse en premier lors d'une migration réseau, cf. §11.3.

> **Incident réel — Zabbix 6.4 incompatible avec Debian 13.** Zabbix 6.4 rejette la clé de
> dépôt APT en SHA1, désormais refusée par Debian 13 (Trixie). Résolution : dépôt officiel
> **Zabbix 7.0 LTS**, seule version supportant Trixie au moment de l'installation.

### 11.2 Migration réseau — même schéma que §9.3, adapté à Zabbix

Comme pour Suricata/SOAR (§9.3), la migration `192.168.1.0/24` → `10.10.10.0/24` laisse des IP
codées en dur à plusieurs endroits **indépendants** ; chacun doit être corrigé séparément, aucun
n'implique les autres :

| Emplacement | Ancienne valeur | Nouvelle valeur | Effet si oublié |
|---|---|---|---|
| `/etc/zabbix/zabbix_agent2.conf` (sur `WAZUH`, `SOAR`) — `Server=`, `ServerActive=` | `192.168.1.100` | `10.10.10.20` | Agent injoignable, `zabbix_get` échoue |
| Agent Windows sur `SRV-AG` — `Zabbix server IP/DNS` (config MSI ou `zabbix_agentd.conf`) | `192.168.1.100` | `10.10.10.20` | Idem côté Windows |
| Interface agent des hôtes **Wazuh**, **Soar**, **AD** dans **Configuration → Hôtes** (IP de l'interface, pas le nom) | `192.168.1.50` / `.60` / `.51` | `10.10.10.10` / `.15` / `.5` | Carré de disponibilité gris (§11.5) |
| Clé de **chaque item `net.tcp.service`** (`Wazuh-Services`, `SOAR-Services`, `AD - Checks services`) — l'IP est **dans la clé elle-même**, pas seulement dans l'interface de l'hôte | `net.tcp.service[tcp,192.168.1.60,9000]` | `net.tcp.service[tcp,10.10.10.15,9000]` | Item retourne `0` même si le service tourne et que l'hôte est vert |
| Macro générale **`{$ZABBIX.URL}`** (Administration → Macros générales) | `http://192.168.1.100/zabbix` | `http://10.10.10.20/zabbix` | Alerte Discord échoue : `URL value "{$ZABBIX.URL}" must contain a schema` |
| Pare-feu agent (`iptables`/Windows Firewall) autorisant le serveur Zabbix sur `10050` | règle sur `192.168.1.100` | règle sur `10.10.10.20` | `zabbix_get` timeout malgré agent actif |

Balayage de sécurité (mêmes commandes que §9.3, adaptées) :
```bash
# Sur ZABBIX
grep -rn "192.168.1" /etc/zabbix/ 2>/dev/null
mysql -u zabbix -p zabbix -e "SELECT itemid, key_ FROM items WHERE key_ LIKE '%192.168.1%';"
```
La deuxième commande est la plus importante : les IP dans les **clés d'item** ne sont pas
visibles depuis `zabbix_agent2.conf`, seulement en base — c'est l'endroit le plus facile à
oublier, et celui qui a effectivement été oublié une première fois sur ce lab.

Vérification post-migration :
```bash
zabbix_get -s 10.10.10.10 -p 10050 -k system.uptime   # depuis ZABBIX vers WAZUH
zabbix_get -s 10.10.10.15 -p 10050 -k system.uptime   # depuis ZABBIX vers SOAR
zabbix_get -s 10.10.10.5  -p 10050 -k agent.ping      # depuis ZABBIX vers SRV-AG
```

### 11.3 Hôtes et items supervisés (réel)

| Hôte Zabbix | Type | Items clés |
|---|---|---|
| `Wazuh` | Agent Linux (template *Linux by Zabbix agent*) | CPU/RAM/disque |
| `Wazuh-Services` | Hôte virtuel (pas d'agent, checks serveur) | `net.tcp.service[tcp,10.10.10.10,1514]` (manager), `[...,9200]` (indexer) |
| `Soar` | Agent Linux | CPU/RAM/disque |
| `SOAR-Services` | Hôte virtuel | `net.tcp.service[tcp,10.10.10.15,9000/9001/3443]` (TheHive/Cortex/Shuffle) |
| `AD` | Agent Windows (template *Windows by Zabbix agent*) | CPU/RAM/disque + items de service (NTDS, Netlogon, DNS) |
| `AD - Checks services` | Hôte virtuel | `net.tcp.service[tcp,10.10.10.5,389/88/445/3268]` (LDAP/Kerberos/SMB/GC) |

Triggers et sévérités :

| Trigger | Sévérité |
|---|---|
| `wazuh-manager` indisponible | Désastre |
| `wazuh-indexer` indisponible | Haut |
| TheHive / Cortex / Shuffle indisponible | Haut |
| LDAP / Kerberos indisponible | Désastre |
| SMB-Netlogon / Global Catalog indisponible | Haut |
| NTDS arrêté | Désastre |
| Netlogon / DNS arrêté | Haut |
| CPU > 85 % pendant 5 min | Avertissement |
| RAM > 90 % | Moyen |
| Disque > 80 % | Avertissement |

### 11.4 Alertes Discord (canal réel, pas de Shuffle)

Contrairement à une version antérieure de ce runbook, il n'existe **pas** de media type
« Shuffle-Webhook » ni de workflow `zabbix-alert-triage` sur cette installation — l'alerting
Zabbix de ce lab passe uniquement par **Discord**, nativement supporté par Zabbix 7.0 :

1. Webhook Discord créé côté serveur (canal → Intégrations → Webhooks → nom `Zabbix Alerts`).
2. Macro générale `{$ZABBIX.URL}` = `http://10.10.10.20/zabbix` (obligatoire, cf. §11.2).
3. Media type **Discord** (natif, préconfiguré) laissé `Actif`.
4. Media Discord associé à l'utilisateur `Admin`, URL du webhook saisie, toutes sévérités.
5. Action d'alerte **« Discord - alertes triggers »**, active, opération = envoi vers `Admin`
   via le media Discord.

Test de bout en bout (panne simulée) :
```bash
# Sur Soar
docker compose stop thehive
```
Attendu : carré `TheHive` passe gris/rouge dans **Surveillance → Hôtes** sous 1 minute, message
Discord reçu (délai observé : ≤ 1 min 03 s), résolution automatique + message Discord de
résolution au redémarrage (`docker compose start thehive`).

**Piste d'évolution non implémentée** (notée pour une V3) : brancher Zabbix sur Shuffle en plus
de Discord, ou sur GLPI pour la création automatique de tickets — évoqué dans la documentation
source comme perspective, mais **pas construit** sur ce lab à ce jour.

### 11.5 Troubleshooting réel

**Le carré de disponibilité reste gris.** Vérifier la connectivité agent en premier :
```bash
zabbix_get -s <ip> -p 10050 -k system.uptime
ss -tlnp | grep 10050
iptables -L INPUT | grep 10050
```

**`net.tcp.service` retourne toujours `0`** alors que le service tourne. Le serveur Zabbix (pas
l'agent) doit atteindre le port directement — tester **depuis `ZABBIX`** :
```bash
nc -zv 10.10.10.15 9000   # TheHive
nc -zv 10.10.10.15 9001   # Cortex
nc -zv 10.10.10.15 3443   # Shuffle
```
Si `nc` échoue alors que le conteneur tourne (`docker ps` sur `Soar`), vérifier que le port est
bien exposé en `0.0.0.0:PORT` et non `127.0.0.1:PORT` dans `docker-compose.yml`.

**Zabbix Server ne démarre pas** — cause la plus fréquente : mot de passe MariaDB désynchronisé.
```bash
systemctl status zabbix-server
tail -50 /var/log/zabbix/zabbix_server.log
grep DBPassword /etc/zabbix/zabbix_server.conf
mysql -u zabbix -p zabbix -e 'SELECT 1;'
```

**Interface web inaccessible** :
```bash
systemctl status apache2 || systemctl restart apache2
ss -tlnp | grep :80
tail -20 /var/log/apache2/error.log
```

**« active checks configuration update failed »** dans les logs agent : bénin si l'hôte vient
d'être ajouté côté serveur et n'a pas encore de checks actifs configurés — disparaît une fois
les hôtes réellement enregistrés dans l'interface web.

Diagnostic rapide, à retenir :
```bash
systemctl status zabbix-server zabbix-agent2 apache2 mariadb
tail -f /var/log/zabbix/zabbix_server.log
```

---

## 12. Dashboard Wazuh dédié

Objectif : une vue unique orientée AD, réutilisable. L'objet importable est versionné dans
`dashboards/ad-detection-lab.ndjson` (voir `dashboards/README.md`).

### 12.1 Importer le dashboard

**Dashboards Management → Saved Objects → Import** → `dashboards/ad-detection-lab.ndjson` →
**Import**. Les objets sont filtrés globalement sur `rule.groups: adlab` (le groupe porté par
les règles custom).

Vérification : le dashboard « AD Detection Lab » apparaît avec ses panneaux (volumétrie
d'alertes, top règles ATT&CK, chaînes corrélées, alertes Suricata, état des agents).

**Incident type.** Un panneau reste vide après import. Cause racine : l'index pattern
`wazuh-alerts-*` n'est pas sélectionné, ou aucune règle n'a encore porté le groupe `adlab`.
Résolution : recréer l'index pattern, déclencher une règle de la section 5/7, rafraîchir.

---

## 13. Mesure du délai de détection

Objectif : chiffrer le temps entre l'action offensive et l'alerte visible — métrique SOC
concrète.

### 13.1 Relever les horodatages

Pour chaque scénario, trois instants :
- **t0** — action sur `WIN-CLIENT`/`SRV-AG` : horodatage de l'événement source
  (`TimeCreated` du Windows Event / Sysmon).
- **t1** — réception manager : `timestamp` dans `/var/ossec/logs/alerts/alerts.json`.
- **t2** — visible dans le dashboard : champ `@timestamp` de l'alerte indexée.

```bash
# Sur la VM Wazuh, pour une règle donnée
sudo grep '"id":"100130"' /var/ossec/logs/alerts/alerts.json | tail -1 | jq '{rule:.rule.id, t1:.timestamp}'
```
Vérification : `t1 − t0` (latence de collecte+règle) et `t2 − t1` (indexation) sont de l'ordre
de quelques secondes en mono‑nœud.

### 13.2 Frise à produire

| Scénario | Règle | t0 | t1 | t2 | Délai t2−t0 |
|----------|-------|----|----|----|-------------|
| PowerShell encodé | 100100 | | | | |
| Kerberoasting | 100130 | | | | |
| DCSync | 100140 | | | | |
| Mouvement latéral | 100160 | | | | |
| Chaîne corrélée | 100200 | | | | |

---

## 14. Validation globale (bout en bout)

Checklist finale prouvant que le pipeline `Sysmon/Windows/Suricata → agent/manager → règles →
corrélation → dashboard/SOAR` fonctionne :

1. `Get-Service Sysmon64, WazuhSvc` sur `WIN-CLIENT` → les deux `Running`.
2. `agent_control -l` → `WIN-CLIENT` et `SRV-AG` `Active`.
3. Discover `channel: Microsoft-Windows-Sysmon/Operational` → événements récents.
4. Règle 100100 (PowerShell encodé) → alerte < 30 s.
5. Règle 100110 (LSASS) → alerte niveau 13.
6. Login domaine → `4624`/`4768` ; Kerberoasting → `rule.id 100130`.
7. Mouvement latéral → `100160/161` ; persistence → `100170/171/150`.
8. Chaîne recon→Kerberoasting → **corrélation `100200` niveau 15**.
9. Alerte Suricata (`rule.groups: ids`) visible dans Discover.
10. Alerte niveau ≥ 12 → **case créé dans TheHive**.
11. Zabbix : couper `wazuh-manager` → alerte de supervision, puis résolution.
12. Export d'un rapport d'alertes 24 h depuis le dashboard.

Critère de succès : les 12 points passent sans intervention manuelle sur les logs.

---

## 15. Dépannage

Problèmes courants, cause racine → résolution :

| Symptôme | Cause racine probable | Résolution |
|----------|-----------------------|------------|
| `wazuh-indexer` ne démarre pas (`max_map_count`) | Paramètre noyau non persisté | `sysctl -w vm.max_map_count=262144` + `/etc/sysctl.d/99-wazuh.conf` |
| Agent Windows `Never connected` | Version agent > manager, ou mauvais `WAZUH_MANAGER` | Réinstaller MSI aligné, corriger `ossec.conf`, `Restart-Service WazuhSvc` |
| Aucun log Sysmon dans Wazuh | Bloc `<localfile>` channel absent/typo | Corriger `ossec.conf`, `Restart-Service WazuhSvc`, valider Discover |
| Manager refuse de démarrer après édition règles | XML invalide | `xmllint --noout local_rules.xml`, `wazuh-logtest` |
| Sysmon refuse la config (`schema mismatch`) | Schéma config < binaire | Aligner `schemaversion`, `Sysmon64.exe -c` |
| Client ne joint pas le domaine | DNS ne pointe pas vers le DC | `Set-DnsClientServerAddress` vers `10.10.10.5`, `ipconfig /flushdns`, `nltest /dsgetdc` |
| DHCP ne distribue rien | Serveur non autorisé dans AD, ou filtre MAC bloquant | `Get-DhcpServerInDC`, `Add-DhcpServerInDC`, vérifier le filtre `08:00:27` |
| Deux DHCP en conflit | Encore en pont avec la box | Migrer Host‑Only (§2.1), DHCP VirtualBox désactivé |
| Pas de `4769`/`4662` malgré l'attaque | Audit AD non activé | `auditpol /set` des sous‑catégories (§6.4) |
| Suricata ne lève rien | `HOME_NET` ne couvre pas le lab, ou pas de promisc | Corriger `HOME_NET`, `--nicpromisc1 allow-all` |
| Pas de case TheHive | `Soar` down, mauvaise clé API, seuil `<level>` trop haut | Vérifier VM `Soar` (§10.1), clé, `integrations.log` |
| Dashboard inaccessible | Service dashboard down | `systemctl restart wazuh-dashboard`, port 443 |

Diagnostic transverse côté serveur :
```bash
sudo tail -n 50 /var/ossec/logs/ossec.log
```

---

## 16. Démontage / nettoyage du lab

Objectif : revenir à un état propre pour rejouer les scénarios, sans reconstruire le lab.

### 16.1 Nettoyage léger (rejouer les scénarios)

```powershell
# Sur WIN-CLIENT / SRV-AG : purger artefacts et journaux de test
Remove-Item C:\lab\*.dmp -ErrorAction SilentlyContinue
wevtutil cl "Microsoft-Windows-Sysmon/Operational"
wevtutil cl "Security"
```
Retirer les droits/comptes jetables créés pour les scénarios :
```powershell
Disable-ADAccount -Identity "j.dupont"
# retirer d'éventuels droits de réplication accordés pour le test DCSync
```
Vérification : Discover ne montre plus les anciens événements de test ; `j.dupont` désactivé.

### 16.2 Retrait des composants

```powershell
# Sur WIN-CLIENT
.\Sysmon64.exe -u force
msiexec.exe /x C:\lab\wazuh-agent.msi /q
Remove-Computer -UnjoinDomainCredential LAB\Administrator -PassThru -Restart
```

### 16.3 Reset complet par snapshot

La méthode fiable pour rejouer proprement est le **snapshot VirtualBox** — transposition de la
logique sauvegarde/restauration éprouvée en DR (Velero/EKS) aux snapshots d'hyperviseur.
Prendre un snapshot « état propre instrumenté » après la section 8, puis restaurer pour
rejouer :
```
VBoxManage snapshot "WIN10"  take "clean-instrumente" --description "socle propre"
VBoxManage snapshot "SRV-AG" take "clean-instrumente" --description "socle propre"
VBoxManage snapshot "Wazuh"  take "clean-instrumente" --description "socle propre"
# reset ultérieur :
VBoxManage snapshot "WIN10"  restore "clean-instrumente"
```
Vérification : après restauration, la checklist de la section 14 repasse au vert sans
reconfiguration.

> Ne jamais snapshoter le DC `SRV-AG` **pendant** qu'il est le seul DC actif si tu comptes le
> restaurer plus tard en production partagée : la restauration d'un DC peut provoquer un
> *USN rollback*. Dans ce lab isolé mono‑DC, le risque est acceptable ; hors lab, il ne
> l'est pas.

---

## Annexe A — Migration réseau pont → Host-Only (pas à pas, GUI + CLI)

Procédure détaillée de bascule depuis l'état ponté `192.168.1.0/24` vers le réseau isolé
`10.10.10.0/24` (§2.1). On pilote chaque VM depuis **sa fenêtre VirtualBox** (console
graphique), jamais par le réseau : changer les IP ne déconnecte donc jamais. Ordre imposé :
le DC (`SRV-AG`) fournit DNS + DHCP, il se configure **en premier**.

### A.0 État de départ à relever

Sur `SRV-AG` (PowerShell admin), garder une trace avant de modifier :
```powershell
Get-NetIPConfiguration | Format-List InterfaceAlias,IPv4Address,IPv4DefaultGateway,DnsServer
Get-DhcpServerv4Scope | Format-Table ScopeId,StartRange,EndRange,State
```
Attendu (constaté) : `192.168.1.51`, passerelle `192.168.1.1`, DNS `127.0.0.1`, étendue
`192.168.1.52-.200` Active.

### A.1 Créer un adaptateur Host-Only dédié (ne pas réutiliser l'existant)

L'adaptateur VirtualBox par défaut (`192.168.56.1`, DHCP **Enabled**) est souvent partagé
avec d'autres projets et son DHCP intégré rentrerait en conflit avec le DC. On en **crée un
second**, dédié.

1. Fenêtre principale VirtualBox → **Fichier → Outils → Gestionnaire de réseau** → onglet
   **Host-only Networks**.
2. **Créer** → sélectionner la nouvelle ligne (`...Adapter #2`) → **Propriétés**.
3. Onglet **Adapter** → **Configurer la carte manuellement** : IPv4 `10.10.10.1`, masque
   `255.255.255.0`.
4. Onglet **Serveur DHCP** → **décocher « Activer le serveur »**.
5. **Appliquer**.

Vérification : deux lignes listées — `...Adapter` `192.168.56.1/24` DHCP `Enabled` (intact)
et `...Adapter #2` **`10.10.10.1/24` DHCP `Disabled`** (le nôtre).

### A.2 Basculer les 4 VM sur l'adaptateur #2

Pour chaque VM (`SRV-AG`, `Wazuh`, `WIN10`, `Soar`), VM éteinte : **Configuration → Réseau →
Carte 1** → Mode d'accès réseau = **Réseau privé hôte** → Nom = l'adaptateur **#2**
(`10.10.10.1`). Carte 2 = **NAT** (temporaire, à désactiver avant la section 7).

Vérification : Carte 1 pointe bien sur le #2 sur les 4 VM.

### A.3 DC `SRV-AG` — IP fixe (GUI)

`Windows + R` → `ncpa.cpl` → clic droit **Ethernet → Propriétés** → **Protocole Internet
version 4 (TCP/IPv4) → Propriétés** :
- **Utiliser l'adresse IP suivante** : IP `10.10.10.5`, masque `255.255.255.0`, passerelle
  **vide**.
- **Utiliser l'adresse de serveur DNS suivante** : `127.0.0.1`.

Puis réinscrire le DC dans son DNS (pas d'équivalent GUI propre) :
```powershell
ipconfig /registerdns
Restart-Service Netlogon
```
Vérification :
```powershell
Resolve-DnsName srv-ag.lab.local        # -> 10.10.10.5
dcdiag /test:dns /test:advertising      # passed
```
> Si un ancien enregistrement A `192.168.1.51` subsiste : console **DNS** (`dnsmgmt.msc`) →
> zone `lab.local` → le supprimer.

### A.4 DHCP — reconfiguration dans la console graphique

**Outils → DHCP** (ou `dhcpmgmt.msc`) :
1. Clic droit sur l'étendue **`[192.168.1.0] LAN-Lab`** → **Désactiver**.
2. Clic droit **IPv4 → Nouvelle étendue** : nom `LAB-10`, plage `10.10.10.100`–`10.10.10.200`,
   longueur `24`. Options : Routeur (003) **vide**, Domaine DNS `lab.local`, Serveurs DNS
   `10.10.10.5`. Activer l'étendue : **Oui**.
3. Clic droit sur le nœud serveur → **Autoriser** → F5 → flèche **verte**.
4. Clic droit **IPv4 → Propriétés → Avancé** → « Tentatives de détection de conflit » = **2**.
5. **IPv4 → Filtres → Autoriser** → clic droit → **Nouveau filtre** → MAC `08-00-27-*` →
   activer le filtrage.

Équivalent CLI (§6.2.3–6.2.4) si tu préfères le script.

Vérification : étendue `10.10.10.0` **Active**, serveur autorisé (flèche verte).

### A.5 `Wazuh` et `Soar` — IP fixe (Linux)

> **Ne pas supposer l'outil de config réseau — le vérifier.** Les deux VM de ce lab
> (`Wazuh`, `Soar`) sont en réalité des **Debian 13 (trixie)**, sans Netplan installé.
> Diagnostiquer avant d'éditer quoi que ce soit :
> ```bash
> ip -br a
> which netplan nmcli
> systemctl is-active NetworkManager
> systemctl is-active networking
> nmcli device status
> cat /etc/network/interfaces
> ```
> Le signal fiable est **`nmcli device status`** : s'il montre une carte `connecté` avec un
> nom de profil (ex. `Wired connection 1`), **NetworkManager gère réellement la machine**,
> même si `systemctl is-active networking` (ifupdown) répond aussi `active` en parallèle —
> ce dernier peut être actif sans rien configurer (cas vu ici : `/etc/network/interfaces` ne
> contenait qu'une entrée pour `lo`, rien pour la carte physique).

#### Incident réel — carte restée en pont + faux négatif sur l'état de NetworkManager

**Constat 1.** Après avoir « basculé » la VM `Wazuh` en Host-Only côté VirtualBox, `ip -br a`
montrait toujours l'ancienne IP pontée (`192.168.1.50`) et plus aucune route ne répondait
(ni `10.10.10.5`, ni `8.8.8.8`). **Cause racine** : le changement n'avait en réalité jamais
été appliqué — `VBoxManage showvminfo "Wazuh" | findstr nic` montrait encore `nic1="bridged"`
et `nic2="bridged"` sur les deux cartes. **Résolution** : VM éteinte, Carte 1 repassée en
« Réseau privé hôte » (adaptateur `#2`), Carte 2 désactivée, VM redémarrée. Un `nic2="null"`
(carte activée mais « non attachée », différent de désactivée) ne pose pas de problème — elle
apparaît simplement `DOWN` côté invité, sans effet.

**Constat 2.** Une fois la carte réellement basculée, l'IP restait quand même à `192.168.1.50`.
Un premier diagnostic (`systemctl is-active NeworkManager`) répondait `inactive`, laissant
croire qu'`ifupdown` gérait la machine. **Cause racine** : coquille dans le nom du service
(`NeworkManager` au lieu de `NetworkManager`) — `systemctl is-active` sur un nom de service
inexistant répond `inactive` par défaut, faux négatif. Le signal fiable était déjà sous les
yeux : `nmcli device status` montrait `enp0s3 ... connecté ... Wired connection 1`, preuve
que NetworkManager tournait réellement et gardait juste un **bail DHCP en cache**, jamais
renouvelé depuis le changement de réseau (le Host-Only n'a pas de DHCP, §2.1).

**Résolution — fixer l'IP via `nmcli`** (et non un fichier, puisque c'est l'outil réellement
actif) :
```bash
nmcli connection modify "Wired connection 1" ipv4.method manual
nmcli connection modify "Wired connection 1" ipv4.addresses 10.10.10.10/24
nmcli connection modify "Wired connection 1" ipv4.gateway ""
nmcli connection modify "Wired connection 1" ipv4.dns 10.10.10.5
nmcli connection up "Wired connection 1"
```
Vérification :
```bash
ip -4 a show enp0s3
ping -c2 10.10.10.5
```
Attendu : `enp0s3` porte `10.10.10.10/24`, le ping vers le DC répond.

Pour `Soar` : même adresse cible `10.10.10.15/24`, remplacer `"Wired connection 1"` par le
nom de profil réel affiché par `nmcli device status` sur cette machine (peut différer).

> **Si le diagnostic révèle Netplan ou ifupdown réellement actifs** (autre image, autre
> distribution), utiliser plutôt :
> ```yaml
> # /etc/netplan/*.yaml
> network:
>   version: 2
>   ethernets:
>     enp0s3:
>       dhcp4: false
>       addresses: [10.10.10.10/24]   # Wazuh ; Soar = 10.10.10.15/24
>       nameservers:
>         addresses: [10.10.10.5]
> ```
> `sudo netplan apply`, ou pour `ifupdown` :
> ```
> auto enp0s3
> iface enp0s3 inet static
>     address 10.10.10.10
>     netmask 255.255.255.0
>     dns-nameservers 10.10.10.5
> ```
> `sudo systemctl restart networking`. Ne choisir l'un de ces deux chemins qu'après
> confirmation par le diagnostic ci-dessus — pas par défaut.

#### Incident réel — carte NAT réactivée sur `Wazuh` récupérant l'IP du Host-Only (conflit)

**Contexte** : une fois la migration terminée, besoin ponctuel d'Internet sur la VM `Wazuh`
(mises à jour, tests d'appels externes) → réactivation de la Carte 2 (NAT) côté VirtualBox,
en plus de la Carte 1 (Host-Only, déjà en `10.10.10.10/24`, cf. A.5). Côté invité, la nouvelle
interface `enp0s8` apparaissait `UP` mais sans `inet`, et `ping 8.8.8.8` répondait « Le réseau
n'est pas accessible ».

**Constat 1.** `nmcli device connect enp0s8`, lancé depuis un shell **non-root**
(`wazuh@Wazuh:~$`), échouait avec `Erreur : l'activation du périphérique a échoué : Not
authorized to control networking.` — PolicyKit refuse à un utilisateur normal d'activer une
interface. **Résolution** : relancer la même commande en `sudo`/root, seul un privilège
insuffisant était en cause, aucune config réseau à revoir à ce stade.

**Constat 2.** Une fois activée en root, `enp0s8` récupérait `10.10.10.10/24` —
**exactement la même adresse que `enp0s3`** — au lieu d'une IP côté NAT (`10.0.2.x` attendu).
Conflit d'IP entre les deux cartes, aucune route par défaut, `ping`/`nslookup` en échec des
deux côtés. **Cause racine** : le profil `Wired connection 1` — celui utilisé en A.5 pour
fixer `enp0s3` en statique (`ipv4.method manual`, `ipv4.addresses 10.10.10.10/24`) — n'était
**verrouillé sur aucune interface** (`connection.interface-name: --`). NetworkManager l'a donc
appliqué par défaut au premier périphérique ethernet disponible et non réclamé, en l'occurrence
`enp0s8`, dupliquant l'IP statique du Host-Only sur la carte NAT.

Vérification de la cause :
```bash
nmcli connection show "Wired connection 1" | grep -E "ipv4.method|ipv4.addresses|connection.interface-name"
# ipv4.method: manual · ipv4.addresses: 10.10.10.10/24 · connection.interface-name: --
```

**Résolution** — créer un profil dédié, verrouillé sur `enp0s8`, en DHCP (pour recevoir l'IP
du service NAT de VirtualBox), et désactiver l'ancien profil non verrouillé pour qu'il ne soit
plus jamais réappliqué automatiquement :
```bash
nmcli connection add type ethernet ifname enp0s8 con-name nat-enp0s8 ipv4.method auto ipv6.method disabled
nmcli connection down "Wired connection 1"
nmcli connection up nat-enp0s8
```
Vérification :
```bash
ip a show enp0s8      # inet 10.0.2.x/24 (plage NAT, pas 10.10.10.x)
ip route               # default via 10.0.2.2 dev enp0s8
ping -c3 8.8.8.8        # OK
```

**Effet de bord — SSH et le dashboard Wazuh coupés après ce correctif.** Internet fonctionnait
bien sur `enp0s8`, mais `enp0s3` a perdu son IP dans la foulée : plus de SSH, plus d'accès au
dashboard (`https://10.10.10.10`). **Cause racine** : `Wired connection 1` n'était pas juste
« un profil au hasard » réappliqué par erreur sur `enp0s8` — c'était **le profil qui portait
réellement l'IP de `enp0s3`** depuis sa configuration initiale en A.5 (jamais verrouillé sur
une interface, cf. `connection.interface-name: --`). En le désactivant
(`nmcli connection down "Wired connection 1"`) pour le sortir de `enp0s8`, on a aussi coupé
l'IP de `enp0s3`, qui dépendait du même profil non verrouillé.

**Résolution** — verrouiller enfin `Wired connection 1` sur `enp0s3` puis le remonter dessus.
SSH étant mort, cette étape passe obligatoirement par la **console VirtualBox de la VM**, pas
par SSH :
```bash
nmcli connection modify "Wired connection 1" connection.interface-name enp0s3
nmcli connection up "Wired connection 1"
ip a show enp0s3       # inet 10.10.10.10/24 de retour
ip a show enp0s8       # inet 10.0.2.x/24 toujours actif, inchangé
ping -c2 10.10.10.5     # DC joignable -> SSH et dashboard reviennent
```

**Leçon** : sur une VM à deux cartes, un profil NetworkManager sans `connection.interface-name`
explicite n'est pas rattaché à une carte précise — il se pose sur la première interface libre,
**y compris en sens inverse** : le désactiver pour l'écarter d'une carte peut couper l'autre
carte qui en dépendait silencieusement. Le seul état stable est un profil par carte, chacun
verrouillé via `connection.interface-name` (`Wired connection 1` → `enp0s3`, `nat-enp0s8` →
`enp0s8`) — jamais de profil « flottant » dès qu'une VM a plus d'une interface réseau.

**Préventif sur `Soar`** — même image (Debian 13 + `nmcli`), même profil `Wired connection 1`
configuré en statique pour l'IP Host-Only (A.5), donc même exposition si une carte NAT y est
un jour activée. Verrouillé **avant** l'incident plutôt qu'après, sans attendre de perdre SSH :
```bash
nmcli connection show "Wired connection 1" | grep -E "ipv4.method|ipv4.addresses|connection.interface-name"
# avant : connection.interface-name: --   (non verrouillé, même schéma que Wazuh)
nmcli connection modify "Wired connection 1" connection.interface-name enp0s3
nmcli connection show "Wired connection 1" | grep -E "ipv4.method|ipv4.addresses|connection.interface-name"
# après : connection.interface-name: enp0s3
ip a show enp0s3   # inet 10.10.10.15/24 inchangé
```
Réflexe à reproduire sur toute VM Linux du lab avant d'y activer une seconde carte : vérifier
le verrouillage du profil existant en premier, l'activation de la nouvelle carte en second.

**Résultat sur `Soar`** : Carte 2 (NAT) activée côté VirtualBox, puis carte `enp0s8` détectée
et provisionnée exactement comme sur `Wazuh` :
```bash
nmcli connection add type ethernet ifname enp0s8 con-name nat-enp0s8 ipv4.method auto ipv6.method disabled
nmcli connection up nat-enp0s8
```
`enp0s8` a reçu `10.0.3.15/24` (passerelle `10.0.3.2` — plage NAT différente de celle de
`Wazuh`, chaque VM a son propre segment NAT VirtualBox), `ping 8.8.8.8` OK, et `enp0s3`
(`10.10.10.15/24`, toujours prioritaire en métrique de route) est resté intact — SSH, TheHive,
Cortex et Shuffle n'ont subi aucune coupure. Le verrouillage préventif du profil a suffi à
éviter la collision constatée sur `Wazuh` : preuve que la leçon ci-dessus tient en pratique,
pas seulement en théorie.

### A.6 `WIN-CLIENT` en DHCP (GUI) — l'étape de vérité

`ncpa.cpl` → **Ethernet → Propriétés → TCP/IPv4 → Propriétés** → **Obtenir une adresse IP
automatiquement** + **Obtenir les serveurs DNS automatiquement**. Forcer le renouvellement :
clic droit sur la carte → **Désactiver**, puis **Activer**.

Vérification (double-clic Ethernet → **Détails**) :
- `Adresse IPv4 = 10.10.10.1xx`
- **`Serveur DHCP = 10.10.10.5`** — preuve que le bail vient du DC, pas de la box.
- `Serveur DNS = 10.10.10.5`

Côté DC, confirmer le bail :
```powershell
Get-DhcpServerv4Lease -ScopeId 10.10.10.0 | Format-Table IPAddress,HostName,AddressState
```

### A.7 Après-migration

- **Zabbix** (VM dédiée `ZABBIX`, `10.10.10.20`) : migrer les agents, les interfaces d'hôte, les
  clés d'item `net.tcp.service` et la macro `{$ZABBIX.URL}` — liste complète et procédure en
  §11.2, distincte de la migration Wazuh/Soar ci-dessus.
- **NAT** : désactiver la Carte 2 de chaque VM avant les scénarios de la section 7.
- **Snapshot** : « réseau isolé OK » sur chaque VM une fois la section 14 au vert.

### A.8 Migration validée — état final sur ce lab

Les 4 VM sont passées du pont `192.168.1.0/24` au Host‑Only isolé `10.10.10.0/24`, avec les
incidents ci‑dessus (renommage DC, DHCP, Wazuh/Suricata/SOAR, indexer/dashboard) tous résolus
et documentés :

| VM | IP finale | Statut |
|---|---|---|
| `SRV-AG` (DC, DNS, DHCP) | `10.10.10.5` | ✅ Renommé, `dcdiag` vert, DHCP réautorisé et durci |
| `WAZUH` | `10.10.10.10` | ✅ ossec.conf, Suricata, indexer, dashboard, API Manager tous corrigés |
| `SOAR` | `10.10.10.15` | ✅ Shuffle/.env corrigé, TheHive/Cortex/OpenSearch sains |
| `WIN-CLIENT` | `10.10.10.1xx` (DHCP) | ✅ Bail confirmé venant de `10.10.10.5`, renommé, joint à `lab.local` |

**Preuve de bout en bout** : `WIN-CLIENT` a obtenu son adresse par DHCP depuis `SRV-AG` (pas
une IP fixe codée en dur), confirmant que toute la chaîne — étendue DHCP réautorisée sous le
nouveau nom, filtre MAC, résolution DNS `lab.local` — fonctionne sans intervention manuelle.
C'est le test qui clôt la migration réseau : si ce bail avait échoué ou provenait d'ailleurs
que du DC, un maillon de la chaîne aurait encore une référence à l'ancien réseau quelque part.
