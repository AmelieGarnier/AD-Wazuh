# Scénarios d'attaque, détection et corrélation

Document de référence défensif du lab : pour chaque technique, ce qu'on simule (en
environnement isolé, comptes jetables), ce qu'on cherche à observer, la règle Wazuh
associée, la corrélation qui donne la valeur SOC, et la contre-mesure de durcissement.
Périmètre **strictement défensif et pédagogique** — les outils cités servent uniquement à
générer la télémétrie qui prouve la détection.

## 1. Scénarios d'attaque

| Scénario | Objectif | Outils typiques | Ce qu'on cherche à observer |
|----------|----------|-----------------|-----------------------------|
| Reconnaissance AD | Cartographier utilisateurs, groupes, permissions, relations de confiance | SharpHound, BloodHound, PowerView | Requêtes LDAP massives, énumération de comptes en rafale |
| Kerberoasting | Extraire des tickets de service pour cracker les mots de passe hors ligne | Rubeus, Impacket GetUserSPNs | Demandes de tickets de service anormales, chiffrement faible (RC4) |
| DCSync | Simuler un DC pour répliquer les hachages (dont KRBTGT) | Mimikatz `lsadump::dcsync`, Impacket secretsdump | Requêtes de réplication AD depuis un compte non-DC |
| Mouvements latéraux | Se déplacer d'une machine à l'autre avec des identifiants volés | PsExec, WMI, Pass-the-Hash | Connexions distantes, création de services à distance, NTLM suspect |
| Persistence | Maintenir l'accès après compromission | Golden Ticket, tâches planifiées, shadow admin | Tickets Kerberos anormalement longs, création de tâches/services au démarrage |

## 2. Sources d'événements à collecter

- **Journaux de sécurité Windows** : 4662 (accès objet AD), 4769 (ticket de service
  Kerberos), 4624/4625 (connexions), 4720/4728/4732 (création de compte, ajout à un
  groupe), 4698 (création de tâche planifiée), 7045/4697 (installation de service).
- **Sysmon** : EID 1 (création de processus), 3 (connexions réseau), 8 (injection de
  thread distante), 11 (création de fichier).
- **Journaux du contrôleur de domaine** : politique d'audit avancée activée sur les accès
  aux objets AD sensibles (cf. RUNBOOK §6.3 `auditpol`).

## 3. Règles Wazuh et niveaux d'alerte

Les règles concrètes sont versionnées dans [`../wazuh/rules/local_rules.xml`](../wazuh/rules/local_rules.xml)
(IDs custom au-dessus de 100000 pour éviter tout conflit avec les règles stock).

> **Note d'implémentation importante — casse des champs.** Wazuh décode les événements
> eventchannel en **mettant la première lettre des champs `eventdata` en minuscule**. Le
> champ Windows `TicketEncryptionType` devient donc `win.eventdata.ticketEncryptionType`,
> `SubjectUserName` devient `win.eventdata.subjectUserName`, etc. (le champ système reste
> `win.system.eventID`). Les règles du dépôt utilisent cette casse « minuscule initiale »
> pour matcher réellement — écrire `TicketEncryptionType` avec une majuscule ne déclenche
> pas la règle. C'est une cause classique de règle « qui ne remonte jamais ».

Niveaux d'alerte retenus :

| Niveau | Type d'événement |
|--------|------------------|
| 3-5 | Reconnaissance légère, énumération isolée |
| 8-10 | Comportement anormal répété (plusieurs tickets RC4 rapprochés, logons NTLM réseau suspects) |
| 12 | Kerberoasting probable |
| 14-15 | DCSync, modification d'ACL donnant des droits de réplication, chaînes corrélées |

## 4. Corrélation (la vraie valeur SOC)

Une alerte isolée est peu parlante ; une chaîne d'événements reliés l'est beaucoup plus.
Les règles composites du dépôt (100200+) matérialisent ces enchaînements par fenêtre de
temps :

- **Reconnaissance → Kerberoasting** : plusieurs requêtes LDAP (Sysmon EID 3 vers 389)
  suivies dans les minutes suivantes de plusieurs 4769 RC4 sur des comptes de service
  différents → règle 100200.
- **Kerberoasting → mouvement latéral** : alerte Kerberoasting suivie d'une connexion
  distante ou d'une authentification NTLM sur une autre machine → règle 100201.
- **DCSync → persistence** : alerte DCSync suivie d'une création de compte ou d'un ajout à
  un groupe privilégié (4720 / 4728) dans la même fenêtre → règle 100202.

## 5. Recommandations de durcissement

| Scénario | Contre-mesure concrète |
|----------|------------------------|
| DCSync | Restreindre les droits de réplication (`DS-Replication-Get-Changes*`) aux seuls comptes DC ; auditer les ACL du domaine |
| Kerberoasting | Mots de passe forts + rotation régulière sur les comptes de service ; privilégier gMSA ; désactiver RC4 au profit d'AES |
| Mouvements latéraux | Désactiver NTLM quand c'est possible ; LAPS pour les comptes admin locaux ; segmenter le réseau |
| Persistence | Alerte immédiate sur les ajouts à des groupes privilégiés ; surveiller création de tâches/services ; rotation KRBTGT (x2) |
| Reconnaissance | Surveiller le volume de requêtes LDAP ; honeytokens / comptes leurres |

## 6. Exploitation pédagogique

- **Dashboard** : une vue Wazuh dédiée avec un panneau par technique (DCSync,
  Kerberoasting, mouvements latéraux, persistence), un compteur d'alertes par niveau, un
  graphique temporel des alertes AD sur 24 h.
- **Captures** : pour chaque scénario, le **triptyque** — (1) la commande d'attaque
  exécutée, (2) le log brut reçu dans Wazuh, (3) l'alerte finale dans le dashboard. C'est
  ce qui rend le runbook crédible et vérifiable.
- **Timeline** : une frise reliant chaque étape de l'attaque simulée à l'alerte
  correspondante, avec horodatage exact, pour visualiser le **délai de détection**
  (indicateur clé SOC).

## 7. Mapping MITRE ATT&CK

| Scénario | Technique MITRE | ID |
|----------|-----------------|----|
| Reconnaissance AD | Account Discovery / Domain Trust Discovery | T1087 / T1482 |
| Kerberoasting | Steal or Forge Kerberos Tickets: Kerberoasting | T1558.003 |
| DCSync | OS Credential Dumping: DCSync | T1003.006 |
| Mouvements latéraux (Pass-the-Hash) | Use Alternate Authentication Material | T1550.002 |
| Persistence (Golden Ticket) | Steal or Forge Kerberos Tickets: Golden Ticket | T1558.001 |

## 8. Livrables

| Livrable | Contenu |
|----------|---------|
| Schéma d'architecture | VM Windows + Sysmon, DC, serveur Wazuh, flux réseau (`docs/02-architecture.md`) |
| Règles Wazuh | `local_rules.xml` : DCSync, Kerberoasting, mouvements latéraux, persistence, corrélation (IDs > 100000) |
| Règles Sysmon | Config XML ciblant EID 1, 3, 8, 11 (`sysmon/sysmonconfig.xml`) |
| Scénarios d'attaque | Ce document + RUNBOOK §7 : commande, résultat attendu, capture |
| Dashboard | Export JSON ou captures commentées (`screenshots/`) |
| Article GitHub/LinkedIn | Synthèse pédagogique (`docs/05-publication.md`) |

## 9. Statut de validation réelle et findings

Résultats de la campagne de validation (détail : RUNBOOK §5.4/§5.5/§7, `docs/07-timeline.md`).

| Scénario | Détection réelle | Statut |
|----------|------------------|--------|
| Reconnaissance AD | règle custom `100120` | ✅ validé |
| Kerberoasting | règle custom `100130` (RC4 `0x17` sur `svc_sql`) | ✅ validé |
| AS-REP Roasting | règle custom `100131` (`4768` `preAuthType=0`) | ✅ validé — pas d'équivalent natif (§7.8) |
| DCSync | règle custom `100140` (compte `test-dcsync`, GUID réplication) | ✅ validé |
| Ajout à Domain Admins | règle **native** `60159` (par SID `…-512`) | ✅ via native |
| Persistence tâche planifiée | règle custom `100170` (audit 4698 activé) | ✅ validé |
| Persistence clé Run | règle custom `100171` via `if_sid 92300` | ✅ validé — réhausse la native `92300` (niveau 0) |
| **Corrélation DCSync→persistence** | règle custom `100202`, niveau 15 | ✅ **pièce maîtresse** |
| **Corrélation recon→Kerberoasting** | règle custom `100200`, niveau 14 | ✅ validé |
| **Corrélation Kerberoasting→mouvement latéral** | règle custom `100201`, niveau 14 | ✅ validé (finding `if_matched_sid`, §8.2) |
| Mouvements latéraux (logon NTLM, candidat PtH) | règle custom `100160` (logon NTLM par IP) | ✅ validé comme logon NTLM réseau (test `net use` + mot de passe, pas un hash) — candidat PtH ; PsExec→DC bloqué, contourné ; fix champ `targetUserName` (§7.4) |
| Mouvements latéraux (service PsExec) | règle custom `100161` via `if_sid 61138` | ✅ validé — `7045` canal System, réhausse la native `61138` filtrée sur services PsExec (§7.4) |
| Bruteforce / password spraying | règle **native** `60204` (Multiple Windows Logon Failures) | ✅ validé — T1110 couvert par le natif (§7.8) |
| Effacement journal Security | règle custom `100180` via `if_sid 63103` | ✅ validé — réhausse la native `63103` (niveau 5→12), T1070.001 (§7.8) |
| Golden Ticket | **pas de règle** (indétectable à la forge) | 📘 documenté — détecté via le précurseur DCSync `100140` + rotation krbtgt (§7.8) |
| Accès LSASS | règle custom `100110` (masque `0x1FFFFF`) | ✅ validé — défense en profondeur levée + config Sysmon ProcessAccess lsass (§5.5) |

**Trois findings à valoriser :**
1. **Custom vs natif** — le ruleset natif Wazuh couvre déjà l'endpoint générique (PowerShell,
   dépôt suspect) et certaines modifs AD (`60159`). Le custom n'apporte de valeur unique que sur
   l'AD sans équivalent (Kerberoasting, DCSync) et la **corrélation**. Matcher les groupes par
   **SID/RID**, pas par nom localisé (la custom `100150` échouait sur « Admins du domaine »).
   Cas limite — la clé Run (`100171`) : la native `92300` existe mais en **niveau 0** ; entre
   règles-sœurs d'un même `if_group`, Wazuh préfère la 1re chargée (la native) et éteint l'alerte.
   La solution idiomatique est de **réhausser** la native via `if_sid 92300`, pas de la
   concurrencer — troisième posture face au natif (doublonner / écrire du neuf / réhausser).
2. **Défense en profondeur LSASS** — le dump est bloqué par 3 couches (Defender, Tamper
   Protection, RunAsPPL) *avant* le SIEM. L'attaque échoue par design sur un poste durci.
3. **Valeur SOC = la chaîne** — `100202` corrèle DCSync + persistence en un seul incident haute
   sévérité (double MITRE T1003.006 + T1098) au lieu de deux alertes isolées.

> **Nettoyage post-DCSync obligatoire** : le test `100140` a réellement extrait les secrets de
> `krbtgt`. En fin de lab, faire tourner **deux fois** le mot de passe `krbtgt`
> (`Reset-KrbtgtKeyInteractive.ps1`) — cf. RUNBOOK §7.3 et §16.
