# J'ai écrit 15 règles de détection Active Directory. La moitié étaient inutiles — et c'est le meilleur enseignement du projet.

*Retour d'expérience sur la construction d'un lab de détection AD (Windows + Sysmon + Wazuh), validé attaque par attaque en conditions réelles.*

---

## TL;DR

J'ai monté un lab de détection Active Directory de bout en bout : postes Windows instrumentés
avec **Sysmon**, contrôleur de domaine, centralisation et corrélation dans **Wazuh**, et un jeu
de règles custom mappées **MITRE ATT&CK**. Puis j'ai rejoué les attaques AD classiques
(reconnaissance, Kerberoasting, AS-REP Roasting, DCSync, mouvement latéral, persistence,
effacement de journaux) et **validé chaque détection en live**.

Le vrai enseignement n'est pas « j'ai écrit des règles ». C'est que **la moitié de mes règles
custom ne servaient à rien** (le ruleset natif de Wazuh couvrait déjà la technique), et que
**la plupart des blocages n'étaient pas des règles fausses, mais des pièges d'environnement** :
la donnée arrivait bien dans le SIEM, mais la règle visait le mauvais champ, le mauvais canal, ou
se faisait « voler » son alerte par une règle native. Savoir diagnostiquer ça — et savoir *ce qui
n'est pas détectable du tout* — c'est ça, le métier de detection engineer.

---

## Le lab en une minute

- **`SRV-AG`** — Windows Server 2022, contrôleur de domaine `lab.local`, audit avancé activé.
- **`WIN-CLIENT`** — Windows 11 instrumenté Sysmon, joint au domaine.
- **`WAZUH`** — manager Wazuh 4.14, ingestion des canaux `Security`, `System` et
  `Microsoft-Windows-Sysmon/Operational`, règles custom (IDs `100xxx`) + corrélation.
- Réseau **Host-Only isolé** ; comptes jetables ; périmètre **strictement défensif**.

Chaque scénario suit le même **triptyque** : commande d'attaque → événement brut reçu → alerte
dans le dashboard, avec horodatage pour mesurer le délai de détection.

---

## Le vrai sujet : pourquoi une règle « correcte » ne détecte rien

C'est ici que le projet devient intéressant. Voici les **six pièges** qui, chacun, faisaient
qu'une règle syntaxiquement juste ne déclenchait aucune alerte — alors que l'événement source
arrivait bien dans Wazuh (vérifié à chaque fois dans les archives brutes `logall_json`).

### Piège 1 — Le mauvais champ (`subjectUserName` vs `targetUserName`)

Ma règle de mouvement latéral (logon réseau NTLM, event `4624`) filtrait sur `subjectUserName`.
Elle ne se déclenchait jamais. Raison : dans un `4624` de logon **réseau**, le compte « Objet »
demandeur vaut `S-1-0-0` / « - » — **`subjectUserName` est vide**. Le compte qui se connecte est
dans **`targetUserName`**. Un caractère de différence, zéro alerte.

> **Leçon.** Sur `4624`/`4625`, l'identité de l'acteur est toujours dans `targetUserName`.

### Piège 2 — Le mauvais canal (Security ≠ System)

Ma règle d'installation de service (`7045`, mouvement latéral PsExec) chaînait sur la base du
canal **Security**. Or l'event `7045` arrive par le canal **System**. La règle ne pouvait
structurellement jamais matcher — même si l'event était bien collecté.

> **Leçon.** `7045` = canal System. Vérifier le canal d'un event avant de choisir sa règle parent.

### Piège 3 — La supersession par une règle native

Wazuh **n'émet qu'une alerte par événement**. Quand plusieurs règles « sœurs » d'un même groupe
matchent, c'est la **première chargée** (donc la native) qui gagne la branche. Ma règle de
persistence par clé Run (`sysmon_event_13`) ne remontait jamais : la native `92300` détectait
déjà la clé Run… **en niveau 0 (silencieuse)**. Elle gagnait la branche et **éteignait l'alerte**.

### Piège 4 — L'escalade composite qui masque la règle de base

Ma corrélation Kerberoasting→mouvement latéral (`100201`) refusait de se déclencher. Cause : la
règle attend qu'un `100130` (Kerberoasting) figure dans l'historique. Mais mon `100130` avait été
**escaladé en `100200`** (une reconnaissance l'avait précédé), et `if_matched_sid` **ne compte pas
une règle promue dans un composite supérieur**. Il fallait un `100130` *standalone*.

### Piège 5 — La casse et l'échappement de l'eventchannel

Wazuh met en **minuscule la première lettre** des champs `eventdata` au décodage
(`TicketEncryptionType` → `ticketEncryptionType`). Et il **double les backslashes** des chemins.
Une règle écrite avec la majuscule initiale, ou un regex de chemin avec un seul `\`, ne matche
jamais. Invisible tant qu'on ne lit pas le log réellement décodé.

### Piège 6 — Les libellés localisés (le lab est en français)

Trois fois le même piège, à trois niveaux différents :
- La règle custom d'ajout à « Domain Admins » échouait : sur un AD **français**, le groupe
  s'appelle **« Admins du domaine »**. La native, elle, matche par **SID/RID** (`…-512`),
  indépendant de la langue.
- Le script de configuration de l'audit activait les sous-catégories par **nom anglais** —
  ignorées silencieusement sur un Windows FR. Solution : les activer par **GUID**.
- Le healthcheck lisait `auditpol` et cherchait « Succès » : or Windows FR affiche **« Réussite »**.
  Faux négatif.

> **Le fil rouge des six pièges : la donnée arrive, la règle vise mal.** Ce ne sont pas des bugs
> de Wazuh, ce sont des réalités d'ingénierie. Les diagnostiquer demande une méthode : activer
> l'archivage brut, retrouver l'event réel, le passer dans le moteur, comparer champ par champ.

---

## Les trois postures face au ruleset natif

Le finding le plus structurant du lab. Avant d'écrire une règle custom, il faut `grep` le ruleset
natif. Il en ressort **trois postures** — et la maturité, c'est de choisir la bonne :

1. **Doubler (inutile).** PowerShell encodé, dépôt d'exécutable suspect, bruteforce, ajout à un
   groupe privilégié : le natif couvre déjà (`92057`, `92213`, `60204`, `60159`). Une custom est
   redondante et perd même la branche face à la native. → *On ne l'écrit pas.*
2. **Écrire du neuf (vraie valeur).** Kerberoasting, AS-REP Roasting, DCSync, reconnaissance AD,
   corrélations : **pas d'équivalent natif**. C'est là que la custom apporte une détection unique.
3. **Réhausser une native trop discrète.** La clé Run (`92300`, niveau 0) et l'effacement de
   journal (`63103`, niveau 5) sont détectés nativement mais **sous-évalués**. On ne les concurrence
   pas, on **chaîne dessus** (`if_sid`) pour remonter le niveau à une valeur actionnable.

> « J'ai écrit 15 règles custom. La moitié étaient inutiles — et la plus utile ne faisait que
> *réhausser* une règle native que Wazuh gardait silencieuse. »

---

## La valeur SOC n'est pas dans l'alerte, elle est dans la chaîne

Une alerte isolée, c'est du bruit. Une **chaîne d'alertes corrélées**, c'est un incident. Le lab
implémente et **valide trois corrélations** par fenêtre glissante :

- **Reconnaissance → Kerberoasting** en < 5 min → niveau 14.
- **Kerberoasting → mouvement latéral** en < 10 min → niveau 14.
- **DCSync → persistence** en < 10 min → **niveau 15, double MITRE T1003.006 + T1098** : la pièce
  maîtresse. Deux techniques distinctes fusionnées en **un seul incident haute sévérité**.

---

## Savoir ce qui n'est PAS détectable (et le dire)

Un bon analyste sait où sont les limites. Deux exemples que je documente honnêtement plutôt que
de prétendre les résoudre :

### Le dump LSASS échoue *avant* le SIEM

Tenter un `procdump` sur LSASS se heurte à **trois couches** : Defender temps réel, Tamper
Protection (qui empêche de désactiver Defender par script), et **LSASS en processus protégé
(RunAsPPL)** qui refuse l'accès même à un admin. Sur un poste durci, le credential dumping
classique **ne passe pas** : le SIEM voit *les tentatives*, pas le vol. C'est un argument défensif,
pas un échec.

### Le Golden Ticket est (presque) indétectable à la forge — et c'est normal

Un Golden Ticket est un TGT **forgé hors-ligne** avec le hash krbtgt : **aucun contact avec le
KDC, donc aucun event de création**. Les signaux d'usage (TGS sans TGT préalable, downgrade RC4,
compte inexistant, durée de vie de 10 ans) sont tous imparfaits et générateurs de faux positifs.
**Je n'écris volontairement pas de règle temps réel** qui donnerait un faux sentiment de sécurité.
La vraie défense est **le précurseur** : on ne forge pas sans le hash krbtgt, or on **détecte le
DCSync** qui le fournit (règle validée, niveau 15), et on **fait tourner krbtgt deux fois**.

> Certaines techniques ne se détectent pas à l'acte, mais à leur **préparation**. Le dire est un
> livrable en soi.

---

## Un lab qui se redéploie : la reproductibilité comme livrable

Pendant la validation, plusieurs configs ont « dérivé » entre deux tests (config Sysmon écrasée,
compte de service repassé en AES, sous-catégorie d'audit désactivée). Un lab pro doit se
**redéployer sans re-débugger**. J'ai donc versionné des scripts **idempotents** :

- `setup-dc.ps1` — audit avancé **par GUID** (locale-indépendant), compte de service RC4-capable.
- `healthcheck-dc.ps1` — vérification lecture seule de l'état attendu.
- `validate-pipeline.ps1` — contrôle endpoint : Sysmon actif **avec config complète** (pas une
  config partielle de test), agent Wazuh, canaux Sysmon **et** System collectés.

---

## Résultats : la matrice de détection

| Tactique ATT&CK | Technique | Détection | Statut |
|---|---|---|---|
| Discovery | Reconnaissance AD (T1087) | custom `100120` | ✅ |
| Credential Access | Kerberoasting (T1558.003) | custom `100130` | ✅ |
| Credential Access | AS-REP Roasting (T1558.004) | custom `100131` | ✅ |
| Credential Access | DCSync (T1003.006) | custom `100140` | ✅ |
| Credential Access | LSASS dump (T1003.001) | custom `100110` | ✅ |
| Credential Access | Bruteforce (T1110) | natif `60204` | ✅ |
| Lateral Movement | Logon NTLM (candidat PtH) / PsExec (T1550.002 / T1021.002) | custom `100160` / `100161` | ✅ |
| Persistence | Tâche planifiée / clé Run (T1053.005 / T1547.001) | custom `100170` / `100171` | ✅ |
| Persistence | Golden Ticket (T1558.001) | via précurseur DCSync | 📘 documenté |
| Privilege Escalation | Ajout groupe privilégié (T1098) | natif `60159` | ✅ |
| Defense Evasion | Effacement journaux (T1070.001) | custom `100180` | ✅ |
| — | Corrélation de chaînes | `100200` / `100201` / `100202` | ✅ |

Tout est validé en live, avec preuves horodatées et incidents documentés.

---

## Ce que ce projet m'a appris

1. **Le ruleset natif d'abord.** La valeur d'un detection engineer n'est pas d'écrire *beaucoup*
   de règles, mais les *bonnes* — là où le natif est absent ou trop discret.
2. **La donnée arrive, la règle vise mal.** La plupart des « ça ne marche pas » sont des pièges de
   champ, de canal, de moteur ou de locale — pas des attaques non détectées. La méthode de
   diagnostic (archive brute → event réel → moteur → comparaison champ par champ) est le vrai skill.
3. **La chaîne, pas l'alerte.** La corrélation transforme du bruit en incidents.
4. **Connaître les limites.** Savoir qu'un Golden Ticket se défend par son précurseur, ou qu'un
   dump LSASS échoue par design sur un poste durci, vaut mieux qu'une règle qui ment.
5. **La reproductibilité est un livrable**, pas un détail — et les pièges de localisation (FR)
   se paient à chaque niveau : noms de groupes, sous-catégories d'audit, libellés `auditpol`.

Le dépôt (runbook exécutable, règles commentées, scripts, mapping MITRE, timeline) est structuré
pour être **rejouable** et **vérifiable** — dans le même esprit qu'un runbook de disaster recovery.

---

*Périmètre : lab isolé, comptes jetables, usage strictement défensif et pédagogique. Techniques
avancées hors périmètre et citées comme pistes : Silver Ticket, abus de délégation (RBCD), Shadow
Credentials, attaques ADCS (ESC1-8).*
