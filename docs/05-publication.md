# Publication — recruteur, pitch, LinkedIn / GitHub

> 📄 **L'article complet, prêt à publier, est dans [`08-article.md`](08-article.md)** :
> *« J'ai écrit 15 règles de détection AD. La moitié étaient inutiles — et c'est le meilleur
> enseignement du projet. »* Ce fichier-ci reste le **matériau** (pitch, mots-clés, findings bruts).

## Ce qu'un recruteur verra

### Compétences démontrées
- Detection engineering : écriture de règles SIEM custom, mapping MITRE ATT&CK.
- Instrumentation endpoint : Sysmon, Windows Event Logs, politique d'audit avancée.
- Sécurité Active Directory : détection Kerberoasting, DCSync, reconnaissance BloodHound.
- Exploitation Wazuh : ingestion eventchannel, décodeurs, dashboard, troubleshooting.
- Rigueur opérationnelle : runbook exécutable, snapshots/reset, incidents documentés.
- Continuité DevOps/SecOps : réutilisation d'un socle (Wazuh, logique IaC/DR) sur un
  nouveau périmètre.

### Mots‑clés CV / LinkedIn
`Wazuh` · `Sysmon` · `Active Directory` · `Detection Engineering` · `SIEM` · `Blue Team` ·
`MITRE ATT&CK` · `Windows Event Logs` · `Kerberoasting` · `DCSync` · `SOC` · `Threat
Detection` · `Runbook` · `Home Lab`

### Pitch entretien

**3 lignes.** J'ai monté un lab de détection Windows/Active Directory avec Sysmon et Wazuh.
J'y écris des règles custom mappées ATT&CK et je valide la détection d'attaques AD réelles
(Kerberoasting, DCSync) en environnement isolé. C'est la suite logique de mes projets Wazuh
et de mon expérience DR : je réutilise mon socle SIEM et j'ajoute la couche endpoint/identité.

**5 lignes.** Après avoir publié un guide Wazuh single‑node, une stack SOC complète
(Wazuh + Suricata + TheHive + Cortex + Shuffle) et une supervision Zabbix, il me manquait la
détection Windows et Active Directory — le cœur des environnements d'entreprise. J'ai donc
construit un AD Detection Lab : postes Windows instrumentés avec Sysmon, centralisation dans
Wazuh, règles de détection custom, puis un contrôleur de domaine pour jouer et détecter
Kerberoasting, DCSync et la reconnaissance BloodHound, dans un cadre isolé et éthique.
Tout est documenté sous forme de runbook exécutable, dans le même esprit que mes runbooks
de disaster recovery chez Themis.

**30 secondes (oral).** « J'ai un lab où des postes Windows sous Sysmon remontent leurs
logs dans Wazuh. J'écris mes propres règles de détection, je les mappe sur MITRE ATT&CK, et
je prouve qu'elles attrapent des attaques Active Directory comme le Kerberoasting ou le
DCSync. C'est du blue team concret : je pars de mon socle Wazuh déjà en place et j'ajoute la
détection endpoint et identité, la partie la plus demandée en SOC. »

## Version publication

### Résumé GitHub (description du repo)
> Lab de detection engineering défensif : Windows + Sysmon + Wazuh + Active Directory.
> Règles custom mappées ATT&CK, détection Kerberoasting/DCSync/BloodHound, runbook
> exécutable. Suite de mes projets Wazuh et de mon expérience DR.

### Description LinkedIn (section Projet)
> **AD Detection Lab — Windows • Sysmon • Wazuh • Active Directory**
> Lab blue team où j'instrumente des postes Windows avec Sysmon, centralise dans Wazuh et
> écris des règles de détection custom (MITRE ATT&CK). En V2, un Active Directory permet de
> détecter Kerberoasting, DCSync et la reconnaissance BloodHound en environnement isolé.
> Prolonge mes publications Wazuh (single‑node, stack SOC, supervision Zabbix) et la logique
> de runbook de mon stage DR chez Themis. Runbook complet et configs sur GitHub.

### Accroche de post
> On m'a souvent demandé « ok Wazuh, mais tu détectes quoi sur du Windows réel ? ».
> Alors j'ai monté un lab Sysmon + Wazuh + Active Directory et j'ai écrit les règles.
> Voilà comment j'attrape un Kerberoasting de bout en bout 👇

### Bio portfolio (1 ligne)
> Blue team / detection engineering — Wazuh, Sysmon, Active Directory, SOC. De la
> supervision DR (Themis) à la détection endpoint & identité.

### 5 idées de posts
1. **« De Wazuh single‑node à l'AD Detection Lab »** — pourquoi j'ai construit la suite de
   mes projets Wazuh, et ce que Sysmon change concrètement.
2. **« Sysmon en 15 minutes »** — installation, config SwiftOnSecurity, les 6 Event IDs qui
   comptent, capture des premiers logs.
3. **« Détecter un Kerberoasting avec Wazuh »** — l'event 4769 RC4, la règle custom, l'alerte.
4. **« DCSync vu depuis le SIEM »** — le 4662 et les GUID de réplication, comment le repérer.
5. **« Mon runbook de lab »** — comment je documente un projet SOC comme un runbook DR :
   commandes + preuves + incidents traités comme des étapes normales.

## Findings techniques — le vrai matériau (validé en conditions réelles)

Ces findings viennent de la phase de validation réelle du lab (cf. RUNBOOK §5.4, §5.5, §7). Ils
sont plus crédibles qu'un lab « qui marche du premier coup » : ils montrent un raisonnement de
detection engineer, pas juste une capture d'écran.

### Finding 1 — Règle custom vs ruleset natif : ne pas réinventer ce qui existe
Sur ce lab, mes règles custom **endpoint** (`100100` PowerShell encodé, `100150` ajout Domain
Admins) **ne se déclenchent pas sous leur ID** : une **règle native de Wazuh** couvre déjà la
même technique et « gagne » l'alerte (`92057`, `92213`, `60159`). À l'inverse, mes règles
**AD-spécifiques** (`100120` recon, `100130` Kerberoasting, `100140` DCSync, `100202`
corrélation) se déclenchent bien — parce qu'il **n'existe pas** de native équivalente.
**Leçon** : la valeur d'une règle custom est là où le natif est absent (AD, corrélation de
chaînes), pas dans le doublon. Bonus : la native `60159` matche par **SID/RID** (langue-
indépendant), là où ma custom échouait sur un nom de groupe **localisé en français**
(« Admins du domaine » ≠ « Domain Admins »). → *matcher par RID, pas par nom.*

Le cas le plus instructif est la **clé Run (`100171`)** : la native `92300` existe, matche la
technique… mais est en **niveau 0 (silencieuse)** — Wazuh la préfère à ma custom et **éteint
l'alerte**. La bonne réponse n'est pas de la concurrencer mais de la **réhausser** :
`if_sid 92300` fait firer ma règle *par-dessus* la native et remonte le niveau à 8. C'est la
troisième posture face au natif : **doublonner** (inutile), **écrire du neuf** (AD), ou
**réhausser une native trop discrète** (clé Run).
**Angle post** : « J'ai écrit 15 règles custom. La moitié étaient inutiles — et la plus utile ne
faisait que *réhausser* une règle native que Wazuh gardait silencieuse. »

### Finding 2 — Défense en profondeur sur LSASS : l'attaque échoue avant le SIEM
Tenter un dump LSASS (`procdump`) sur un poste à jour se heurte à **trois** couches
défensives, révélées une par une : (1) **Defender** bloque l'accès mémoire, (2) **Tamper
Protection** empêche de désactiver Defender par script, (3) **LSASS en processus protégé
(RunAsPPL/PPL)** refuse l'accès même à un admin. **Leçon** : sur un endpoint durci, le
credential dumping classique ne passe pas — le SIEM voit *les tentatives*, pas le vol réussi.
C'est un argument défensif fort (défense en profondeur concrète), pas un échec de lab.
**Angle post** : « J'ai essayé de voler des identifiants dans mon lab. Windows m'a arrêté 3 fois. »

### Finding 3 — La valeur SOC est dans la chaîne (corrélation `100202`)
Un DCSync suivi d'une persistence dans une fenêtre de 10 minutes déclenche une **alerte
composite** niveau 15 (double MITRE T1003.006 + T1098) — un seul incident au lieu de deux
alertes isolées. C'est la démonstration concrète de « la chaîne, pas l'alerte isolée ».
**Angle post** : « Une alerte, c'est du bruit. Une chaîne d'alertes corrélées, c'est un incident. »

### Finding 4 — « Documenté » ≠ « déployé » : le vrai travail d'un runbook
Chaque brique du dépôt (règles, Sysmon, SACL, canal agent, audit 4698) a dû être **réellement
déployée et vérifiée** sur les VM — le dépôt décrit l'état *prévu*, pas l'état *en place*.
Une dizaine d'incidents en cascade (IP non migrée, SACL absente, règles jamais copiées, bug
`frequency`, Filebeat, DNS IPv6, fuseau, agent mal nommé…) documentés comme des étapes
normales. **Angle post** : « Mon lab ne marchait pas. Voici les 10 raisons — et pourquoi c'est
le vrai livrable. »
