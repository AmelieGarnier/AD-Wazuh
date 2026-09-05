# Timeline de détection — mesure du délai de détection

Gabarit à remplir pendant les tests. Objectif : relier chaque étape d'attaque simulée à
l'alerte Wazuh correspondante et mesurer le **délai de détection** (temps écoulé entre
l'action et l'alerte), un indicateur clé en SOC. On note l'horodatage exact côté attaque
(commande) et côté détection (alerte dans le dashboard), puis on calcule l'écart.

Méthode : pour chaque ligne, capturer le **triptyque** (commande exécutée / log brut reçu /
alerte affichée) et reporter les horodatages. Travailler en UTC pour éviter les décalages
de fuseau entre les VM.

## Comment récupérer les horodatages

- Côté attaque (`WIN-CLIENT` / `SRV-AG`) : l'heure de la commande.
  ```powershell
  (Get-Date).ToUniversalTime().ToString("o")   # horodatage ISO 8601 UTC
  ```
- Côté détection : le champ `timestamp` de l'alerte dans le dashboard Wazuh (ou dans
  `/var/ossec/logs/alerts/alerts.json` sur le serveur).
  ```bash
  grep -m1 '"id":"100130"' /var/ossec/logs/alerts/alerts.json | python3 -c "import sys,json;print(json.load(sys.stdin)['timestamp'])"
  ```

## Frise chronologique — résultats réels

> **Note de lecture importante (cf. RUNBOOK §5.4).** Wazuh n'émet **qu'une alerte par
> événement**. Pour plusieurs techniques endpoint génériques, c'est une **règle native** qui
> « gagne » à la place de la règle custom prévue. La colonne « Règle déclenchée » indique l'ID
> **réellement** apparu dans `alerts.json`, pas l'ID « prévu » — c'est lui qu'on référence pour
> la preuve. Horodatages en heure du lab (Europe/Paris) ; convertir en UTC pour comparaison
> inter-VM.

| # | Scénario | Règle prévue | Règle **déclenchée** | T_action | T_alerte | Délai | Niveau | Statut |
|---|----------|--------------|----------------------|----------|----------|-------|--------|--------|
| 1 | PowerShell encodé | 100100 | **92057** (native) | 12/08 22:46:18 | 12/08 22:46:20 | ~2 s | 12 | ✅ (via native) |
| 2 | Accès LSASS | 100110 | **100110** (custom) | 27/08 22:54:08 | 27/08 22:54:06 | qques s | 13 | ✅ validé — a nécessité de lever la défense en profondeur (Tamper Protection GUI + temps réel + ASR + RunAsPPL=0) ET une config Sysmon qui capture `ProcessAccess` vers lsass (§5.5). Custom `100110` gagne ici (masque `0x1FFFFF`). |
| 3 | Reconnaissance AD | 100120 | **100120** | 02/08 00:10:5x | 02/08 00:10:58 | qques s | 6 | ✅ |
| 4 | Kerberoasting | 100130 | **100130** | 04/08 22:32:28 | 04/08 22:33:04 | ~36 s | 12 | ✅ |
| 5 | DCSync | 100140 | **100140** | 09/08 22:51:2x | 09/08 22:51:23 | qques s | 15 | ✅ (compte `test-dcsync`, faible privilège) |
| 6 | Ajout à Domain Admins | 100150 | **60159** (native) | 23/08 22:09:12 | 23/08 22:09:12 | <1 s | 12 | ✅ (via native ; custom en échec, noms FR vs SID, §5.4) |
| 7 | Mouvement latéral | 100160/161 | **100160** + **100161** (custom) | 01/09 22:23:5x / 03/09 21:33:44 | 01/09 22:23:56 / 03/09 21:33:44 | qques s | 8 / 10 | ✅ validé (les deux). `100160` : PsExec→DC bloqué (err 1385) contourné par NTLM **par IP** (logon type 3), fix champ `subjectUserName`→`targetUserName`. `100161` : `7045` arrive par le canal **System** (pas Security) → réhaussement de la native `61138` filtré sur les services type PsExec (`PSEXESVC`) ; §7.4. |
| 8 | Persistence — tâche planifiée | 100170 | **100170** / escaladé **100202** | 10/08 22:33:20 | 10/08 22:33:38 | ~18 s | 10 / 15 | ✅ (audit 4698 activé, §7.5) |
| 9 | Persistence — clé Run | 100171 | **100171** (custom, via `if_sid 92300`) | 01/09 22:02:40 | 01/09 22:02:41 | ~1 s | 8 | ✅ validé — cause réelle : la native `92300` (clé Run, T1547.001) est **niveau 0** (silencieuse) et « gagnait » la branche `sysmon_event_13`, éteignant l'alerte. Fix : chaîner `100171` sur `if_sid 92300` pour **réhausser** la native à niveau 8 (§7.5). Même finding que natif-vs-custom (§5.4). |
| 10 | **Corrélation DCSync→persist** | 100202 | **100202** | 10/08 22:2x–22:33 | 10/08 22:33:38 | fenêtre <10 min | 15 | ✅ **pièce maîtresse** |
| 10b | **Corrélation recon→Kerberoasting** | 100200 | **100200** | 03/09 21:49:45 | 03/09 21:49:50 | fenêtre <5 min | 14 | ✅ validé — a nécessité `svc_sql` RC4-capable (`msDS-SupportedEncryptionTypes=4`, sinon AES `0x12` et pas de `100130`, §7.2). Escalade composite : `100130` promu en `100200`. |
| 10c | **Corrélation Kerberoasting→latéral** | 100201 | **100201** | 03/09 22:23:14 | 03/09 22:28:00 | fenêtre <10 min | 14 | ✅ validé — finding : `if_matched_sid 100130` ne compte que le `100130` qui a émis SA propre alerte (un `100130` escaladé en `100200` n'est pas vu). Il faut un `100130` **standalone** (Kerberoasting sans recon avant) + `4769` frais (`klist purge`), §8.2. |
| 11 | Bruteforce / password spraying | — (natif) | **60204** (native) | 04/09 23:20:2x | 04/09 23:20:25 | qques s | 10 | ✅ validé — T1110 couvert par le natif « Multiple Windows Logon Failures » (8 échecs `4625` → `60204`). Pas de custom (redondant), §7.8. Prérequis : audit d'échec *Logon*. |
| 12 | AS-REP Roasting | 100131 | **100131** (custom) | 04/09 23:36:5x | 04/09 23:36:58 | qques s | 12 | ✅ validé — `4768` `preAuthType=0` (compte `svc_asrep` en `DONT_REQ_PREAUTH`). Pas d'équivalent natif → vraie règle custom neuve (T1558.004), §7.8. |
| 13 | Effacement journal Security | 100180 | **100180** (custom) | 05/09 16:03:00 | 05/09 16:03:00 | <1 s | 12 | ✅ validé — `1102` (`wevtutil cl Security`). La native `63103` détecte mais niveau 5 → réhaussée via `if_sid 63103` à niveau 12 (T1070.001, §7.8). 2ᵉ réhausse de native trop discrète. |
| 14 | Golden Ticket | — | — (aucune) | — | — | — | — | 📘 documenté (T1558.001) — **indétectable à la forge** (TGT forgé hors-ligne, pas de `4768`). Défense = précurseur DCSync `100140` (validé) + rotation krbtgt. Choix assumé : pas de règle fragile (§7.8). |

## Synthèse (à affiner avec plus de mesures)

- **Délais observés** : de <1 s (natives sur événement Security) à ~36 s (Kerberoasting). Les
  détections basées sur le journal `Security` remontent quasi immédiatement ; le léger délai
  Kerberoasting vient de l'ingestion + agrégation.
- **LSASS (`100110`)** : validé, mais seulement après avoir levé **trois couches défensives**
  (Defender + Tamper Protection + RunAsPPL) et corrigé la config Sysmon (`ProcessAccess` lsass).
  Le fait que l'attaque soit bloquée par design sur un poste durci est un **argument défensif**
  aussi fort que l'alerte — à valoriser tel quel (§5.5).
- **Mouvement latéral** : validé sur les **deux** règles après contournement. Le chemin PsExec→DC
  est bloqué (durcissement, err 1385 / RPC 1722), mais un accès NTLM **par IP** génère le `4624`
  type 3 (`100160`) et un service `PSEXESVC` local génère le `7045` (`100161`). Deux pièges levés :
  un piège de champ (`subjectUserName`→`targetUserName`) et un piège de canal (`7045` arrive par
  **System**, pas Security → réhausser la native System `61138`).
- **Chaîne corrélée `100202`** : validée de bout en bout — DCSync suivi d'une persistence dans
  la fenêtre de 10 min a bien produit une alerte composite niveau 15 (double MITRE T1003.006 +
  T1098). C'est la démonstration concrète de la valeur SOC « la chaîne, pas l'alerte isolée ».

Cette synthèse alimente directement l'article (`docs/05-publication.md`) : des délais chiffrés
**et** la démonstration que le durcissement neutralise certaines attaques avant le SIEM sont
deux arguments concrets et vérifiables pour un portfolio SOC.
