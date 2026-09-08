# Règles Sigma — couche de détection portable

Ce dossier fournit les détections **atomiques** du lab au format **[Sigma](https://sigmahq.io/)**,
le standard générique et portable de règles de détection (convertible vers Splunk, Elastic,
Wazuh, Sentinel… via [pySigma](https://github.com/SigmaHQ/pySigma)).

## Pourquoi une couche Sigma *en plus* du natif Wazuh — stratégie hybride

Ce lab démontre les **deux** approches, et surtout **quand utiliser laquelle** :

- **Sigma pour l'atomique portable.** Une détection « un événement → des champs » (Kerberoasting,
  AS-REP, DCSync, LSASS, clé Run, effacement de journal) s'exprime proprement en Sigma et se
  déploie sur n'importe quel SIEM. C'est réutilisable et reconnu (SigmaHQ).
- **Wazuh natif pour la corrélation et le tuning moteur.** Ce que Sigma **n'exprime pas** (ou mal) :
  - la **corrélation de chaînes** (`100200`/`100201`/`100202` : `if_matched_sid` + `timeframe` +
    escalade de sévérité) — le backend Wazuh de pySigma ne traduit pas ces enchaînements ;
  - l'**interaction avec le ruleset natif** (`if_sid` pour *réhausser* une native trop discrète :
    clé Run `92300` niveau 0, log-clear `63103` niveau 5) ;
  - les **spécificités du décodeur Wazuh** (casse des champs eventchannel, `targetUserName` vs
    `subjectUserName`, canal System vs Security) — invisibles au niveau Sigma.

> **Leçon detection engineering :** Sigma standardise l'atomique ; le moteur natif porte la
> corrélation et le tuning. Tout écrire en Sigma sacrifierait la pièce maîtresse (les 3 chaînes).

## Correspondance Sigma ↔ Wazuh

| Fichier Sigma | Règle Wazuh | Technique ATT&CK | Portable |
|---------------|-------------|------------------|----------|
| `win_ad_kerberoasting.yml` | `100130` | T1558.003 | ✅ |
| `win_ad_asrep_roasting.yml` | `100131` | T1558.004 | ✅ |
| `win_ad_dcsync.yml` | `100140` | T1003.006 | ✅ |
| `win_ad_lsass_access.yml` | `100110` | T1003.001 | ✅ |
| `win_ad_registry_run_key.yml` | `100171` | T1547.001 | ✅ |
| `win_ad_security_log_cleared.yml` | `100180` | T1070.001 | ✅ |
| — (corrélations) | `100200/201/202` | multi | ❌ reste natif |

## Conversion Sigma → Wazuh XML — et son enseignement clé

**Fait vérifié : il n'existe pas de backend pySigma officiel pour Wazuh** (le paquet
`pysigma-backend-wazuh` n'est pas sur PyPI). pySigma cible les langages de requête (Splunk,
Elastic/Lucene…), pas la génération de règles Wazuh XML. On fournit donc un convertisseur léger
maison, [`sigma_to_wazuh.py`](sigma_to_wazuh.py), pour les règles atomiques :

```bash
python3 sigma_to_wazuh.py win_ad_*.yml > wazuh-generated-rules.xml
```

Sa sortie est versionnée dans [`wazuh-generated-rules.xml`](wazuh-generated-rules.xml).

> **⭐ Le finding le plus instructif de tout le projet.** Les règles **auto-générées** sont
> syntaxiquement correctes… mais **deux d'entre elles ne se déclencheraient jamais** en production :
> - `100304` (clé Run) est généré en `if_group sysmon_event_13` — or c'est **exactement** la
>   branche que la native `92300` (niveau 0) « gagne » et éteint (§7.5). La version validée à la
>   main utilise `if_sid 92300` pour **réhausser** la native.
> - `100305` (effacement de journal) est généré en `if_sid 60103` — mais la native `63103`
>   supersède (§7.8). La version validée utilise `if_sid 63103`.
>
> **Conclusion :** une conversion Sigma→Wazuh automatique ne suffit pas. Sigma exprime *quoi*
> détecter (les champs), mais pas *comment* le moteur Wazuh résout l'arbre de règles (supersession,
> canal, réhausse). Le **tuning humain qui connaît le moteur** reste indispensable — c'est
> précisément la valeur d'un detection engineer, illustrée ici de bout en bout.

## Conversion vers un backend de requête (exemple Lucene / Wazuh indexer)

```bash
# Installer pySigma + le backend/pipeline Wazuh
pip install sigma-cli pysigma-backend-elasticsearch pysigma-pipeline-windows
# (un pipeline/back-end Wazuh communautaire peut être utilisé selon la version)

# Convertir une règle
sigma convert -t <backend> -p <pipeline_windows> sigma/win_ad_kerberoasting.yml

# Convertir tout le dossier
sigma convert -t <backend> -p <pipeline_windows> sigma/
```

Les règles ciblent les journaux **Windows Security** (`service: security`) et **Sysmon**
(`category: process_access`, `category: registry_set`). Adapter le *pipeline* à la source réelle
(champs `EventID`, `TicketEncryptionType`, `PreAuthType`, `TargetObject`, `GrantedAccess`…).

## Preuve de conversion

La conversion pySigma a été **réellement exécutée** : voir [`converted-queries.md`](converted-queries.md)
pour la sortie Lucene des 6 règles, la nuance de mapping de champs (`EventID` générique vs schéma
Wazuh `data.win.*`), et les requêtes **prêtes à coller dans Wazuh Discover** pour du threat hunting.

## Statut

Règles en `status: experimental` : validées **conceptuellement** contre les événements réels du
lab (mêmes champs que les règles Wazuh correspondantes, elles-mêmes validées en live — cf.
RUNBOOK §7). La conversion vers un backend de production reste à éprouver selon l'environnement
cible.
