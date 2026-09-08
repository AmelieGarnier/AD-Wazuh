# Conversion Sigma → requêtes (preuve de portabilité)

Sortie réelle de `pySigma` (backend Elasticsearch/Lucene, pipeline `windows`) appliqué aux règles
de ce dossier. Démontre qu'une règle Sigma atomique se **déploie sur un autre moteur** sans la
réécrire — c'est tout l'intérêt du format.

## 1. Sortie brute pySigma (backend Lucene, pipeline windows générique)

```text
win_ad_kerberoasting.yml
  Channel:Security AND ((EventID:4769 AND TicketEncryptionType:0x17) AND (NOT ServiceName:*$))

win_ad_asrep_roasting.yml
  Channel:Security AND (EventID:4768 AND PreAuthType:0)

win_ad_dcsync.yml
  Channel:Security AND ((EventID:4662 AND (Properties:(*1131f6aa-9c07-11d1-f79f-00c04fc2dcd2*
  OR *1131f6ad-9c07-11d1-f79f-00c04fc2dcd2* OR *19195a5b-6da0-11d0-afd3-00c04fd930c9*)))
  AND (NOT SubjectUserName:*$))

win_ad_lsass_access.yml
  TargetImage:*\lsass.exe AND (GrantedAccess:(0x1010 OR 0x1410 OR 0x1438 OR 0x143a OR 0x1fffff))

win_ad_registry_run_key.yml
  TargetObject:(*\CurrentVersion\Run* OR *\CurrentVersion\RunOnce*)

win_ad_security_log_cleared.yml
  Channel:Security AND EventID:1102
```

## 2. Nuance importante — le mapping des champs (finding detection engineering)

Le pipeline `windows` générique produit des champs **`EventID`**, **`Channel`**, `PreAuthType`…
Or le **Wazuh indexer** stocke ces champs sous son propre schéma **`data.win.system.*`** /
**`data.win.eventdata.*`** (avec la 1re lettre des `eventdata` en minuscule — le même piège que
côté règles Wazuh, cf. RUNBOOK §5.4). Une requête convertie ne tourne donc pas *telle quelle* dans
le Wazuh indexer : **il faut un pipeline de mapping adapté à la cible**. C'est la leçon clé de
Sigma : *le format est portable, mais chaque SIEM exige son pipeline de champs.*

## 3. Requêtes prêtes à coller dans Wazuh Discover (schéma `data.win.*`)

Version ré-alignée sur le schéma réel du Wazuh indexer — à coller dans **Discover** (KQL) pour
faire du threat hunting rétroactif sur les alertes déjà ingérées :

```text
Kerberoasting (T1558.003) :
  data.win.system.eventID:4769 and data.win.eventdata.ticketEncryptionType:"0x17"
  and not data.win.eventdata.serviceName:*\$

AS-REP Roasting (T1558.004) :
  data.win.system.eventID:4768 and data.win.eventdata.preAuthType:"0"

DCSync (T1003.006) :
  data.win.system.eventID:4662
  and data.win.eventdata.properties:(*1131f6aa* or *1131f6ad*)
  and not data.win.eventdata.subjectUserName:*\$

Accès LSASS (T1003.001) :
  data.win.eventdata.targetImage:*lsass.exe
  and data.win.eventdata.grantedAccess:(0x1010 or 0x1410 or 0x1438 or 0x143a or 0x1fffff)

Clé Run (T1547.001) :
  data.win.eventdata.targetObject:(*CurrentVersion\\Run* or *CurrentVersion\\RunOnce*)

Effacement journal Security (T1070.001) :
  data.win.system.eventID:1102
```

## Reproduire la conversion

```bash
pip install pysigma pysigma-backend-elasticsearch pysigma-pipeline-windows
python3 - <<'PY'
from sigma.collection import SigmaCollection
from sigma.backends.elasticsearch import LuceneBackend
from sigma.pipelines.windows import windows_logsource_pipeline
backend = LuceneBackend(windows_logsource_pipeline())
col = SigmaCollection.load_ruleset(["sigma/win_ad_kerberoasting.yml"])
print(backend.convert(col)[0])
PY
```
