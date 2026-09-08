# Dashboard Wazuh — AD Detection Lab

Export prêt à importer (`ad-detection-lab.ndjson`) : une vue SOC dédiée aux détections AD
du lab. Cinq panneaux, tous filtrés globalement sur
`rule.groups:adlab or rule.id:(92057 or 92213 or 60159 or 60204)` — c'est-à-dire **toutes** les
détections du lab : les règles custom (groupe `adlab` porté par `../wazuh/rules/local_rules.xml`)
**et** les règles natives Wazuh qui « gagnent » sur certaines techniques (PowerShell `92057`,
dropper `92213`, Domain Admins `60159`, bruteforce `60204`) :

| Panneau | Type | Contenu |
|---------|------|---------|
| Total alertes AD | Metric | Compteur global des alertes du lab |
| Alertes AD dans le temps | Histogramme daté | Évolution sur 24 h (délai/rythme de détection) |
| Alertes par règle | Donut | Répartition par `rule.id` (100100 → 100202) |
| Alertes par niveau | Barres | Répartition par `rule.level` (3‑5 / 8‑10 / 12 / 14‑15) |
| Techniques MITRE ATT&CK | Table | Comptage par `rule.mitre.id` |

## Import

1. Dashboard Wazuh → menu ☰ → **Dashboards Management** → **Saved Objects**.
2. **Import** → sélectionner `ad-detection-lab.ndjson` → **Import**.
3. Si l'import demande de résoudre une référence d'index, choisir l'index pattern
   **`wazuh-alerts-*`** (celui par défaut de Wazuh). Les visualisations le référencent par
   son identifiant standard `wazuh-alerts-*`.
4. Ouvrir **Dashboard → « AD Detection Lab - Detection AD »**.

Ciblé pour **Wazuh 4.9 / OpenSearch Dashboards** (lignée Kibana 7.10). Le champ temps
utilisé est `timestamp`.

## Vérification

- Déclencher une règle (ex. RUNBOOK §5.1, PowerShell encodé) et rafraîchir : le compteur et
  l'histogramme bougent.
- Jouer un scénario AD (RUNBOOK §7) : la table MITRE fait apparaître la technique
  correspondante (T1558.003, T1003.006, …).

## Ajustements courants

- **Un panneau reste vide** : vérifier que le filtre `rule.groups:adlab` correspond bien au
  groupe de tes règles (attribut `name` du `<group>` dans `local_rules.xml`).
- **Terms sur `rule.level` en échec** : `rule.level` est numérique (long) dans Wazuh, l'agg
  `terms` fonctionne ; si besoin, basculer l'agg sur `rule.level` en histogramme d'intervalle.
- **Plage de temps** : le dashboard s'ouvre sur `now-24h → now` ; élargir si les tests sont
  plus anciens.

`[CAPTURE]` — `11-securityevents-volumetrie.png` : ce dashboard rempli après une session de
tests, à insérer en preuve de bout‑en‑bout (RUNBOOK §8).
