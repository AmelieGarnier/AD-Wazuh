# Dashboard Wazuh — AD Detection Lab (vue SOC)

Export prêt à importer (`ad-detection-lab.ndjson`) : une vue SOC des détections Active Directory du
lab. Le dashboard est filtré globalement sur
`rule.groups:adlab or rule.id:(92057 or 92213 or 60159 or 60204)`, c'est-à-dire les règles custom
du lab (groupe `adlab`, `../wazuh/rules/local_rules.xml`) et les natives Wazuh qui couvrent certaines
techniques (PowerShell `92057`, dépôt d'exécutable `92213`, Domain Admins `60159`, bruteforce `60204`).
Plage par défaut : 7 derniers jours.

| Zone | Panneau | Type | Contenu |
|---|---|---|---|
| En-tête | Bandeau | Markdown | Périmètre, barème de sévérité, règles qui arment la réponse |
| Indicateurs | 6 tuiles pleines | TSVB (metric) | Alertes · Critiques (15) · Haute sévérité (12-14) · Chaînes corrélées · Techniques MITRE distinctes · Agents ; les tuiles Critiques, Haute et Chaînes restent ardoise à 0 et se colorent (rouge, orange, violet) dès qu'une alerte apparaît |
| Tendance | Chronologie par sévérité | Aires empilées | Alertes dans le temps, par tranche de sévérité |
| | Répartition par sévérité | Donut | Faible 0-6 · Moyenne 7-11 · Haute 12-14 · Critique 15 |
| MITRE | Tactiques × agents | Carte de chaleur | Quelle tactique, sur quel agent, avec quelle intensité |
| | Techniques observées | Nuage de mots | Techniques MITRE, taille proportionnelle au nombre d'alertes |
| Détections | Règles les plus déclenchées | Table | Règle, description, niveau, nombre |
| | Techniques MITRE ATT&CK | Table | Identifiant, nom de la technique, nombre |
| Journal | Dernières alertes de sévérité haute | Recherche enregistrée | Agent, règle, niveau, description, MITRE, triés du plus récent |

Couleurs de sévérité fixes : vert (faible), jaune (moyenne), orange (haute), rouge (critique).

**Rendu « mur de SOC »** : activer le thème sombre de Wazuh (☰ → Dashboards Management →
Advanced settings → `theme:darkMode` → activé, puis recharger la page). Les tuiles et la carte de
chaleur sont conçues pour ressortir sur fond sombre comme sur fond clair.

## Import

1. Dashboard Wazuh → menu ☰ → **Dashboards Management** → **Saved Objects**.
2. **Import** → `ad-detection-lab.ndjson` → cocher **Check for existing objects** puis
   **Automatically overwrite conflicts** → **Import**.
3. Si une référence d'index est demandée, choisir **`wazuh-alerts-*`**.
4. Ouvrir **Dashboard → « AD Detection Lab - Vue SOC »**.

Ciblé pour **Wazuh 4.9 / OpenSearch Dashboards** (lignée Kibana 7.10). Champ temps : `timestamp`.
Les objets des versions précédentes qui ne sont plus utilisés peuvent être supprimés dans Saved
Objects : `AD Detection Lab - Alertes par niveau`, `AD Detection Lab - Alertes par regle`,
`AD Lab - KPI …` (4 objets), `AD Lab - Tactiques MITRE ATT&CK`, `AD Lab - Alertes par agent`.

## Vérification

- Déclencher une règle (ex. une requête LDAP pour `100120`) et rafraîchir : indicateurs et
  chronologie bougent.
- Jouer un DCSync (`100140`, niveau 15) : la tuile « Critiques » passe au rouge, l'alerte apparaît
  en tête du journal et la tranche « Critique » dans la chronologie.

## Ajustements courants

- **Un panneau reste vide** : vérifier la plage de temps et que le groupe `adlab` correspond bien
  à l'attribut `name` des `<group>` de `local_rules.xml`.
- **Tranches de sévérité** : la chronologie et le donut utilisent une agrégation *Filters*
  (une requête KQL par tranche : `rule.level < 7`, `7-11`, `12-14`, `>= 15`). L'agrégation *Range*
  avec libellés n'est pas acceptée par toutes les versions (panneau en erreur).
