# Workflow Shuffle — `ad-correlation-reseau-endpoint`

Corrélation réseau ↔ endpoint (scan Suricata `100190` + logon NTLM `100160` depuis la même IP
en moins de 5 min → case TheHive + observable IP + Discord). Conception, paramètres et validation :
[`../soar-correlation-reseau-endpoint.md`](../soar-correlation-reseau-endpoint.md).

## Contenu attendu

| Fichier | Rôle |
|---|---|
| `sanitize-workflow.py` | Nettoie un export Shuffle avant publication |
| `ad-correlation-reseau-endpoint.json` | Export **nettoyé** du workflow (version validée du 16/12/2026 : 8 nœuds, branche à 5 conditions) |

## Exporter puis nettoyer (secrets jamais publiés)

1. Shuffle → **Workflows** → sur la carte du workflow, menu `⋮` ou icône de téléchargement →
   **Export** (fichier `.json` téléchargé ; selon la version, l’option est aussi dans l’éditeur).
2. Nettoyer **avant** de partager ou commiter le fichier :
   ```bash
   python3 sanitize-workflow.py export.json > ad-correlation-reseau-endpoint.json
   ```
   Masqués : identifiant de webhook (`webhook_XXXXXXXX`), URL Discord, `Authorization: Bearer`,
   tout champ ou paramètre dont le nom évoque un secret (`apikey`, `token`, `password`,
   `public_authorization`…), identité de l'instance (`owner`, `org_id`, e-mails).
3. Lire le rapport affiché sur stderr : chaque chaîne « à vérifier » doit être relue à la main.
4. Contrôle final : aucune de ces valeurs ne doit apparaître dans le fichier nettoyé.
   ```bash
   grep -nEi 'webhook_[0-9a-f]{8}|discord\.com/api/webhooks/[0-9]|Bearer [A-Za-z0-9]' ad-correlation-reseau-endpoint.json
   ```
   (aucune ligne attendue).

## Réimporter

Shuffle → **Workflows** → **Import** → fichier nettoyé. Le déclencheur porte un identifiant fictif
(`00000000-0000-4000-8000-000000000001`) : démarrer le webhook (**Start**), ou le recréer, et relever sa
nouvelle URL. Puis renseigner à la main : la clé API
TheHive dans l'en-tête `Authorization` de `thehive_createcase` et `thehive_addobservable`, l'URL
du webhook Discord dans `discord`, et reporter l'URL du nouveau webhook dans les deux blocs
`<integration>` de Wazuh (`../ad-soar.conf`, section 3). Vérifier enfin la catégorie de cache
`adcorr` et son TTL de 300 s (Admin → Datastore).
