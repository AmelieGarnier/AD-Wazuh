# SOAR — Corrélation multi-sources réseau ↔ endpoint (Shuffle)

> **Validé en conditions réelles le 2026-12-14.** Ce workflow fait ce que la règle Wazuh `100203`
> ne peut pas faire dans le moteur de règles : corréler une étape **réseau** (`100190` — scan de
> ports Suricata, agent `000`) et une étape **endpoint** (`100160` — logon réseau NTLM, agent `003`)
> venant de la **même IP source**, dans une fenêtre de 5 min. Preuve : cases TheHive
> « Recon reseau -> acces AD — 10.10.10.100 » créés par `shuffle@soc`, avec l'observable IP.

## Pourquoi hors du moteur de règles (rappel §8.2)

`if_matched_sid` ne forme pas cette chaîne : les deux événements sont sur **deux agents
différents** et l'IP de l'acteur **n'a pas le même nom de champ** des deux côtés —
`data.src_ip` chez Suricata, `data.win.eventdata.ipAddress` dans le `4624` Windows — et on ne peut
pas normaliser l'IP côté eventchannel. La corrélation cross‑sources appartient à la couche
d'orchestration : ici **Shuffle**, qui joint les deux sources sur la **clé commune — l'IP source**.

## Principe

```
Wazuh 100190 (data.src_ip)       ─┐
Wazuh 100160 (ipAddress)         ─┴─webhook──► Shuffle  ad-correlation-reseau-endpoint
   set_cache  recon_<IP>:<rule_id> = <rule_id>   (catégorie "adcorr")
   get_net  recon_<IP>:100190  /  get_auth  recon_<IP>:100160
   si les DEUX found=true  ->  TheHive (case + observable IP) · Discord · purge des 2 clés
```

**Astuce clé (pas de Python).** L'IP de l'acteur n'est présente que d'un seul côté selon la règle.
En **concaténant** les deux références, seule celle qui existe reste → on obtient l'IP sans
condition, quel que soit le type d'alerte :
```
$exec.all_fields.data.src_ip$exec.all_fields.data.win.eventdata.ipAddress
```

## 1. Côté Wazuh — envoyer `100190` ET `100160` au même webhook

`/var/ossec/etc/ossec.conf` (cf. `active-response/ad-soar.conf`), remplacer `webhook_CORR` par le
hook du workflow :
```xml
<integration>
  <name>shuffle</name>
  <hook_url>http://10.10.10.15:3001/api/v1/hooks/webhook_CORR</hook_url>
  <rule_id>100190</rule_id>
  <alert_format>json</alert_format>
</integration>
<integration>
  <name>shuffle</name>
  <hook_url>http://10.10.10.15:3001/api/v1/hooks/webhook_CORR</hook_url>
  <rule_id>100160</rule_id>
  <alert_format>json</alert_format>
</integration>
```
```bash
systemctl restart wazuh-manager
```

## 2. Côté Shuffle — workflow `ad-correlation-reseau-endpoint`

> Rappel **Piège A** (§9.7.2) : tester **uniquement** par vrai déclenchement, jamais « Test Action »
> (sinon `$exec` est vide). On **lit** les runs dans l'historique.

Pour abréger, on note `<IP>` = `$exec.all_fields.data.src_ip$exec.all_fields.data.win.eventdata.ipAddress`.

| Nœud | App / Action | Paramètres |
|------|--------------|------------|
| **1. Webhook** | Trigger | copier l'URL → `webhook_CORR` (étape 1), **Start** |
| **2. set_cache** | Shuffle Tools · Set cache value | **Category** `adcorr` · **Key** `recon_<IP>:$exec.all_fields.rule.id` · **Value** `$exec.all_fields.rule.id` |
| **3. get_net** | Shuffle Tools · Get cache value | **Category** `adcorr` · **Key** `recon_<IP>:100190` |
| **4. get_auth** | Shuffle Tools · Get cache value | **Category** `adcorr` · **Key** `recon_<IP>:100160` |
| **5. thehive_createcase** | HTTP · POST (Advanced) | voir ci-dessous · **2 conditions** : `$get_net.found` = `true` **ET** `$get_auth.found` = `true` |
| **6. thehive_addobservable** | HTTP · POST (Advanced) | voir ci-dessous |
| **7. discord** | HTTP · POST (Advanced) | voir ci-dessous |
| **8. purge_net** | Shuffle Tools · Delete cache value | **Category** `adcorr` · **Key** `recon_<IP>:100190` |
| **9. purge_auth** | Shuffle Tools · Delete cache value | **Category** `adcorr` · **Key** `recon_<IP>:100160` |

Chaînage : `Webhook → set_cache → get_net → get_auth → thehive_createcase → thehive_addobservable → discord → purge_net → purge_auth`.

> **Deux points qui coûtent une itération si on les rate :**
> - **Catégorie `adcorr` identique sur les 5 nœuds cache.** Sans elle, la clé prend une catégorie
>   auto tirée de l'alerte → `set`/`get`/`purge` ne s'alignent pas → la purge échoue → **cases en
>   double**. (Symptôme vu en test : purge_auth `Failed to get key … category 'Attempted Information Leak'`.)
> - **Séparateur `:` et non `_`** entre l'IP et le rule_id : un `_` collé à une variable
>   (`...ipAddress_`) est **absorbé dans le nom de champ** par Shuffle → clé cassée
>   (`recon_10.10.10.100100190`). Le `:` n'est pas un caractère d'identifiant, donc il sépare bien.

### Nœud 5 — thehive_createcase (HTTP, Advanced)
```
POST http://10.10.10.15:9000/api/v1/case
Headers: Content-Type: application/json ; Authorization: Bearer <API_KEY_THEHIVE>
Body:
{"title":"Recon reseau -> acces AD — <IP>","description":"Scan de ports (100190) ET logon NTLM (100160) depuis la meme IP en <5 min — recon -> acces.","severity":3,"tags":["ad-lab","correlation","T1046","T1550.002"]}
```
Conditions (les deux) : `$get_net.found` Equals `true` · `$get_auth.found` Equals `true`.

### Nœud 6 — thehive_addobservable (HTTP, Advanced)
> Piège C (§9.7.2) : fixer l'URL + l'ID du case précédent (`_id` vs `id`).
```
POST http://10.10.10.15:9000/api/v1/case/$thehive_createcase.body._id/observable
Headers: Content-Type: application/json ; Authorization: Bearer <API_KEY_THEHIVE>
Body: {"dataType":"ip","data":"<IP>","message":"IP source scan + logon NTLM"}
```

### Nœud 7 — discord (HTTP, Advanced, `Content-Type: application/json`)
> Piège B (§9.7.2) : mode Advanced obligatoire (sinon pas de Body → 204/400 vide).
```json
{"content":"🚨 Correlation reseau-endpoint : scan de ports + logon NTLM depuis <IP> (<5 min). Case TheHive cree."}
```

## 3. Test (vrai déclenchement, depuis WIN-CLIENT)

```powershell
$dc='10.10.10.5'
3000..3030 | ForEach-Object { $c=New-Object Net.Sockets.TcpClient; try{[void]$c.ConnectAsync($dc,$_).Wait(80)}catch{}; $c.Dispose() }
net use \\10.10.10.5\NETLOGON /user:LAB\a.garnier '<motdepasse>'
net use \\10.10.10.5\NETLOGON /delete
```
Lire les runs (historique Shuffle) :
- run `100190` : `get_net.found=true`, `get_auth.found` selon qu'un logon récent existe.
- run `100160` (<5 min, même IP) : **les deux `found=true`** → `thehive_createcase` **201** +
  `thehive_addobservable` **201** + Discord + purge.

**Validation réelle 2026-12-14** : `set_cache.key = recon_10.10.10.100:100190`, `get_net.found=true`,
`get_auth.found=true` → createcase **201**, addobservable **201** → cases TheHive #273/#274
« Recon reseau -> acces AD — 10.10.10.100 » (observable IP). Scan + logon corrélés sur une même IP.

## Notes

- **Dédup et fraîcheur — préférer un TTL de catégorie à la purge.** En test (2026-12-14), les nœuds
  `Delete cache value` (purge) **échouent** (`Failed to get key … category 'adcorr'`) alors que
  `Get cache value` trouve la même clé dans la même catégorie — quirk du Delete de Shuffle. La
  solution fiable : fixer un **TTL de 300 s sur la catégorie `adcorr`** (Shuffle → Admin →
  Organization → Datastore / Cache keys → catégorie `adcorr` → expiration 300 s). Les clés expirent
  d'elles-mêmes → pas de doublon de case au-delà de la fenêtre, fraîcheur automatique, et les nœuds
  `purge_net` / `purge_auth` deviennent inutiles (on peut les retirer).
- **Bruit.** Un scan venu de l'hôte (`10.10.10.1`) crée aussi un case : pour un lab propre, cibler
  la corrélation sur les postes du domaine, ou filtrer `10.10.10.1` en amont.
- **Pourquoi c'est la bonne couche.** Les règles atomiques détectent ; le SOAR (ou une recherche de
  corrélation SIEM) joint les sources hétérogènes. `100190` reste la détection réseau validée ;
  `100203` la tentative en moteur de règles (limite assumée §8.2) ; **ce workflow est
  l'implémentation qui marche**, validée en conditions réelles.
