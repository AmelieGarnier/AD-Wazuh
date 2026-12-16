# SOAR — Corrélation multi-sources réseau ↔ endpoint (Shuffle)

> **État (2026-12-16) : validé.** Une paire réelle (scan de ports puis logon NTLM depuis
> `10.10.10.100`) ouvre **un seul** case TheHive avec l'IP en observable et notifie Discord
> (case #289, run du logon 09:36:27 : `get_net.value=100190`, `get_auth.value=100160`, clés
> consommées, createcase/addobservable **201**, Discord **204**). Les scans isolés de la même
> matinée (09:28:53, 09:48:16) n'ouvrent **aucun** case.
> Deux défauts relevés lors des premiers tests sont corrigés (détail §3) : le **faux positif #272**
> (conditions posées sur le nœud au lieu de la branche) et les **doublons** #273/#274 puis #287/#288
> (course entre les runs du scan et du logon).
> Documenté aussi dans les deux documentations Word, §12.4 (Fig. 48 à 51).

## Pourquoi hors du moteur de règles (rappel RUNBOOK §8.2)

La règle composite Wazuh `100203` (`if_matched_sid` 100190 puis 100160) ne s'est jamais formée,
même avec scan et logon à quelques secondes d'intervalle : les deux alertes viennent de **deux
agents** (capteur Suricata `000`, DC `003`) et l'IP de l'acteur **n'a pas le même nom de champ**
(`data.src_ip` côté Suricata, `data.win.eventdata.ipAddress` dans le `4624`). Le moteur de règles
ne joint pas ces deux schémas ; Shuffle les joint sur une **clé commune : l'IP source**.

## Principe

![Corrélation réseau ↔ endpoint portée par Shuffle](../docs/img/correlation-soar.png)


```
Wazuh 100190 (data.src_ip)   ─┐
Wazuh 100160 (ipAddress)     ─┴─webhook──► Shuffle  ad-correlation-reseau-endpoint
   set_cache   recon_<IP>:<rule_id> = <rule_id>          (catégorie adcorr, TTL 300 s)
   get_net     recon_<IP>:100190      get_auth  recon_<IP>:100160
   branche si  get_net.value = 100190  ET  get_auth.value = 100160  ET  rule_id = 100160
              ET  get_net.category = get_auth.category = adcorr
        └─► consommation des 2 clés (Set à "used") ─► TheHive (case + observable IP) ─► Discord
```

**Pas de script.** L'IP n'existe que d'un côté selon la règle : la concaténation des deux
références ne garde que celle qui est présente.
```
<IP> = $exec.all_fields.data.src_ip$exec.all_fields.data.win.eventdata.ipAddress
```

## 1. Côté Wazuh — `100190` ET `100160` vers le même webhook

Configuration réelle du lab (`/var/ossec/etc/ossec.conf`, identifiant de webhook masqué) :
```xml
<integration>
  <name>shuffle</name>
  <hook_url>https://10.10.10.15:3443/api/v1/hooks/webhook_XXXXXXXX</hook_url>
  <rule_id>100190</rule_id>
  <alert_format>json</alert_format>
</integration>
<integration>
  <name>shuffle</name>
  <hook_url>https://10.10.10.15:3443/api/v1/hooks/webhook_XXXXXXXX</hook_url>
  <rule_id>100160</rule_id>
  <alert_format>json</alert_format>
</integration>
```
Dans ce lab, l'envoi en `https://…:3443` fonctionne (les runs arrivent bien avec la source
`webhook`) ; l'ancien piège noté au RUNBOOK §9.6 (`:3443` ignoré) ne s'est pas reproduit ici.

## 2. Côté Shuffle — paramètres des nœuds

| Nœud (action) | Paramètres |
|---|---|
| **Webhook** (déclencheur) | URL reportée dans `hook_url` ; webhook démarré (**Start**) |
| **set_cache** (Shuffle Tools · Set cache value) | Category `adcorr` · Key `recon_<IP>:$exec.all_fields.rule.id` · Value `$exec.all_fields.rule.id` |
| **get_net** (Get cache value) | Category `adcorr` · Key `recon_<IP>:100190` |
| **get_auth** (Get cache value) | Category `adcorr` · Key `recon_<IP>:100160` |
| **Branche** `get_auth → consume_net` | **Cinq conditions sur la flèche** (clic sur la branche), toutes requises : `$get_net.value` equals `100190` · `$get_auth.value` equals `100160` · `$exec.rule_id` equals `100160` · `$get_net.category` equals `adcorr` · `$get_auth.category` equals `adcorr` |
| **consume_net / consume_auth** (Set cache value) | Category `adcorr` · Key `recon_<IP>:100190` / `recon_<IP>:100160` · Value `used` (avant la création du case) |
| **thehive_createcase** (HTTP POST, Advanced) | `http://10.10.10.15:9000/api/v1/case` · `Content-Type: application/json` · `Authorization: Bearer <clé API>` · titre `Recon reseau -> acces AD — <IP>`, sévérité 3, tags T1046/T1550.002 |
| **thehive_addobservable** (HTTP POST, Advanced) | `…/api/v1/case/$thehive_createcase.body._id/observable` · `{"dataType":"ip","data":"<IP>"}` |
| **discord** (HTTP POST, Advanced) | `Content-Type: application/json` · `{"content":"Correlation reseau-endpoint : scan + logon NTLM depuis <IP> (<5 min). Case TheHive cree."}` |

Chaînage : `Webhook → set_cache → get_net → get_auth →(5 conditions)→ consume_net → consume_auth → thehive_createcase → thehive_addobservable → discord`.
Administration Shuffle : **TTL de 300 s** sur la catégorie `adcorr` (Datastore), pour borner la
fenêtre et faire expirer la moitié d'une attaque isolée.

### Pourquoi comparer les **valeurs** plutôt que `found`
Après un case, les deux clés sont réécrites à `used` (le `Delete cache value` échoue dans cette
version, voir plus bas). Une clé consommée reste « trouvée » (`found=true`) mais sa valeur n'est
plus le rule_id : tester `value = 100190 / 100160` exclut une moitié déjà utilisée. Et une moitié
jamais vue (scan sans logon) n'est pas trouvée : **pas de case**.

### Pourquoi la 3e condition (`$exec.rule_id` = 100160) et la consommation **avant** le case
Un run Shuffle dure environ **45 s** dans ce lab. Sans 3e condition, le run du **scan** relisait la
clé du logon une fois celle-ci écrite par l'autre run, et chacun des deux runs ouvrait son case
avant que l'un d'eux ait consommé les clés (#287/#288). Désormais seul le run du **logon** ferme la
chaîne, ce qui reprend le sens de `100203` (un logon qui suit un scan), et les clés passent à `used`
dès la porte franchie, ce qui ramène la fenêtre de course de ~40 s à quelques secondes. Une fenêtre
résiduelle subsiste : le cache de Shuffle n'offre pas de lecture‑écriture atomique.

### Pourquoi vérifier aussi la **catégorie** lue
`Get cache value` renvoie une clé de même nom prise dans **une autre catégorie** quand elle n'existe
pas dans `adcorr` (constaté le 16/12 : clés des premiers tests en catégorie vide ou
`attempted_information_leak`). Ces clés échappent au TTL de `adcorr` et ne se suppriment pas depuis
l'interface. Les deux conditions `$get_net.category` = `adcorr` et `$get_auth.category` = `adcorr`
les rendent inopérantes quelle que soit leur valeur, sans dépendre d'un nettoyage manuel.

## 3. Pièges rencontrés (et corrigés)

- **`return` interdit / sortie non exploitable** dans *Execute Python* → aucun script, concaténation.
- **`_` absorbé dans le nom de variable** (`…ipAddress_` = champ inexistant, clé `recon_10.10.10.100100190`)
  → séparateur `:`.
- **Catégorie de cache automatique** (tirée de l'alerte, ex. `Attempted Information Leak`) → set/get/purge
  désalignés → fixer `adcorr` sur tous les nœuds cache.
- **`Delete cache value` échoue** (`Failed to get key … category 'adcorr'`) alors que `Get` trouve la clé
  → remplacé par un `Set` à `used` + TTL de catégorie.
- **Porte ET non appliquée** : run 23:02:15 (scan de `10.10.10.1`), `get_auth.found=false` mais
  createcase **201** → faux positif #272. Les conditions se posent **sur la branche** (la flèche),
  pas dans le nœud. Vérifié ensuite : run du 15/12 12:25:02, même IP, `get_auth.found=false` →
  `thehive_createcase` **SKIPPED** (« Minimum of one branch's conditions must be correct »).
- **Source du faux positif** : `10.10.10.1` est l'hôte ; en affichant l'interface de Shuffle
  (`10.10.10.15:3001`), le navigateur ouvre une rafale de connexions que la signature `9000003`
  prend pour un balayage. Sans logon NTLM derrière, la porte ET l'écarte désormais.
  Pour supprimer aussi ce bruit en amont, `9000003` est exclue pour cette seule IP dans
  `suricata/threshold.config` (RUNBOOK §9.4, à valider en live).
- **Clés orphelines sans catégorie** : des clés `recon_*` écrites lors des premiers tests (avant de
  fixer `adcorr`) restent dans le Datastore avec une catégorie vide, et `get_auth` (catégorie
  `adcorr`) les renvoie quand même (constaté le 16/12 à 11:19 : `recon_10.10.10.100:100160`, créée
  le 14/12 ; une autre dans la catégorie automatique `attempted_information_leak`). Le TTL de la
  catégorie `adcorr` ne les touche pas, et la suppression depuis Admin → Datastore échoue (`_` ajouté
  au nom de la clé). Contournement : passer leur valeur à `used`. Validé le 16/12 (11:36) : un
  logon seul n'ouvre aucun case.
- **Doublons par course entre runs** : #287/#288 pour une seule paire (15/12, 12:30) → 3e condition
  `$exec.rule_id` equals `100160` + consommation des clés avant le case.
- Côté Wazuh/Suricata (RUNBOOK §8.2, §9.4) : signature de scan **interne** `9000003` (la `9000001` est
  `!$HOME_NET`), et champ `alert.signature` **sans** préfixe `data.` dans la règle `100190`.

## 4. Validation (2026-12-16)

Depuis `WIN-CLIENT`, après plus de 5 min sans test (TTL) :
```powershell
$dc='10.10.10.5'
3000..3030 | ForEach-Object { $c=New-Object Net.Sockets.TcpClient; try{[void]$c.ConnectAsync($dc,$_).Wait(80)}catch{}; $c.Dispose() }
net use \\10.10.10.5\NETLOGON /user:LAB\a.garnier *
net use \\10.10.10.5\NETLOGON /delete
```
(`*` : mot de passe saisi au prompt, jamais affiché ; « erreur système 5 » sans effet, le `4624` est
journalisé.)

Résultat : `100190` à 09:36:01 (Suricata, `10.10.10.100`), `100160` à 09:36:23 (SRV-AG,
`ipAddress=10.10.10.100`, `a.garnier`) → run du logon 09:36:27 : les 3 conditions vraies, clés
consommées, **un seul** case (#289) avec l'IP en observable, un seul message Discord. Les scans isolés
de 09:28:53 et 09:48:16 n'ouvrent aucun case.

## 5. Export du workflow

L'export JSON du workflow est versionné dans `active-response/shuffle/`, **après nettoyage** par
`active-response/shuffle/sanitize-workflow.py` (voir le README du dossier) : l'identifiant de
webhook, la clé API TheHive, l'URL Discord et les jetons du cache n'y figurent jamais.
