# SOAR — Corrélation multi-sources réseau ↔ endpoint (Shuffle)

> **État (2026-12-14).** Fonctionne sur une **paire réelle** : un scan de ports puis un logon NTLM
> depuis `10.10.10.100` ouvrent un case TheHive avec l'IP en observable et notifient Discord
> (cases #273/#274, runs 22:26:42 et 22:26:44 : `get_net.found` et `get_auth.found` à `true`,
> createcase/addobservable **201**, Discord **204**).
> **Deux défauts observés en test** : (1) un run où `get_auth.found=false` a **quand même créé un
> case** (#272, IP `10.10.10.1` = l'hôte, jamais de logon NTLM → **faux positif**) : la porte ET
> n'était pas appliquée ; (2) **cases en double** pour une même paire, la purge par
> `Delete cache value` échouant. Le correctif ci‑dessous (conditions posées **sur la branche** et
> comparant les **valeurs**, clés « consommées » par un `Set` à `used`) est **à revalider** :
> une paire → un seul case, un scan seul → aucun case.
> Documenté aussi dans les deux documentations Word, §12.4 (Fig. 48 à 50).

## Pourquoi hors du moteur de règles (rappel RUNBOOK §8.2)

La règle composite Wazuh `100203` (`if_matched_sid` 100190 puis 100160) ne s'est jamais formée,
même avec scan et logon à quelques secondes d'intervalle : les deux alertes viennent de **deux
agents** (capteur Suricata `000`, DC `003`) et l'IP de l'acteur **n'a pas le même nom de champ**
(`data.src_ip` côté Suricata, `data.win.eventdata.ipAddress` dans le `4624`). Le moteur de règles
ne joint pas ces deux schémas ; Shuffle les joint sur une **clé commune : l'IP source**.

## Principe

```
Wazuh 100190 (data.src_ip)   ─┐
Wazuh 100160 (ipAddress)     ─┴─webhook──► Shuffle  ad-correlation-reseau-endpoint
   set_cache   recon_<IP>:<rule_id> = <rule_id>          (catégorie adcorr, TTL 300 s)
   get_net     recon_<IP>:100190      get_auth  recon_<IP>:100160
   branche → createcase si  get_net.value = 100190  ET  get_auth.value = 100160
        └─► TheHive (case + observable IP) · Discord · consommation des 2 clés (Set à "used")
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
| **Branche** `get_auth → thehive_createcase` | **Deux conditions sur la flèche** (clic sur la branche) : `$get_net.value` equals `100190` · `$get_auth.value` equals `100160` |
| **thehive_createcase** (HTTP POST, Advanced) | `http://10.10.10.15:9000/api/v1/case` · `Content-Type: application/json` · `Authorization: Bearer <clé API>` · titre `Recon reseau -> acces AD — <IP>`, sévérité 3, tags T1046/T1550.002 |
| **thehive_addobservable** (HTTP POST, Advanced) | `…/api/v1/case/$thehive_createcase.body._id/observable` · `{"dataType":"ip","data":"<IP>"}` |
| **discord** (HTTP POST, Advanced) | `Content-Type: application/json` · `{"content":"Correlation reseau-endpoint : scan + logon NTLM depuis <IP> (<5 min). Case TheHive cree."}` |
| **consume_net / consume_auth** (Set cache value) | Category `adcorr` · Key `recon_<IP>:100190` / `recon_<IP>:100160` · Value `used` |

Chaînage : `Webhook → set_cache → get_net → get_auth →(conditions)→ thehive_createcase → thehive_addobservable → discord → consume_net → consume_auth`.
Administration Shuffle : **TTL de 300 s** sur la catégorie `adcorr` (Datastore), pour borner la
fenêtre et faire expirer la moitié d'une attaque isolée.

### Pourquoi comparer les **valeurs** plutôt que `found`
Après un case, les deux clés sont réécrites à `used` (le `Delete cache value` échoue dans cette
version, voir plus bas). Une clé consommée reste « trouvée » (`found=true`) mais sa valeur n'est
plus le rule_id : tester `value = 100190 / 100160` exclut une moitié déjà utilisée, donc **un seul
case par paire**. Et une moitié jamais vue (scan sans logon) donne une valeur vide : **pas de case**.

## 3. Pièges rencontrés (et corrigés)

- **`return` interdit / sortie non exploitable** dans *Execute Python* → aucun script, concaténation.
- **`_` absorbé dans le nom de variable** (`…ipAddress_` = champ inexistant, clé `recon_10.10.10.100100190`)
  → séparateur `:`.
- **Catégorie de cache automatique** (tirée de l'alerte, ex. `Attempted Information Leak`) → set/get/purge
  désalignés → fixer `adcorr` sur tous les nœuds cache.
- **`Delete cache value` échoue** (`Failed to get key … category 'adcorr'`) alors que `Get` trouve la clé
  → remplacé par un `Set` à `used` + TTL de catégorie.
- **Porte ET non appliquée** : run 23:02:15 (scan de `10.10.10.1`), `get_auth.found=false` mais
  createcase **201** → faux positif #272. Les conditions se posent **sur la branche** (la flèche entre
  `get_auth` et `thehive_createcase`), pas dans le nœud.
- Côté Wazuh/Suricata (RUNBOOK §8.2, §9.4) : signature de scan **interne** `9000003` (la `9000001` est
  `!$HOME_NET`), et champ `alert.signature` **sans** préfixe `data.` dans la règle `100190`.

## 4. Revalidation (à faire)

Depuis `WIN-CLIENT` :
```powershell
$dc='10.10.10.5'
3000..3030 | ForEach-Object { $c=New-Object Net.Sockets.TcpClient; try{[void]$c.ConnectAsync($dc,$_).Wait(80)}catch{}; $c.Dispose() }
net use \\10.10.10.5\NETLOGON /user:LAB\a.garnier '<motdepasse>'
net use \\10.10.10.5\NETLOGON /delete
```
Attendu : **un seul** nouveau case pour la paire ; puis un **scan seul** (sans logon) → **aucun** case,
la branche étant marquée non satisfaite dans le run.
