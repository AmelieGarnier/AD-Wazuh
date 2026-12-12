# SOAR — Corrélation multi-sources réseau ↔ endpoint (Shuffle)

> **But.** Faire ce que la règle Wazuh `100203` ne peut pas faire dans le moteur de règles :
> corréler une étape **réseau** (`100190` — scan de ports Suricata, agent `000`) et une étape
> **endpoint** (`100160` — logon réseau NTLM, agent `003`) quand elles viennent de la **même IP
> source**, dans une fenêtre de 5 min. C'est la chaîne « reconnaissance réseau → accès »
> (main‑sur‑clavier probable).

## Pourquoi hors du moteur de règles (rappel §8.2)

`if_matched_sid` ne forme pas cette chaîne : les deux événements sont sur **deux agents
différents** et, surtout, l'IP de l'acteur **n'a pas le même nom de champ** des deux côtés —
`data.src_ip` chez Suricata, `data.win.eventdata.ipAddress` dans le `4624` Windows — et on ne peut
pas normaliser l'IP côté eventchannel. Un `<same_srcip/>` échouerait donc silencieusement.
La corrélation cross‑sources est, dans les vrais SOC, faite **au‑dessus** du moteur de règles :
ici dans **Shuffle**, qui joint des sources hétérogènes sur une **clé commune — l'IP source**.

Validé en test (2026‑12‑12) : `100190` et `100160` tombent bien séparément (même collées), mais
`100203` reste vide → ce workflow est le correctif retenu.

## Principe

```
Wazuh 100190 (scan, data.src_ip) ─┐
Wazuh 100160 (NTLM, ipAddress)   ─┴─webhook──► Shuffle  ad-correlation-reseau-endpoint
   1. extrait l'IP (selon la règle) + le "signal" (net | auth)
   2. met en cache  recon_<IP>_<signal> = <epoch>
   3. lit le cache du signal COMPLÉMENTAIRE pour la même IP
   4. si présent ET < 5 min  ->  les deux moitiés sont là
        ├─► TheHive : case + observable IP
        ├─► Discord : notification
        └─► purge des 2 clés de cache (évite les doublons)
```

## 1. Côté Wazuh — envoyer `100190` ET `100160` au même webhook

Dans `/var/ossec/etc/ossec.conf` (voir aussi `active-response/ad-soar.conf`), remplacer
`webhook_CORR` par le vrai hook du nouveau workflow :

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

## 2. Côté Shuffle — construire `ad-correlation-reseau-endpoint`

> Rappel **Piège A** (§9.7.2) : cette chaîne ne se teste **que** par un vrai déclenchement, jamais
> par « Test Action » / « Run » (`$exec` serait vide). On **lit** le run dans l'historique.

### Nœud 1 — Webhook (trigger)
Nouveau workflow → ajouter un **Webhook** → copier son URL dans `webhook_CORR` (étape 1) →
**Start** le webhook.

### Nœud 2 — `extract` (Shuffle Tools → Execute Python)
Extrait l'IP et le signal selon la règle. Shuffle substitue les `$exec...` (liquid) **avant**
d'exécuter, donc ils deviennent des chaînes littérales :
```python
import time
rid = "$exec.all_fields.rule.id"
if rid == "100190":                                   # étape réseau (Suricata)
    ip = "$exec.all_fields.data.src_ip"; sig = "net";  other = "auth"
else:                                                  # 100160 — étape endpoint (4624)
    ip = "$exec.all_fields.data.win.eventdata.ipAddress"; sig = "auth"; other = "net"
return {"ip": ip, "signal": sig, "other": other, "now": int(time.time())}
```
Sorties utilisées ensuite : `$extract.ip`, `$extract.signal`, `$extract.other`, `$extract.now`.

### Nœud 3 — `set_cache` (Shuffle Tools → Set cache value)
- **Key**  : `recon_$extract.ip_$extract.signal`
- **Value**: `$extract.now`

### Nœud 4 — `get_cache` (Shuffle Tools → Get cache value)
- **Key**  : `recon_$extract.ip_$extract.other`   ← le signal **complémentaire** pour la même IP

### Nœud 5 — `decide` (Shuffle Tools → Execute Python)
Vrai seulement si le complément existe **et** date de moins de 5 min :
```python
other_ts = "$get_cache.value"      # epoch (chaîne) ou vide si jamais vu
now = int("$extract.now")
try:
    gap = now - int(other_ts)
    correlate = (0 <= gap <= 300)
except Exception:
    correlate = False; gap = None
return {"correlate": correlate, "gap_seconds": gap}
```
Sortie : `$decide.correlate` (`true`/`false`).

### Condition vers les nœuds de réponse
Sur l'arête `decide → TheHive-CreateCase`, condition : `$decide.correlate` **equals** `true`.
(Les deux premières alertes d'une même IP ne déclenchent rien ; c'est la **seconde** moitié,
dans la fenêtre, qui ferme la chaîne.)

### Nœud 6 — `TheHive-CreateCase` (HTTP, Advanced)
```
POST http://10.10.10.15:9000/api/v1/case
Headers: Content-Type: application/json ; Authorization: Bearer <API_KEY_THEHIVE>
Body:
{
  "title": "Recon reseau -> acces AD — $extract.ip",
  "description": "Scan de ports (100190) ET logon reseau NTLM (100160) depuis $extract.ip en moins de 5 min — presomption de main-sur-clavier (reconnaissance -> acces). Correlation multi-sources Suricata + Windows.",
  "severity": 3,
  "tags": ["ad-lab","correlation","reseau-endpoint","T1046","T1550.002"]
}
```

### Nœud 7 — `TheHive-AddObservable` (HTTP, Advanced)
> Rappel **Piège C** (§9.7.2) : fixer l'URL sur l'API TheHive + l'ID du case de l'étape précédente
> (vérifier `_id` vs `id` en dépliant `body` du run).
```
POST http://10.10.10.15:9000/api/v1/case/$thehive-createcase.body._id/observable
Headers: Content-Type: application/json ; Authorization: Bearer <API_KEY_THEHIVE>
Body: {"dataType":"ip","data":"$extract.ip","message":"IP source du scan ET du logon NTLM"}
```

### Nœud 8 — `Discord-Notify` (HTTP, **Advanced**, header `Content-Type: application/json`)
> Rappel **Piège B** (§9.7.2) : mode **Advanced** obligatoire, sinon pas de champ Body.
```json
{"content":"🚨 Correlation reseau↔endpoint — scan de ports + logon NTLM depuis $extract.ip (<5 min) : recon -> acces. Case TheHive cree."}
```

### Nœud 9 — purge (Shuffle Tools → Delete cache value) ×2
Après la réponse, supprimer les deux clés pour ne pas recréer un case à chaque nouvelle alerte de
la même IP :
- `recon_$extract.ip_net`
- `recon_$extract.ip_auth`

## 3. Test (vrai déclenchement, dans la fenêtre)

Sur `WIN-CLIENT`, scan **puis** logon collés (ports hauts, hors SMB) :
```powershell
$dc='10.10.10.5'
3000..3030 | ForEach-Object { $c=New-Object Net.Sockets.TcpClient; try{[void]$c.ConnectAsync($dc,$_).Wait(80)}catch{}; $c.Dispose() }
net use \\10.10.10.5\NETLOGON /user:LAB\a.garnier '<motdepasse>'
net use \\10.10.10.5\NETLOGON /delete
```
Attendu, en **lisant** les runs dans l'historique Shuffle :
1. run du `100190` → `set_cache(recon_<ip>_net)`, `get_cache(recon_<ip>_auth)` vide → `decide.correlate=false` → stop.
2. run du `100160` (dans les 5 min) → `get_cache(recon_<ip>_net)` **trouvé et frais** →
   `decide.correlate=true` → **case TheHive créé** + observable IP + Discord, puis purge.

(L'ordre inverse — logon puis scan — ferme la chaîne de la même façon : le workflow est
symétrique.)

## Notes

- **TTL du cache.** On gère la fraîcheur par l'epoch stocké + le test des 300 s (nœud `decide`),
  ce qui marche sur **toutes** les versions de Shuffle. Si ta version expose un TTL natif sur
  « Set cache value », tu peux le fixer à 300 s et simplifier le nœud `decide`.
- **Anti‑doublon.** La purge (nœud 9) évite de recréer un case à chaque alerte suivante de la même
  IP. Sans elle, chaque nouvelle moitié reformerait la chaîne.
- **Variante plus robuste (optionnelle).** Au lieu du cache, interroger l'indexeur
  (`https://10.10.10.10:9200/wazuh-alerts-*/_search`) pour la règle complémentaire sur la même IP
  dans les 5 dernières minutes — OpenSearch fait la jointure temps + champ nativement, sans état à
  gérer. Plus robuste, mais nécessite les identifiants de l'indexeur et une requête DSL.
- **Pourquoi c'est la bonne méthode.** La corrélation cross‑sources appartient à la couche
  d'orchestration/SIEM, pas aux règles atomiques : c'est exactement ce que font les SOC en
  production. `100190` reste la détection réseau (validée) ; `100203` reste la tentative en moteur
  de règles (limite documentée §8.2) ; **ce workflow est l'implémentation qui marche.**
