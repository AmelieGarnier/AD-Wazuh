# Réponse automatique AD — branchée sur la stack SOAR existante

Le lab ne fait pas que **détecter** : il **réagit**. Plutôt que de construire une seconde
plateforme, on branche les détections AD (§7-8) sur la **stack SOAR déjà en place** (Shuffle +
TheHive 4 + Cortex 3 sur la VM `SOAR` 10.10.10.15) documentée en RUNBOOK §9-10, et on ajoute une
**réponse "identité"** en miroir du blocage réseau iptables existant (§9.5).

## Le principe : réseau vs identité

| Type d'attaque | Réponse existante | Réponse ajoutée ici |
|----------------|-------------------|---------------------|
| Réseau (scan, brute SSH, exfil DNS) | blocage **IP** (iptables via Wazuh AR, §9.5) | — |
| **Identité (DCSync, corrélation AD)** | — | **désactivation du compte** sur le DC |

> Une attaque AD ne se coupe pas en bloquant une IP : elle se neutralise en **désactivant le
> compte compromis** et en déclenchant la rotation krbtgt. C'est le bon geste de réponse.

## Le flux de bout en bout

```
[WAZUH 10.10.10.10]  alerte AD (DCSync 100140 / corrélation 100202, niveau 15)
   │  <integration> shuffle  (webhook, §9.6 — même mécanisme que SSH/scan/DNS)
   ▼
[SOAR 10.10.10.15]  Shuffle
   ├──► TheHive : création d'un CASE + observables (compte, IP source)
   ├──► Cortex  : enrichissement (analyzers) -> rapport dans le case
   ├──► Discord : notification temps réel
   └──► Condition (niveau ≥ 15)
           └── OUI ──► API Wazuh /active-response ──► disable-ad-user.ps1 sur SRV-AG
                                                        (désactive le compte)
```

Deux chemins possibles pour l'Active Response, au choix :
- **Direct Wazuh** : le bloc `<active-response>` (voir `ad-soar.conf`) exécute le script dès
  l'alerte, sans passer par le SOAR. Rapide, autonome.
- **Orchestré par Shuffle** (recommandé ici) : Shuffle décide (après case TheHive + enrichissement
  Cortex) puis appelle l'API Wazuh `/active-response` — traçabilité complète dans TheHive.

## Fichiers

| Fichier | Rôle | Où le déployer |
|---------|------|----------------|
| `disable-ad-user.ps1` | Script AR : lit l'alerte, désactive le compte incriminé | `C:\Program Files (x86)\ossec-agent\active-response\bin\` sur **SRV-AG** |
| `ad-soar.conf` | Blocs `<integration>` (→ Shuffle) + `<command>`/`<active-response>` | à fusionner dans `/var/ossec/etc/ossec.conf` sur **WAZUH** |

## Déploiement (pas à pas)

1. **Sur SRV-AG** — copier le script dans le dossier AR de l'agent, puis redémarrer l'agent :
   ```powershell
   Copy-Item disable-ad-user.ps1 "C:\Program Files (x86)\ossec-agent\active-response\bin\"
   Restart-Service WazuhSvc
   ```
2. **Sur WAZUH** — fusionner `ad-soar.conf` dans `ossec.conf` (remplacer les `webhook_XXXXXXXX`
   par les vrais webhooks des workflows Shuffle, cf. §9.6), puis :
   ```bash
   systemctl restart wazuh-manager
   ```
3. **Créer/étendre le workflow Shuffle** : réutiliser `wazuh-alert-triage` (§9.6) — nœuds
   TheHive (create case), Cortex (analyzer), condition sur `rule.level`, appel API Wazuh
   `/active-response`.

## Sécurité — garde-fous

- `disable-ad-user.ps1` est en **DRY-RUN par défaut** : il **journalise** l'action
  (`%TEMP%\wazuh-ad-response.log`) sans désactiver. Passer `AD_AR_ENFORCE=1` pour appliquer.
- Le script **refuse** de toucher les comptes protégés (`krbtgt`, `Administrateur`, comptes
  machine en `$`) — un garde-fou contre l'auto-DoS.
- **Rappel** : après un vrai DCSync, la désactivation du compte ne suffit pas — faire tourner
  **deux fois** le mot de passe krbtgt (RUNBOOK §7.3).

## Tester

1. Laisser le script en DRY-RUN.
2. Rejouer un DCSync (RUNBOOK §7.3) → alerte `100140`.
3. Vérifier côté SRV-AG : `Get-Content $env:TEMP\wazuh-ad-response.log` doit montrer
   `[DRY-RUN] désactiverait le compte '<compte>'`.
4. Vérifier côté SOAR : un case TheHive a été créé, notification Discord reçue.
