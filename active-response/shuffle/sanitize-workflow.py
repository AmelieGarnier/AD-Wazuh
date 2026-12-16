#!/usr/bin/env python3
"""Nettoie un export de workflow Shuffle (JSON) avant de le publier dans le dépôt.

Usage :  python3 sanitize-workflow.py export.json > ad-correlation-reseau-endpoint.json

Ce qui est masqué :
  - identifiants de webhook Shuffle   webhook_<uuid>              -> webhook_XXXXXXXX
  - URL de webhook Discord            discord.com/api/webhooks/...  -> .../webhooks/XXXXXXXX
  - en-têtes d'authentification       Bearer <...> / Basic <...>    -> Bearer <API_KEY>
  - toute clé dont le nom évoque un secret (apikey, token, password, secret, authorization,
    public_authorization...) et tout paramètre d'action Shuffle portant un tel nom
  - identifiant du webhook réutilisé comme id du nœud déclencheur -> UUID fictif cohérent
  - champs d'identité de l'instance (owner, org_id, execution_org, adresses e-mail)

Le script affiche ensuite sur stderr les chaînes qui ressemblent encore à un jeton
(longues suites alphanumériques hors UUID) : à relire à la main avant tout commit.
Il ne modifie jamais le fichier d'entrée.
"""
import json
import re
import sys

SECRET_KEY = re.compile(r'(?i)(api[_-]?key|token|password|passwd|secret|authorization|auth_?key|private_key|webhook_url)')
IDENTITY_KEYS = {'owner', 'org_id', 'execution_org', 'creator', 'updated_by', 'user_id', 'email'}
SUBS = [
    (re.compile(r'webhook_[0-9a-fA-F-]{8,}'), 'webhook_XXXXXXXX'),
    (re.compile(r'https?://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[^\s"\'\\]+'),
     'https://discord.com/api/webhooks/XXXXXXXX'),
    (re.compile(r'(?i)\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{8,}'), r'\1 <API_KEY>'),
    (re.compile(r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'), '<EMAIL>'),
]
UUID = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')
TOKENISH = re.compile(r'[A-Za-z0-9_\-]{24,}')


def clean_str(s):
    for rx, rep in SUBS:
        s = rx.sub(rep, s)
    return s


def walk(node):
    if isinstance(node, dict):
        # paramètre d'action Shuffle : {"name": "apikey", "value": "..."}
        name = node.get('name')
        if isinstance(name, str) and SECRET_KEY.search(name) and node.get('value'):
            node = dict(node, value='<REDACTED>')
        out = {}
        for k, v in node.items():
            if k in IDENTITY_KEYS and isinstance(v, dict):
                # ex. execution_org = {"id": ..., "name": ...} : identité de l'instance
                out[k] = {kk: ('<REDACTED>' if isinstance(vv, str) and vv else vv) for kk, vv in v.items()}
            elif k in IDENTITY_KEYS and isinstance(v, str) and v:
                out[k] = '<REDACTED>'
            elif SECRET_KEY.search(k) and isinstance(v, str) and v:
                out[k] = '<REDACTED>'
            else:
                out[k] = walk(v)
        return out
    if isinstance(node, list):
        return [walk(v) for v in node]
    if isinstance(node, str):
        return clean_str(node)
    return node


def suspects(node, path='$'):
    if isinstance(node, dict):
        for k, v in node.items():
            yield from suspects(v, f'{path}.{k}')
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from suspects(v, f'{path}[{i}]')
    elif isinstance(node, str):
        for m in TOKENISH.finditer(node):
            tok = m.group(0)
            if not UUID.match(tok) and not tok.startswith('$') and not re.fullmatch(r'[a-z]+(?:[-_][a-z]+)*', tok):
                yield path, tok


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    with open(sys.argv[1], encoding='utf-8') as f:
        data = json.load(f)
    # L'URL du webhook est https://<shuffle>/api/v1/hooks/webhook_<id> où <id> est AUSSI l'identifiant
    # du nœud déclencheur (triggers[].id, branches[].source_id...) : on remplace cet identifiant
    # partout par un UUID fictif, de façon cohérente, pour que le workflow reste réimportable.
    raw = json.dumps(data)
    hook_ids = set(re.findall(r'webhook_([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})', raw))
    for t in data.get('triggers', []) if isinstance(data, dict) else []:
        if isinstance(t, dict) and str(t.get('trigger_type', '')).upper() == 'WEBHOOK' and t.get('id'):
            hook_ids.add(t['id'])
    for n, hid in enumerate(sorted(hook_ids), 1):
        raw = raw.replace(hid, f'00000000-0000-4000-8000-{n:012d}')
    data = json.loads(raw)
    clean = walk(data)
    json.dump(clean, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write('\n')
    found = list(suspects(clean))
    if found:
        print(f'\n[!] {len(found)} chaîne(s) à vérifier à la main avant commit :', file=sys.stderr)
        for path, tok in found[:50]:
            print(f'    {path}: {tok[:12]}…', file=sys.stderr)
    else:
        print('[ok] aucune chaîne suspecte restante.', file=sys.stderr)


if __name__ == '__main__':
    main()
