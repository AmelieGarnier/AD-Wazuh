#!/usr/bin/env python3
"""
sigma_to_wazuh.py - convertisseur leger Sigma -> regle Wazuh (local_rules.xml).

CONTEXTE : il n'existe PAS de backend pySigma officiel pour Wazuh (verifie : le paquet
pysigma-backend-wazuh n'est pas sur PyPI). pySigma cible surtout les langages de requete
(Splunk, Elastic/Lucene, etc.), pas la generation de regles Wazuh XML. Ce script comble le
manque pour les regles ATOMIQUES du lab : il mappe logsource + champs + MITRE + niveau vers
un bloc <rule> Wazuh.

Il gere les cas presents dans sigma/win_ad_*.yml (selection positive, filtre negatif,
modificateurs contains/endswith, listes en OR). Ce n'est pas un convertisseur Sigma complet ;
les regles VALIDEES en live restent celles de ../wazuh/rules/local_rules.xml.

Usage : python3 sigma_to_wazuh.py win_ad_kerberoasting.yml [autres.yml ...]
"""
import sys, re, yaml

# logsource Sigma -> parent Wazuh (arbre de regles)
LOGSOURCE = {
    ('windows', 'security', None):      ('if_sid', '60103'),
    ('windows', None, 'process_access'): ('if_group', 'sysmon_event_10'),
    ('windows', None, 'registry_set'):   ('if_group', 'sysmon_event_13'),
}
LEVEL = {'informational': 3, 'low': 5, 'medium': 8, 'high': 12, 'critical': 15}
SYSTEM_FIELDS = {'EventID', 'Channel', 'Provider_Name', 'Computer'}


def wfield(key):
    # EventID/Channel -> win.system.<minuscule initiale> ; sinon win.eventdata.<minuscule initiale>
    base = key.split('|')[0]
    lc = base[0].lower() + base[1:]
    prefix = 'win.system' if base in SYSTEM_FIELDS else 'win.eventdata'
    return f'{prefix}.{lc}'


def esc(v):
    return re.sub(r'([.\\^$*+?()\[\]{}|])', r'\\\1', str(v))


def field_xml(key, val, negate=False):
    mods = key.split('|')[1:]
    neg = ' negate="yes"' if negate else ''
    name = wfield(key)
    if isinstance(val, list):
        if 'contains' in mods:
            pat = '|'.join(esc(x) for x in val)
        elif 'endswith' in mods:
            pat = '|'.join(esc(x) + '$' for x in val)
        else:
            pat = '^(' + '|'.join(esc(x) for x in val) + ')$'
    else:
        if 'contains' in mods:
            pat = esc(val)
        elif 'endswith' in mods:
            pat = esc(val) + '$'
        else:
            pat = '^' + esc(val) + '$'
    return f'    <field name="{name}"{neg} type="pcre2">{pat}</field>'


def convert(path, rid):
    d = yaml.safe_load(open(path))
    ls = d.get('logsource', {})
    parent = LOGSOURCE.get((ls.get('product'), ls.get('service'), ls.get('category')),
                           ('if_sid', '60103'))
    det = d['detection']
    fields = []
    for k, v in det.items():
        if k == 'condition':
            continue
        negate = k.startswith('filter')
        if isinstance(v, dict):
            for fk, fv in v.items():
                fields.append(field_xml(fk, fv, negate))
    mitre = [t.split('.', 1)[1].upper() for t in d.get('tags', []) if t.startswith('attack.t')]
    lvl = LEVEL.get(d.get('level', 'medium'), 8)
    out = [f'  <!-- genere depuis {path.split("/")[-1]} (Sigma id {d.get("id")}) -->',
           f'  <rule id="{rid}" level="{lvl}">',
           f'    <{parent[0]}>{parent[1]}</{parent[0]}>']
    out += fields
    out.append(f'    <description>{d.get("title")}</description>')
    for m in mitre:
        out.append(f'    <mitre><id>{m}</id></mitre>')
    out.append('  </rule>')
    return '\n'.join(out)


if __name__ == '__main__':
    rid = 100300
    print('<group name="sigma,adlab,">')
    for f in sys.argv[1:]:
        print(convert(f, rid))
        print()
        rid += 1
    print('</group>')
