"""Minimal fail-closed check for the one dedicated FlClash listener.

This intentionally supports a small plain-YAML subset only. Unsupported
forms (anchors, inline maps, aliases, ambiguous indentation) are rejected,
not interpreted optimistically. No third-party YAML dependency is required.
This verifies the local configured file, not necessarily the active Mihomo
runtime; Windows preflight additionally pins listener socket ownership.
"""
import json
import pathlib
import re

class RoutePinError(ValueError):
    pass


def _scalar(value):
    value = value.strip()
    if not value or value[0] in ('&', '*', '!', '|', '>', '{', '['):
        raise RoutePinError('unsupported YAML scalar')
    if value.startswith('"'):
        try:
            decoded=json.loads(value)
        except (json.JSONDecodeError, ValueError):
            raise RoutePinError('invalid quoted scalar') from None
        if not isinstance(decoded,str):
            raise RoutePinError('non-string scalar')
        return decoded
    if value.startswith("'"):
        if not value.endswith("'") or len(value)<2:
            raise RoutePinError('invalid single-quoted scalar')
        return value[1:-1].replace("''", "'")
    # Do not silently ignore inline comments or interpret YAML features.
    if '#' in value or '\t' in value:
        raise RoutePinError('ambiguous YAML scalar')
    return value


def validate_forced_listener(config_path, approved_node, port=17892):
    if not isinstance(config_path,str) or not config_path or '\x00' in config_path:
        raise RoutePinError('effective FlClash YAML file path missing')
    p=pathlib.Path(config_path)
    if p.is_symlink() or not p.is_file() or p.stat().st_size > 8*1024*1024:
        raise RoutePinError('FlClash YAML file invalid')
    text=p.read_text('utf-8-sig')
    lines=text.splitlines()
    # Exactly one top-level listeners section is required.
    headers=[i for i,line in enumerate(lines) if re.match(r'^listeners\s*:',line)]
    if len(headers)!=1 or not re.fullmatch(r'listeners\s*:\s*(?:#.*)?',lines[headers[0]]):
        raise RoutePinError('missing or ambiguous listeners section')
    start=headers[0]+1
    end=start
    while end<len(lines):
        line=lines[end]
        if line.strip() and not line.lstrip().startswith('#') and not line.startswith((' ', '\t')):
            break
        end+=1
    entries=[]
    current=None
    for line in lines[start:end]:
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        match=re.fullmatch(r'  - ([A-Za-z][\w-]*)\s*:\s*(.*?)\s*',line)
        if match:
            current={}
            entries.append(current)
        else:
            match=re.fullmatch(r'    ([A-Za-z][\w-]*)\s*:\s*(.*?)\s*',line)
            if not match or current is None:
                raise RoutePinError('unsupported listeners indentation')
        key,value=match.groups()
        if key in current:
            raise RoutePinError('duplicate listener property')
        current[key]=_scalar(value)
    matches=[e for e in entries if e.get('name')=='ai-switcher-lite-in']
    if len(matches)!=1:
        raise RoutePinError('dedicated listener absent or repeated')
    target=matches[0]
    if set(target) - {'name','type','listen','port','udp','proxy'}:
        raise RoutePinError('unsupported listener options')
    if (target.get('type') not in ('http','mixed') or
        target.get('listen')!='127.0.0.1' or
        target.get('port')!=str(port) or
        target.get('udp','')!='false' or
        target.get('proxy')!=approved_node):
        raise RoutePinError('listener is not pinned to approved concrete node')
    for e in entries:
        if e is not target and e.get('port')==str(port):
            raise RoutePinError('listener port reused')
    return True
