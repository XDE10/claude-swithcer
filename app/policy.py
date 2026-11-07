"""Fail-closed, self-contained FlClash controller and egress validation.

No target-host DNS lookups or outbound sockets are allowed by the gateway;
all internet probes use an explicit numeric-loopback HTTP proxy.
"""
import dataclasses
import ipaddress
import json
import re
import urllib.error
import urllib.parse
import urllib.request
import ssl
import time
from pathlib import Path
from route_pin import validate_forced_listener, RoutePinError

DOMAINS = ('claude.ai', 'claude.com', 'anthropic.com', 'claudeusercontent.com',
           'challenges.cloudflare.com', 'datadoghq.com', 'segment.io',
           'stripe.com', 'stripe.network', 'stripecdn.com', 'intercom.io',
           'intercomcdn.com', 'intercomassets.com')
PORT_RULES = ('3478', '5349', '19302')
PROBES = ('https://api.ipify.org', 'https://ipinfo.io/ip')

class UnsafeConfiguration(ValueError):
    pass

@dataclasses.dataclass(frozen=True)
class Settings:
    proxy_port: int
    controller_port: int
    gateway_port: int
    approved_ip: str
    approved_node: str
    controller_secret: str
    claude_exe: str
    kiro_exe: str
    require_tun: bool = True
    flclash_config_file: str = ""

    @staticmethod
    def from_dict(d):
        if not isinstance(d, dict): raise UnsafeConfiguration('configuration must be object')
        required = {f.name for f in dataclasses.fields(Settings) if f.default is dataclasses.MISSING}
        allowed = {f.name for f in dataclasses.fields(Settings)}
        if set(d) - allowed or not required <= set(d): raise UnsafeConfiguration('unknown or missing configuration field')
        for k in ('proxy_port', 'controller_port', 'gateway_port'):
            if type(d[k]) is not int or not (1 <= d[k] <= 65535): raise UnsafeConfiguration('invalid port '+k)
        if len({d['proxy_port'], d['controller_port'], d['gateway_port']}) != 3:
            raise UnsafeConfiguration('three ports must be distinct')
        if d['gateway_port'] != 17891 or d['proxy_port'] != 17892:
            raise UnsafeConfiguration('dedicated gateway 17891 and FlClash listener 17892 are required')
        try: ip = ipaddress.ip_address(d['approved_ip'])
        except (ValueError, TypeError): raise UnsafeConfiguration('approved_ip must be numeric')
        if not ip.is_global: raise UnsafeConfiguration('approved_ip must be a public address')
        if not isinstance(d['approved_node'], str) or not d['approved_node'].strip() or len(d['approved_node']) > 256 or d['approved_node'].upper() in ('DIRECT','PASS','REJECT','REJECT-DROP'):
            raise UnsafeConfiguration('invalid node name')
        if not isinstance(d['controller_secret'], str) or not d['controller_secret'] or len(d['controller_secret']) > 512:
            raise UnsafeConfiguration('controller secret required')
        for k in ('claude_exe','kiro_exe'):
            if not isinstance(d[k],str):raise UnsafeConfiguration('invalid executable path')
            if d[k] and ('\x00' in d[k] or '\n' in d[k]):raise UnsafeConfiguration('invalid executable path')
        if 'flclash_config_file' in d and not isinstance(d['flclash_config_file'],str):
            raise UnsafeConfiguration('invalid FlClash YAML path')
        if 'require_tun' in d and type(d['require_tun']) is not bool:
            raise UnsafeConfiguration('require_tun must be bool')
        return Settings(**d)

    @classmethod
    def read(cls, path):
        p=Path(path)
        if p.stat().st_size > 65536: raise UnsafeConfiguration('oversized configuration')
        def reject_duplicate(pairs):
            out={}
            for k,v in pairs:
                if k in out: raise UnsafeConfiguration('duplicate JSON field')
                out[k]=v
            return out
        return cls.from_dict(json.loads(p.read_text(encoding='utf-8-sig'),object_pairs_hook=reject_duplicate))


def _json_loopback(settings, route, timeout=1.5):
    if not route.startswith('/') or '://' in route: raise ValueError('route must be absolute path')
    url=f'http://127.0.0.1:{settings.controller_port}{route}'
    req=urllib.request.Request(url, headers={'Authorization':'Bearer '+settings.controller_secret})
    # Explicitly disable system-configured proxies, including proxy environment vars.
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req,timeout=timeout) as res:
        if res.status != 200: raise UnsafeConfiguration('controller response status')
        raw=res.read(524289)
        if len(raw)>524288: raise UnsafeConfiguration('controller response too large')
    obj=json.loads(raw)
    if not isinstance(obj,dict): raise UnsafeConfiguration('invalid controller response')
    return obj


def validate_controller(settings, fetch=_json_loopback):
    # The ordinary 7890 inbound obeys global routing, including DIRECT rules.
    # Require the existing 17892 port to be a listener bound to a concrete
    # approved leaf; otherwise exit without serving clients.
    try:
        validate_forced_listener(settings.flclash_config_file,settings.approved_node,settings.proxy_port)
    except (RoutePinError,OSError,UnicodeError,ValueError) as exc:
        raise UnsafeConfiguration('dedicated FlClash listener not verified') from exc
    # Do not parse 1,637 global routing rules or poll unrelated proxy groups.
    # This dedicated listener uses `proxy: <approved leaf>` and bypasses the
    # global rule table entirely (Mihomo inbound/listeners specification).
    cfg=fetch(settings,'/configs')
    if not isinstance(cfg,dict):
        raise UnsafeConfiguration('controller is unavailable')
    node=fetch(settings,'/proxies/'+urllib.parse.quote(settings.approved_node,safe=''))
    if str(node.get('type','')).upper() in ('DIRECT','REJECT','REJECT-DROP','PASS','COMPATIBLE','SELECTOR','URLTEST','FALLBACK','LOADBALANCE'):
        raise UnsafeConfiguration('selected proxy is not a concrete outbound node')
    if not node.get('type') or node.get('name',settings.approved_node)!=settings.approved_node:
        raise UnsafeConfiguration('approved node identity invalid')
    return True


def verify_egress(settings, probe=None):
    """Two independently hosted HTTPS IP witnesses, forced via FlClash's loopback HTTP proxy."""
    if probe is None:
        proxy=f'http://127.0.0.1:{settings.proxy_port}'
        ctx=ssl.create_default_context()
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({'http':proxy,'https':proxy}),urllib.request.HTTPSHandler(context=ctx))
        def probe(url):
            req=urllib.request.Request(url,headers={'User-Agent':'AI-Switcher-Lite/0.1'})
            with opener.open(req, timeout=4) as res:
                if res.status != 200: raise UnsafeConfiguration('IP witness HTTP status')
                return res.read(512).decode('ascii','strict').strip()
    for url in PROBES:
        raw=probe(url)
        try: observed=ipaddress.ip_address(raw)
        except (ValueError,TypeError): raise UnsafeConfiguration('invalid IP witness response')
        if str(observed)!=settings.approved_ip:
            raise UnsafeConfiguration('observed exit IP does not equal approved IP')
    return True


def is_lease_fresh(controller_at, egress_at, now=None):
    now=time.monotonic() if now is None else now
    return (controller_at is not None and egress_at is not None and
            0<=now-controller_at<7 and 0<=now-egress_at<35)
