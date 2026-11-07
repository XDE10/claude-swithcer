import os,sys,unittest,time,random,ipaddress,tempfile,pathlib
sys.path.insert(0,os.path.abspath(os.path.join(os.path.dirname(__file__),'..','app')))
from policy import Settings, UnsafeConfiguration, validate_controller, verify_egress, is_lease_fresh,DOMAINS,PORT_RULES
from route_pin import validate_forced_listener,RoutePinError

BASE=dict(proxy_port=17892,controller_port=9090,gateway_port=17891,approved_ip='8.8.8.8',approved_node='safe_node',controller_secret='secret',claude_exe='',kiro_exe='',require_tun=True,flclash_config_file='')

def fetch(s,route):
    if route=='/configs':return {'mode':'rule','allow-lan':False,'tun':{'enable':True},'mixed-port':7890}
    if route=='/proxies/safe_node':return {'name':'safe_node','type':'Vless'}
    if route.startswith('/proxies/') :return {'now':'safe_node','all':['safe_node']}
    if route=='/rules':return {'rules': [dict(type='DOMAIN-SUFFIX',payload=d,proxy='Claude') for d in DOMAINS]+[dict(type='DST-PORT',payload=p,proxy='Claude') for p in PORT_RULES]}
    raise AssertionError(route)

class PolicyTest(unittest.TestCase):
    def setUp(self):
        self._tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.yaml=pathlib.Path(self._tmp.name)/'flclash.yaml'
        self.yaml.write_text('listeners:\n  - name: ai-switcher-lite-in\n    type: mixed\n    listen: 127.0.0.1\n    port: 17892\n    udp: false\n    proxy: safe_node\nmode: rule\n',encoding='utf-8')
        BASE['flclash_config_file']=str(self.yaml)
        self.s=Settings.from_dict(BASE)
    def test_valid(self):
        self.assertTrue(validate_controller(self.s,fetch));self.assertTrue(verify_egress(self.s,lambda u:'8.8.8.8'))
    def test_wrong_egress(self):
        with self.assertRaises(UnsafeConfiguration):verify_egress(self.s,lambda u:'1.1.1.1')
    def test_global_direct_rules_are_irrelevant_to_pinned_listener(self):
        # Direct global routes must never be consulted by this gateway.
        def routes_with_direct(s,r):
            if r=='/rules': raise AssertionError('global rules should not be queried')
            if r.startswith('/proxies/') and r!='/proxies/safe_node':
                raise AssertionError('global policy groups should not be queried')
            return fetch(s,r)
        self.assertTrue(validate_controller(self.s,routes_with_direct))
    def test_missing_or_wrong_leaf_rejected(self):
        def changed(s,r):
            x=fetch(s,r)
            if r=='/proxies/safe_node': x['type']='DIRECT'
            return x
        with self.assertRaises(UnsafeConfiguration):validate_controller(self.s,changed)
    def test_node_direct_rejected(self):
        def bad(s,r):
            obj=fetch(s,r)
            if r=='/proxies/safe_node':obj['type']='DIRECT'
            return obj
        with self.assertRaises(UnsafeConfiguration):validate_controller(self.s,bad)
    def test_stale(self):
        self.assertFalse(is_lease_fresh(0,0,35));self.assertTrue(is_lease_fresh(97,90,100))
    def test_ports(self):
        for k in ('proxy_port','controller_port','gateway_port'):
            for v in (0,65536,True,'7890',None,-1):
                c=dict(BASE);c[k]=v
                with self.assertRaises(UnsafeConfiguration):Settings.from_dict(c)
    def test_invalid_addr(self):
        for v in ('127.0.0.1','192.168.1.2','10.0.0.1','::1','203.0.113.1','localhost','example.com'):
            c=dict(BASE);c['approved_ip']=v
            with self.assertRaises(UnsafeConfiguration):Settings.from_dict(c)
    def test_listener_direct_or_group_rejected(self):
        for target in ('DIRECT','Claude','REJECT','missing_node'):
            self.yaml.write_text('listeners:\n  - name: ai-switcher-lite-in\n    type: mixed\n    listen: 127.0.0.1\n    port: 17892\n    udp: false\n    proxy: '+target+'\n')
            with self.assertRaises(UnsafeConfiguration):validate_controller(self.s,fetch)
    def test_listener_missing_or_wrong_port_rejected(self):
        for value in ('', 'listeners: []\n','listeners:\n  - name: ai-switcher-lite-in\n    type: mixed\n    listen: 127.0.0.1\n    port: 7890\n    udp: false\n    proxy: safe_node\n'):
            self.yaml.write_text(value)
            with self.assertRaises(UnsafeConfiguration):validate_controller(self.s,fetch)
    def test_listener_duplicate_and_ambiguous_yaml_rejected(self):
        valid=self.yaml.read_text()
        for bad in (valid+valid,valid.replace('proxy: safe_node','proxy: safe_node\n    proxy: DIRECT'),valid.replace('proxy: safe_node','proxy: *unsafe')):
            self.yaml.write_text(bad)
            with self.assertRaises((UnsafeConfiguration,RoutePinError)):validate_controller(self.s,fetch)
    def test_main_proxy_port_must_remain_dedicated(self):
        d=dict(BASE,proxy_port=7890)
        with self.assertRaises(UnsafeConfiguration):Settings.from_dict(d)

    def test_randomized_adversarial_config_1000(self):
        r=random.Random(20261106)
        for _ in range(1000):
            c=dict(BASE);k=r.choice(['proxy_port','controller_port','gateway_port','approved_ip','controller_secret','require_tun','approved_node'])
            c[k]=r.choice([None,True,False,-10,0,65536,[],{},'127.0.0.1','DIRECT', ''])
            try:
                valid=Settings.from_dict(c)
                self.assertEqual(valid.gateway_port,17891)
                self.assertEqual(valid.proxy_port,17892)
                self.assertNotEqual(valid.controller_port,valid.gateway_port)
            except UnsafeConfiguration: pass
    def test_lease_property_1000(self):
        r=random.Random(382)
        for _ in range(1000):
            now=r.uniform(10,1000);a=now-r.uniform(-2,20);b=now-r.uniform(-2,50)
            self.assertEqual(is_lease_fresh(a,b,now),0<=now-a<7 and 0<=now-b<35)

if __name__=='__main__':unittest.main()
