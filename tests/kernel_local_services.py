import os as _os
_os.environ.setdefault('SLUICE_EXAMPLE_TOPOLOGY', '1')  # illustrative topology for tests only
"""Real TCP/UDP exception checks inside three disposable network namespaces."""
import copy
import json
import secrets
import subprocess
import time

from sluice.config import default_config
from sluice.policy import compile_nft
from sluice.system import Native


def main():
    native = Native()
    before = native.json(['ip', '-j', '-4', 'route', 'show', 'table', 'main'])
    tag = secrets.token_hex(3)
    names = {role: f'slls-{tag}-{role}' for role in ('r', 'c', 's')}
    created, processes, results = [], [], []
    router = Native(['ip', 'netns', 'exec', names['r']])
    selected = '02:00:00:00:00:02'
    config = default_config()
    config['settings']['local_services'] = [{'id':'7777777777777777','name':'Synthetic media',
        'address':'192.168.0.20','port':8096,'clients':[selected]}]

    def apply(value, leases=None):
        router.apply_nft(compile_nft(value, {selected:'192.168.50.2'} if leases is None else leases))

    def probe(port=8096, address='192.168.0.20', source='192.168.50.2', udp=False):
        code = '''import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM if sys.argv[4]=='udp' else socket.SOCK_STREAM)
s.bind((sys.argv[3],0));s.settimeout(.6)
try:
 if sys.argv[4]=='udp':s.sendto(b'probe',(sys.argv[1],int(sys.argv[2])))
 else:s.connect((sys.argv[1],int(sys.argv[2])));s.sendall(b'probe')
 print(s.recv(32).decode())
except OSError:print('BLOCKED')
finally:s.close()
'''
        return native.run(['ip','netns','exec',names['c'],'python3','-c',code,address,str(port),source,'udp' if udp else 'tcp']).stdout.strip()

    def check(name, actual, expected):
        results.append({'name':name,'passed':actual == expected,'actual':actual})
        if actual != expected:
            raise AssertionError(name)

    try:
        for namespace in names.values():
            native.run(['ip','netns','add',namespace]);created.append(namespace)
            native.run(['ip','-n',namespace,'link','set','lo','up'])
        for index, (role, rdev, raddress, paddress) in enumerate((
                ('c','wlan0','192.168.50.1/24','192.168.50.2/24'),
                ('s','eth0','192.168.0.10/24','192.168.0.20/24'))):
            left,right=f'ls{tag}{index}a',f'ls{tag}{index}b'
            native.run(['ip','link','add',left,'type','veth','peer','name',right])
            native.run(['ip','link','set',left,'netns',names['r']])
            native.run(['ip','link','set',right,'netns',names[role]])
            for namespace, old, new, address in ((names['r'],left,rdev,raddress),(names[role],right,'eth0',paddress)):
                native.run(['ip','-n',namespace,'link','set',old,'name',new])
                native.run(['ip','-n',namespace,'addr','add',address,'dev',new])
                native.run(['ip','-n',namespace,'link','set',new,'up'])
        native.run(['ip','-n',names['c'],'link','set','eth0','address',selected])
        native.run(['ip','-n',names['c'],'addr','add','192.168.50.3/24','dev','eth0'])
        native.run(['ip','-n',names['s'],'addr','add','192.168.0.206/24','dev','eth0'])
        native.run(['ip','-n',names['c'],'route','add','default','via','192.168.50.1'])
        router.run(['sysctl','-qw','net.ipv4.ip_forward=1'])
        server = '''import selectors,socket
selector=selectors.DefaultSelector()
for kind,port in [(socket.SOCK_STREAM,8096),(socket.SOCK_STREAM,8097),(socket.SOCK_DGRAM,8096)]:
 s=socket.socket(socket.AF_INET,kind);s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('0.0.0.0',port))
 if kind==socket.SOCK_STREAM:s.listen(8)
 selector.register(s,selectors.EVENT_READ,kind)
while True:
 for key,_ in selector.select():
  if key.data==socket.SOCK_DGRAM:
   data,peer=key.fileobj.recvfrom(32);key.fileobj.sendto(b'ALLOWED',peer)
  else:
   connection,_=key.fileobj.accept();connection.recv(32);connection.sendall(b'ALLOWED');connection.close()
'''
        process = subprocess.Popen(['ip','netns','exec',names['s'],'python3','-u','-c',server], stderr=subprocess.DEVNULL)
        processes.append(process);time.sleep(.2)
        closed=copy.deepcopy(config);closed['settings']['local_services']=[]
        apply(closed);check('private server blocked before exception',probe(),'BLOCKED')
        apply(config);check('selected device host TCP port allowed',probe(),'ALLOWED')
        check('other port remains blocked',probe(port=8097),'BLOCKED')
        check('UDP on same port remains blocked',probe(udp=True),'BLOCKED')
        check('other private host remains blocked',probe(address='192.168.0.206'),'BLOCKED')
        check('other source address remains blocked',probe(source='192.168.50.3'),'BLOCKED')
        native.run(['ip','-n',names['c'],'link','set','eth0','address','02:00:00:00:00:03'])
        check('wrong source MAC remains blocked',probe(),'BLOCKED')
        native.run(['ip','-n',names['c'],'link','set','eth0','address',selected])
        apply(config, leases={});check('missing lease never broadens access',probe(),'BLOCKED')
        blocked=copy.deepcopy(config)
        blocked['clients']=[{'id':'8888888888888888','mac':selected,'mode':'block','name':'Synthetic blocked client'}]
        apply(blocked);check('blocked device cannot bypass with local grant',probe(),'BLOCKED')
    finally:
        for process in processes:
            if process.poll() is None:
                process.terminate();process.wait(3)
        for namespace in reversed(created):
            native.run(['ip','netns','delete',namespace],check=False)
        after = native.json(['ip','-j','-4','route','show','table','main'])
        results.append({'name':'real host main routing table unchanged','passed':before == after})
        print(json.dumps({'isolated_local_service_tests':results},indent=2))
    if not all(item['passed'] for item in results):
        raise SystemExit(1)


if __name__ == '__main__':
    main()
