"""Exercise the standalone STUN CLI with controlled loopback UDP responses."""
import argparse
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import threading

ROOT=Path(__file__).resolve().parents[1]
p=argparse.ArgumentParser()
p.add_argument('--bin',type=Path,default=ROOT/'build/bin')
p.add_argument('--out',type=Path,default=ROOT/'reports/stun-probe-tests.json')
a=p.parse_args()
peer=a.bin.resolve()/('p2p_peer.exe'if os.name=='nt'else'p2p_peer')
a.out.parent.mkdir(parents=True,exist_ok=True)
env={k.upper()if os.name=='nt'else k:v for k,v in os.environ.items()}
for name in ('P2P_ROOM_KEY','P2P_SIGNAL_TOKEN','P2P_TURN_USER','P2P_TURN_PASS'):
    env.pop(name,None)
results=[]


def invoke(args):
    cp=subprocess.run([str(peer),*args],env=env,stdin=subprocess.DEVNULL,
                      stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=15)
    text=cp.stdout.decode('utf-8',errors='replace')
    records=[]
    for line in text.splitlines():
        try:records.append(json.loads(line))
        except json.JSONDecodeError:pass
    return cp.returncode,records,text


def udp_case(mode):
    stop=threading.Event()
    server=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    server.bind(('127.0.0.1',0));server.settimeout(.2)
    port=server.getsockname()[1]
    other=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    other.bind(('127.0.0.1',0))
    count=[0]
    def serve():
        while not stop.is_set():
            try:request,client=server.recvfrom(2048)
            except socket.timeout:continue
            except OSError:break
            if len(request)<20:continue
            count[0]+=1
            if mode=='silent':continue
            transaction=request[8:20]
            if mode=='wrong_transaction':transaction=bytes([transaction[0]^1])+transaction[1:]
            cookie=0x2112a442
            mapped=bytes(x^y for x,y in zip(socket.inet_aton('203.0.113.25'),struct.pack('!I',cookie)))
            attribute=struct.pack('!HHBBH',0x0020,8,0,1,40000^(cookie>>16))+mapped
            response=struct.pack('!HHI',0x0101,len(attribute),cookie)+transaction+attribute
            if mode=='malformed':response=response[:22]
            try:(other if mode=='wrong_source'else server).sendto(response,client)
            except OSError:break
    thread=threading.Thread(target=serve,daemon=True);thread.start()
    try:
        code,records,text=invoke(['--stun-test','--stun',f'127.0.0.1:{port}','--bind','127.0.0.1','--timeout','1'])
        reports=[r['result']for r in records if r.get('event')=='stun_test_result']
        if len(reports)!=1 or count[0]==0:raise AssertionError('The CLI did not issue a real UDP Binding request')
        report=reports[0]
        if mode=='valid':
            if code!=0 or report['status']!='PASS' or not report['response_source_and_transaction_validated']:
                raise AssertionError('Valid Binding response was not accepted: '+text)
            if report['mappings'][0]['mapped_ip']!='203.0.113.25' or report['mappings'][0]['mapped_port']!=40000:
                raise AssertionError('XOR-mapped address/port differed from the wire response')
        else:
            if code!=2 or report['status']!='FAIL' or report['mappings']:
                raise AssertionError('Invalid/unanswered response accepted: '+mode+' '+text)
        return {'name':mode,'status':'PASS','exit':code,'binding_requests':count[0]}
    finally:
        stop.set();server.close();other.close();thread.join(timeout=1)


for mode in ('valid','silent','wrong_transaction','wrong_source','malformed'):
    results.append(udp_case(mode));print('PASS standalone_stun_'+mode,flush=True)
dns_result=a.out.parent/'stun-dns-failure.json'
dns_result.write_text('{"status":"PASS"}',encoding='utf-8')
code,records,text=invoke(['--stun-test','--stun','native-p2p-dns-test.invalid:3478','--timeout','1','--result',str(dns_result)])
if code!=1 or 'STUN DNS lookup failed'not in text:raise AssertionError('DNS error did not fail at the expected stage')
dns_report=json.loads(dns_result.read_text(encoding='utf-8'))
if dns_report.get('status')!='FAIL' or dns_report.get('stage')!='dns' or dns_report.get('mappings')!=[]:
    raise AssertionError('DNS failure left a stale/non-structured result file')
results.append({'name':'dns_failure','status':'PASS','exit':code})
code,records,text=invoke(['--stun-test','--role','answer'])
if code!=1 or 'Unknown option: --role'not in text:raise AssertionError('Standalone test silently accepted peer-only options')
results.append({'name':'peer_options_rejected','status':'PASS','exit':code})
report={'format':'NativeP2PStunProbeTests/v1','pass':True,'scope':'controlled loopback UDP replies; no Internet service required','tests':results}
a.out.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps({'pass':True,'cases':len(results),'report':str(a.out)},indent=2))
