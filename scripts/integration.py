"""Real loopback processes: direct ICE, same-socket STUN, TURN, TLS and negatives.
Only owned children and localhost listeners are started. Secrets stay in child
process environments; reports contain no keys, SDP passwords, or bearer tokens.
"""
import argparse
import json
import os
from pathlib import Path
import secrets
import socket
import struct
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser()
parser.add_argument('--bin', type=Path, default=ROOT / 'build/bin')
parser.add_argument('--out', type=Path, default=ROOT / 'reports/integration')
parser.add_argument('--openssl', default=r'C:\Program Files\Git\usr\bin\openssl.exe' if os.name == 'nt' else 'openssl')
a = parser.parse_args()
a.bin = a.bin.resolve(); a.out = a.out.resolve(); a.out.mkdir(parents=True, exist_ok=True)
ENV = {k.upper() if os.name == 'nt' else k:v for k,v in os.environ.items()}
ENV.update(P2P_ROOM_KEY=secrets.token_hex(32), P2P_SIGNAL_TOKEN=secrets.token_hex(24), P2P_TURN_USER='integration', P2P_TURN_PASS=secrets.token_hex(24))
suffix = '.exe' if os.name == 'nt' else ''
children = []
results = []

def executable(name):
    p = a.bin / (name + suffix)
    if not p.is_file(): raise RuntimeError('Missing executable: ' + str(p))
    return str(p)

def launch(name, args, label, env=None):
    stdout = open(a.out / (label+'.stdout.log'), 'wb')
    stderr = open(a.out / (label+'.stderr.log'), 'wb')
    p = subprocess.Popen([executable(name)] + list(map(str,args)), env=env or ENV, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr)
    children.append((p,stdout,stderr,label))
    return p

def stop(p):
    if p.poll() is None:
        p.terminate()
        try: p.wait(timeout=3)
        except subprocess.TimeoutExpired: p.kill(); p.wait(timeout=3)

def tcp_port():
    with socket.socket() as s: s.bind(('127.0.0.1',0)); return s.getsockname()[1]

def udp_port():
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s: s.bind(('127.0.0.1',0)); return s.getsockname()[1]

def listening(port,p):
    end=time.monotonic()+6
    while time.monotonic()<end:
        if p.poll() is not None: raise RuntimeError('Listener exited: '+str(p.returncode))
        try:
            with socket.create_connection(('127.0.0.1',port),timeout=.2): return
        except OSError: time.sleep(.05)
    raise RuntimeError('Listener startup deadline')

def save():
    data={'format':'NativeP2PIntegration/v1','scope':'real localhost OS processes and UDP/TLS sockets; no CGNAT or Internet success-rate claim','tests':results,'pass':all(r['status']=='PASS'for r in results),'children':[{'pid':p.pid,'label':label,'running':p.poll() is None,'exit':p.poll()} for p,_,_,label in children]}
    (a.out/'results.json').write_text(json.dumps(data,indent=2)+'\n',encoding='utf-8')

def case(name,fn):
    start=time.monotonic()
    try:
        evidence=fn();results.append({'name':name,'status':'PASS','seconds':round(time.monotonic()-start,3),'evidence':evidence})
        print('PASS '+name,flush=True)
    except Exception as e:
        results.append({'name':name,'status':'FAIL','seconds':round(time.monotonic()-start,3),'error':str(e)})
        print('FAIL '+name+': '+str(e),flush=True)
    save()

try:
    certdir=a.out/'ephemeral-tls';certdir.mkdir(exist_ok=True)
    cert=certdir/'localhost.crt';key=certdir/'localhost.key'
    request_config=ROOT/'config/openssl.cnf'
    cmd=[a.openssl,'req','-config',str(request_config),'-x509','-newkey','rsa:2048','-noenc','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost,IP:127.0.0.1','-keyout',str(key),'-out',str(cert)]
    with open(a.out/'cert-generation.log','wb') as log:
        subprocess.run(cmd,env=ENV,stdin=subprocess.DEVNULL,stdout=log,stderr=log,check=True,timeout=15)
    unrelated_cert=certdir/'unrelated.crt';unrelated_key=certdir/'unrelated.key'
    with open(a.out/'unrelated-cert-generation.log','wb') as log:
        subprocess.run([a.openssl,'req','-config',str(request_config),'-x509','-newkey','rsa:2048','-noenc','-days','1','-subj','/CN=Unrelated-Test-CA','-addext','basicConstraints=critical,CA:TRUE','-keyout',str(unrelated_key),'-out',str(unrelated_cert)],env=ENV,stdin=subprocess.DEVNULL,stdout=log,stderr=log,check=True,timeout=15)
    plain_port,tls_port=tcp_port(),tcp_port()
    while tls_port==plain_port: tls_port=tcp_port()
    plain=launch('p2p_signal',['--plain','--bind','127.0.0.1','--port',plain_port,'--seconds',120],'broker-plain');listening(plain_port,plain)
    tls=launch('p2p_signal',['--bind','127.0.0.1','--port',tls_port,'--cert',cert,'--key',key,'--seconds',120],'broker-tls');listening(tls_port,tls)
    stun_ports=[];stun_processes=[]
    for i in range(3):
        port=udp_port()
        while port in stun_ports: port=udp_port()
        stun_ports.append(port);stun_processes.append(launch('p2p_ice_server',['--bind','127.0.0.1','--port',port,'--seconds',120],f'ice-server-{i}'))
    time.sleep(.25)
    if any(p.poll() is not None for p in stun_processes): raise RuntimeError('ICE test server exited')

    def pair(label,tls_enabled=False,full=False,relay=False):
        room=label+'-'+secrets.token_hex(4)
        common=['--signal',f'127.0.0.1:{tls_port if tls_enabled else plain_port}','--room',room,'--mode','full'if full else'lite','--bind','127.0.0.1','--rounds','5','--timeout','18']
        common+=['--ca',cert,'--server-name','localhost']if tls_enabled else['--plain']
        if full:
            for port in stun_ports: common+=['--stun',f'127.0.0.1:{port}']
        if relay: common+=['--turn',f'127.0.0.1:{stun_ports[0]}','--relay-only']
        ap=a.out/(label+'-offer.json');bp=a.out/(label+'-answer.json')
        offer=launch('p2p_peer',common+['--role','offer','--result',ap],label+'-offer')
        answer=launch('p2p_peer',common+['--role','answer','--result',bp],label+'-answer')
        try:
            offer.wait(timeout=24);answer.wait(timeout=24)
            if offer.returncode or answer.returncode: raise RuntimeError(f'peer exits {offer.returncode}/{answer.returncode}; inspect {label} logs')
            rr=[json.loads(p.read_text(encoding='utf-8'))for p in (ap,bp)]
            if any(r['status']!='PASS' or r['echo_verified']!=5 or r['encrypted_data']!='AES-256-GCM'for r in rr): raise RuntimeError('Bad peer result')
            if any(r['path']!=('relay'if relay else'direct')for r in rr): raise RuntimeError('Selected path differs from tested mode')
            if any(not r.get('completion_handshake') for r in rr): raise RuntimeError('Two-sided completion ACK missing')
            if relay and any(' typ relay' not in r['local_candidate'] for r in rr): raise RuntimeError('Relay-only selected local candidate is not relayed')
            if full and any(r['stun_mapping_count']!=3 for r in rr): raise RuntimeError('Same-socket 3-server samples missing')
            return {'reports':[ap.name,bp.name],'selected_paths':[r['path']for r in rr],'echo_counts':[r['echo_verified']for r in rr],'mapping_counts':[r['stun_mapping_count']for r in rr]}
        finally: stop(offer);stop(answer)
    case('two_process_direct_lite',lambda:pair('direct-lite'))
    case('two_process_direct_full_three_stun',lambda:pair('direct-full',full=True))
    case('two_process_tls_direct_full',lambda:pair('tls-full',tls_enabled=True,full=True))
    case('two_process_forced_turn_relay',lambda:pair('turn-relay',relay=True))

    def linear_prediction_fixture():
        held=[];port=None
        for _ in range(64):
            try:
                selected=udp_port()
                if selected<1028:continue
                for value in range(selected-3,selected+1):
                    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('127.0.0.1',value));held.append(s)
                port=selected;break
            except OSError:
                for s in held:s.close()
                held=[]
        if port is None:raise RuntimeError('Could not reserve synthetic endpoint group')
        room='linear-fixture-'+secrets.token_hex(4);out_peer=a.out/'linear-main.json';out_fixture=a.out/'linear-fixture.json'
        parent=None;fixture=None
        try:
            held.pop().close()  # Release only the real fixture port; reserve the three fake observations.
            fixture=launch('p2p_prediction_fixture',['--plain','--signal',f'127.0.0.1:{plain_port}','--room',room,'--ice-port',port,'--result',out_fixture],'linear-fixture')
            parent=launch('p2p_peer',['--role','offer','--room',room,'--plain','--signal',f'127.0.0.1:{plain_port}','--mode','full','--linear-budget','1','--bind','127.0.0.1','--timeout','18','--rounds','5','--result',out_peer],'linear-main')
            parent.wait(timeout=24);fixture.wait(timeout=24)
            if parent.returncode or fixture.returncode:raise RuntimeError(f'Prediction fixture exits {parent.returncode}/{fixture.returncode}')
            p=json.loads(out_peer.read_text(encoding='utf-8'));f=json.loads(out_fixture.read_text(encoding='utf-8'))
            if p['status']!='PASS' or p['prediction_candidates_added']!=1 or not p['completion_handshake'] or p['echo_verified']!=5:raise RuntimeError('Main peer did not verify a nonempty predicted-candidate connection')
            if not f['synthetic_mapping_profile'] or not f['real_loopback_ice'] or f['parent_candidates_installed']!=0 or f['received_echo']!=5:raise RuntimeError('Prediction fixture did not establish the required test conditions')
            log=(a.out/'linear-main.stdout.log').read_text(encoding='utf-8')
            if '"kind":"linear"'not in log:raise RuntimeError('Main did not classify the synthetic profile as linear')
            return {'main_report':out_peer.name,'fixture_report':out_fixture.name,'predicted_candidates_added':1,'synthetic_mapping_profile':True,'real_loopback_ice':True,'public_nat_simulated':False}
        finally:
            if parent:stop(parent)
            if fixture:stop(fixture)
            for s in held:s.close()
    case('main_peer_nonempty_linear_prediction',linear_prediction_fixture)

    def wrong_key():
        room='wrongkey-'+secrets.token_hex(4);base=['--plain','--signal',f'127.0.0.1:{plain_port}','--room',room,'--bind','127.0.0.1','--timeout','6']
        wrong=dict(ENV);wrong['P2P_ROOM_KEY']=secrets.token_hex(32)
        p=launch('p2p_peer',base+['--role','offer'],'wrongkey-offer');q=launch('p2p_peer',base+['--role','answer'],'wrongkey-answer',wrong)
        try:
            p.wait(timeout=9);q.wait(timeout=9)
            if p.returncode!=1 or q.returncode!=1:raise RuntimeError('Room key mismatch did not fail closed')
            logs=[(a.out/(n+'.stdout.log')).read_text(encoding='utf-8')for n in ('wrongkey-offer','wrongkey-answer')]
            if any('Peer room-key authentication failed'not in text for text in logs):raise RuntimeError('Wrong failure stage for key mismatch')
            return {'peer_exits':[p.returncode,q.returncode],'ice_started':False}
        finally:stop(p);stop(q)
    case('peer_psk_mismatch',wrong_key)

    def negative_peer(label,extra,env=None,needle=None):
        p=launch('p2p_peer',['--role','offer','--room',label,'--signal',f'127.0.0.1:{tls_port}','--timeout','5']+list(map(str,extra)),label,env)
        try:
            p.wait(timeout=12)
            if p.returncode!=1:raise RuntimeError('Negative case did not return 1')
            text=(a.out/(label+'.stdout.log')).read_text(encoding='utf-8')
            if needle and needle not in text:raise RuntimeError('Unexpected failure stage')
            if 'peer_authenticated' in text:raise RuntimeError('Negative handshake case reached authenticated ICE stage')
            return {'exit':p.returncode,'log':label+'.stdout.log'}
        finally:stop(p)
    case('tls_hostname_mismatch',lambda:negative_peer('wrong-host',['--ca',cert,'--server-name','not-localhost.invalid'],needle='verify'))
    case('tls_untrusted_certificate',lambda:negative_peer('untrusted',['--ca',unrelated_cert,'--server-name','localhost'],needle='verify'))
    wrong_token_env=dict(ENV);wrong_token_env['P2P_SIGNAL_TOKEN']=secrets.token_hex(24)
    case('broker_wrong_token',lambda:negative_peer('wrong-token',['--ca',cert,'--server-name','localhost'],wrong_token_env,'AUTH_FAILED'))

    def absent_peer():
        p=launch('p2p_peer',['--role','offer','--room','no-peer','--plain','--signal',f'127.0.0.1:{plain_port}','--timeout','3'],'absent-peer')
        try:
            begin=time.monotonic();p.wait(timeout=7)
            if p.returncode!=1:raise RuntimeError('Missing peer did not expire')
            return {'exit':p.returncode,'elapsed_seconds':round(time.monotonic()-begin,2)}
        finally:stop(p)
    case('missing_peer_deadline',absent_peer)

    def turn_auth_failure():
        room='turn-denied-'+secrets.token_hex(4)
        wrong={name:(value+'-different' if name.endswith('_TURN_PASS') else value) for name,value in ENV.items()}
        base=['--plain','--signal',f'127.0.0.1:{plain_port}','--room',room,'--mode','lite','--bind','127.0.0.1','--relay-only','--turn',f'127.0.0.1:{stun_ports[0]}','--timeout','5']
        p=launch('p2p_peer',base+['--role','offer'],'turn-denied-offer',wrong);q=launch('p2p_peer',base+['--role','answer'],'turn-denied-answer',wrong)
        try:
            p.wait(timeout=9);q.wait(timeout=9)
            if p.returncode not in (1,2) or q.returncode not in (1,2):raise RuntimeError('TURN authentication failure did not fail closed')
            for label in ('turn-denied-offer','turn-denied-answer'):
                text=(a.out/(label+'.stdout.log')).read_text(encoding='utf-8')
                if '"path":"direct"'in text or '"status":"PASS"'in text:raise RuntimeError('Relay-only fell back to direct after TURN denial')
            return {'peer_exits':[p.returncode,q.returncode],'direct_fallback':False}
        finally:stop(p);stop(q)
    case('relay_only_turn_auth_failure_no_direct',turn_auth_failure)

finally:
    for p,stdout,stderr,label in reversed(children):
        stop(p);stdout.close();stderr.close()
    # Private test certificate key is deliberately not part of any deliverable.
    save()
if not results or not all(r['status']=='PASS'for r in results):raise SystemExit(1)
