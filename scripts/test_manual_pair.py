"""Drive real peer processes through code copy/paste, without a signaling service."""
import argparse
import json
import os
from pathlib import Path
import queue
import secrets
import socket
import struct
import subprocess
import threading
import time

ROOT=Path(__file__).resolve().parents[1]
p=argparse.ArgumentParser()
p.add_argument('--bin',type=Path,default=ROOT/'build/bin')
p.add_argument('--out',type=Path,default=ROOT/'reports/manual-tests')
a=p.parse_args();a.bin=a.bin.resolve();a.out=a.out.resolve();a.out.mkdir(parents=True,exist_ok=True)
suffix='.exe'if os.name=='nt'else''
env={k.upper()if os.name=='nt'else k:v for k,v in os.environ.items()}
for name in ('P2P_ROOM_KEY','P2P_SIGNAL_TOKEN'):env.pop(name,None)
children=[];results=[]
BEGIN_O='-----BEGIN NATIVEP2P OFFER-----';END_O='-----END NATIVEP2P OFFER-----'
BEGIN_A='-----BEGIN NATIVEP2P ANSWER-----';END_A='-----END NATIVEP2P ANSWER-----'

class Peer:
    def __init__(self,role,label,extra=(),run_env=None):
        self.label=label;self.lines=queue.Queue();self.events=[];self.codes=[]
        self.result=a.out/(label+'.json')
        command=[str(a.bin/('p2p_peer'+suffix)),'--manual','--role',role,'--bind','127.0.0.1','--pairing-timeout','90','--timeout','15','--result',str(self.result),*map(str,extra)]
        self.input_fd=None
        if os.name!='nt':
            import pty,termios
            self.input_fd,slave=pty.openpty()
            settings=termios.tcgetattr(slave)
            settings[3]&=~termios.ECHO  # Keep canonical line input, but do not echo bearer codes into logs.
            termios.tcsetattr(slave,termios.TCSANOW,settings)
            try:self.process=subprocess.Popen(command,env=run_env or env,stdin=slave,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,encoding='utf-8',errors='replace',bufsize=1)
            finally:os.close(slave)
        else:
            self.process=subprocess.Popen(command,env=run_env or env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,encoding='utf-8',errors='replace',bufsize=1)
        children.append(self.process)
        self.thread=threading.Thread(target=self.read,daemon=True);self.thread.start()
    def read(self):
        # Pairing codes remain in process memory. Never persist bearer codes or ICE passwords.
        for line in self.process.stdout:
            line=line.rstrip('\r\n');self.lines.put(line)
            try:self.events.append(json.loads(line))
            except json.JSONDecodeError:pass
        self.lines.put(None)
    def until(self,predicate,seconds=10):
        end=time.monotonic()+seconds
        while time.monotonic()<end:
            try:line=self.lines.get(timeout=max(.01,end-time.monotonic()))
            except queue.Empty:break
            if line is None:raise RuntimeError(self.label+' exited before the expected prompt')
            if predicate(line):return line
        raise RuntimeError(self.label+' prompt deadline')
    def code(self,offer):
        begin,end=(BEGIN_O,END_O)if offer else(BEGIN_A,END_A)
        self.until(lambda line:line==begin)
        body=[]
        while True:
            line=self.until(lambda _:True)
            if line==end:break
            if line.startswith('{'):raise RuntimeError('A log was appended inside a pairing code block')
            if len(line)>64:raise RuntimeError('Pairing code line exceeds portable terminal width')
            body.append(line)
        code=begin+'\n'+'\n'.join(body)+'\n'+end+'\n';self.codes.append(code);return code
    def send(self,text):
        if self.input_fd is not None:
            data=text.encode('utf-8')
            while data:data=data[os.write(self.input_fd,data):]
        else:self.process.stdin.write(text);self.process.stdin.flush()
    def finish(self,expected=0):
        self.process.wait(timeout=25);self.thread.join(timeout=1)
        if self.process.returncode!=expected:raise RuntimeError(self.label+' unexpected exit '+str(self.process.returncode))
        safe=[record for record in self.events if record.get('event')not in ('manual_code',)]
        (a.out/(self.label+'.events.json')).write_text(json.dumps(safe,indent=2)+'\n',encoding='utf-8')
        if expected==0:
            data=json.loads(self.result.read_text(encoding='utf-8'))
            if data['status']!='PASS' or data['echo_verified']!=5 or data['peer_ping_unique']!=5 or not data['completion_handshake'] or not data['same_ice_socket'] or not data['completion_linger_served']:
                raise RuntimeError(self.label+' incomplete manual data exchange')
            return data
        return safe
    def close(self):
        if self.process.poll()is None:
            self.process.terminate()
            try:self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:self.process.kill();self.process.wait(timeout=3)
        self.thread.join(timeout=1)
        if self.input_fd is not None:os.close(self.input_fd);self.input_fd=None

class LocalStun:
    def __init__(self):
        self.socket=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);self.socket.bind(('127.0.0.1',0));self.socket.settimeout(.2)
        self.port=self.socket.getsockname()[1];self.observations=[];self.stop=False
        self.thread=threading.Thread(target=self.serve,daemon=True);self.thread.start()
    def serve(self):
        while not self.stop:
            try:data,peer=self.socket.recvfrom(2048)
            except socket.timeout:continue
            except OSError:return
            if len(data)<20 or data[:2]!=b'\x00\x01' or data[4:8]!=struct.pack('!I',0x2112a442):continue
            self.observations.append((peer[1],time.monotonic()))
            address=bytes(x^y for x,y in zip(socket.inet_aton(peer[0]),data[4:8]))
            attribute=struct.pack('!HHBBH',0x20,8,0,1,peer[1]^0x2112)+address
            try:self.socket.sendto(struct.pack('!HHI',0x101,len(attribute),0x2112a442)+data[8:20]+attribute,peer)
            except OSError:return
    def close(self):self.stop=True;self.socket.close();self.thread.join(timeout=1)

def case(name,fn):
    begin=time.monotonic();evidence=fn();results.append({'name':name,'status':'PASS','seconds':round(time.monotonic()-begin,2),'evidence':evidence});print('PASS '+name,flush=True)

def pair(label,extra=(),delay=0,stun=None,run_env=None,relay=False):
    offer=Peer('offer',label+'-offer',extra,run_env);answer=Peer('answer',label+'-answer',extra,run_env)
    try:
        invite=offer.code(True);answer.send(invite);reply=answer.code(False)
        if delay:time.sleep(delay)
        # Wait for the application prompts, not arbitrary process startup sleeps.
        offer.until(lambda s:'manual_waiting_answer'in s);answer.until(lambda s:'manual_waiting_go'in s)
        offer.send(reply);answer.send('go\n')
        left=offer.finish();right=answer.finish()
        if relay and any(' typ relay'not in row['local_candidate']for row in (left,right)):raise RuntimeError('Manual relay-only did not select a local relay')
        counts={}
        if stun:
            for port,timestamp in stun.observations:counts.setdefault(port,[]).append(timestamp)
            if len(counts)!=2 or any(len(v)<3 or max(v)-min(v)<25 for v in counts.values()):raise RuntimeError('Same-socket STUN keepalives did not span the manual wait')
            selected_ports={int(row['local_candidate'].split()[5])for row in(left,right)}
            if selected_ports!=set(counts):raise RuntimeError('Data candidate ports differ from the kept-alive STUN sockets')
        return {'roles':['offer','answer'],'echo_verified':[left['echo_verified'],right['echo_verified']],'paths':[left['path'],right['path']],'pairing_wait_seconds':delay,'stun_source_count':len(counts),'signaling_processes':0,'code_line_limit':64}
    finally:offer.close();answer.close()

try:
    case('manual_two_process_no_stun',lambda:pair('direct',['--no-stun']))
    stun=LocalStun()
    try:case('manual_stun_socket_survives_41_second_copy_wait',lambda:pair('delayed',['--stun',f'127.0.0.1:{stun.port}'],41,stun))
    finally:stun.close()
    def bad_offer():
        offer=Peer('offer','bad-offer-source',['--no-stun']);answer=Peer('answer','bad-offer-recipient',['--no-stun'])
        try:
            code=offer.code(True);lines=code.splitlines();position=next(i for i,line in enumerate(lines)if line.startswith('NP2P1.O.'));line=lines[position];lines[position]=line[:12]+('A'if line[12]!='A'else'B')+line[13:]
            answer.send('\n'.join(lines)+'\n');answer.finish(1);return {'corrupted_offer_rejected':True}
        finally:offer.close();answer.close()
    case('manual_tampered_offer_rejected',bad_offer)
    def wrong_session():
        one=Peer('offer','session-one',['--no-stun']);two=Peer('offer','session-two',['--no-stun']);answer=Peer('answer','session-answer',['--no-stun'])
        try:
            one.code(True);other=two.code(True);answer.send(other);reply=answer.code(False);one.send(reply);one.finish(1);return {'answer_from_different_session_rejected':True}
        finally:one.close();two.close();answer.close()
    case('manual_wrong_session_answer_rejected',wrong_session)
    def eof_case():
        answer=Peer('answer','input-eof',['--no-stun'])
        try:
            if answer.input_fd is not None:answer.send('\x04')
            else:answer.process.stdin.close()
            answer.finish(1);return {'eof_rejected':True}
        finally:answer.close()
    case('manual_eof_before_code',eof_case)
finally:
    for child in children:
        if child.poll()is None:child.terminate();child.wait(timeout=3)
    report={'format':'NativeP2PManualIntegration/v1','pass':len(results)==5,'scope':'real loopback ICE processes and pasted bearer codes; no broker, no Internet NAT success claim','tests':results,'children_running':sum(child.poll()is None for child in children)}
    (a.out/'results.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
if len(results)!=5:raise SystemExit(1)
