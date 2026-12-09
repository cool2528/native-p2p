"""Drive real peer processes through code copy/paste, without a signaling service."""
import argparse
import json
import os
from pathlib import Path
import queue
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
children=[];results=[];CASE_COUNT=9
BEGIN_O='-----BEGIN NATIVEP2P OFFER-----';END_O='-----END NATIVEP2P OFFER-----'
BEGIN_A='-----BEGIN NATIVEP2P ANSWER-----';END_A='-----END NATIVEP2P ANSWER-----'
DIAGNOSTIC_FIELDS=('check_send_attempts','check_send_errors','network_unreachable_errors',
                   'binding_requests_received','binding_requests_authenticated',
                   'check_responses_received','check_responses_authenticated','binding_auth_failures',
                   'candidate_pairs','failed_candidate_pairs','pac_timeout_ms','local_port')

class Peer:
    def __init__(self,role,label,extra=(),run_env=None):
        self.label=label;self.role=role;self.lines=queue.Queue();self.events=[];self.codes=[];self.credential_log=False
        self.result=a.out/(label+'.json')
        command=[str(a.bin/('p2p_peer'+suffix)),'--manual','--role',role,'--bind','127.0.0.1','--pairing-timeout','90','--timeout','60','--result',str(self.result),*map(str,extra)]
        self.input_fd=None
        if os.name!='nt':
            import fcntl,pty,termios
            self.input_fd,slave=pty.openpty()
            settings=termios.tcgetattr(slave)
            settings[3]=(settings[3]|termios.ICANON)&~termios.ECHO
            termios.tcsetattr(slave,termios.TCSANOW,settings)
            # Keep canonical input and exercise the portable 64-column code layout.
            fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack('HHHH',24,64,0,0))
            try:self.process=subprocess.Popen(command,env=run_env or env,stdin=slave,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,encoding='utf-8',errors='replace',bufsize=1)
            finally:os.close(slave)
        else:
            self.process=subprocess.Popen(command,env=run_env or env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,encoding='utf-8',errors='replace',bufsize=1)
        children.append(self.process)
        self.thread=threading.Thread(target=self.read,daemon=True);self.thread.start()
    def read(self):
        # Pairing codes remain in process memory. Never persist raw stdout, bearer codes or ICE passwords.
        for line in self.process.stdout:
            line=line.rstrip('\r\n');self.lines.put(line)
            if any(marker in line for marker in ('pwd="','password="','a=ice-pwd:','a=ice-ufrag:')):self.credential_log=True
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
    def event(self,name):
        return self.until(lambda line:line.startswith('{')and json.loads(line).get('event')==name)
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
    def input_eof(self):
        if self.input_fd is not None:self.send('\x04')
        else:self.process.stdin.close()
    def finish(self,expected=0):
        self.process.wait(timeout=25);self.thread.join(timeout=1)
        if self.process.returncode!=expected:raise RuntimeError(self.label+' unexpected exit '+str(self.process.returncode))
        safe=[record for record in self.events if record.get('event')not in ('manual_code',)]
        serialized=json.dumps(safe,indent=2)+'\n'
        if self.credential_log or any(marker in serialized for marker in ('NP2P1.','a=ice-pwd:','a=ice-ufrag:')):
            raise RuntimeError(self.label+' credential-bearing diagnostic output')
        (a.out/(self.label+'.events.json')).write_text(serialized,encoding='utf-8')
        if expected==0:
            data=json.loads(self.result.read_text(encoding='utf-8'))
            if data['status']!='PASS' or data['echo_verified']!=5 or data['peer_ping_unique']!=5 or not data['completion_handshake'] or not data['same_ice_socket'] or not data['completion_linger_served'] or not data['peer_application_ready'] or data['failure_reason']:
                raise RuntimeError(self.label+' incomplete manual data exchange')
            diagnostics=[row for row in safe if row.get('event')=='ice_diagnostics']
            if not diagnostics:raise RuntimeError(self.label+' missing ICE diagnostics')
            elapsed=-1
            for row in diagnostics:
                if row.get('role')!=self.role or row.get('phase')not in ('waiting_peer','exchanging','finishing') or row.get('elapsed_ms',-1)<elapsed:
                    raise RuntimeError(self.label+' invalid diagnostic phase or monotonic timestamp')
                elapsed=row['elapsed_ms']
                if any(not isinstance(row.get(field),int)or row[field]<0 for field in DIAGNOSTIC_FIELDS):
                    raise RuntimeError(self.label+' invalid diagnostic snapshot')
            final=data['check_diagnostics']
            if any(not isinstance(final.get(field),int)or final[field]<0 for field in DIAGNOSTIC_FIELDS):
                raise RuntimeError(self.label+' missing final diagnostic counters')
            if final['pac_timeout_ms']!=(39500 if self.role=='offer'else 90000):
                raise RuntimeError(self.label+' unexpected per-agent PAC timeout')
            if final['check_responses_authenticated']==0 or final['binding_requests_authenticated']==0:
                raise RuntimeError(self.label+' no authenticated ICE traffic counted')
            if final['local_port']!=int(data['local_candidate'].split()[5]):
                raise RuntimeError(self.label+' diagnostic port differs from selected socket')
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

def hold_alive(peers,seconds):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        if any(peer.process.poll()is not None for peer in peers):raise RuntimeError('A manual peer exited during the copy/import wait')
        time.sleep(min(.1,max(0,end-time.monotonic())))

def pair(label,extra=(),delay=0,stun=None,run_env=None,relay=False,wait_go=False,answer_eof=False):
    offer=Peer('offer',label+'-offer',extra,run_env)
    answer=Peer('answer',label+'-answer',[*extra,*(['--wait-go']if wait_go else[])],run_env)
    try:
        invite=offer.code(True);answer.send(invite);reply=answer.code(False)
        # Default answer starts ICE automatically on its original gathered socket.
        offer.event('manual_waiting_answer')
        answer.event('manual_waiting_go'if wait_go else'manual_waiting_peer')
        if not wait_go:answer.event('manual_connecting')
        if answer_eof:answer.input_eof()
        hold_started=time.monotonic();hold_alive((offer,answer),delay)
        if not wait_go and any(row.get('event')=='manual_waiting_go'for row in answer.events):
            raise RuntimeError('Default manual answer unexpectedly requires go')
        # Freeze evidence before importing the ANSWER: later selected pairs and
        # authenticated responses must never justify a shorter pre-import STUN span.
        pre_import_events={peer.role:list(peer.events)for peer in (offer,answer)}
        import_at=time.monotonic()
        offer.send(reply)
        if wait_go:answer.send('go\n')
        left=offer.finish();right=answer.finish()
        if relay and any(' typ relay'not in row['local_candidate']for row in (left,right)):raise RuntimeError('Manual relay-only did not select a local relay')
        counts={};stun_wait_by_role={}
        if stun:
            for port,timestamp in stun.observations:counts.setdefault(port,[]).append(timestamp)
            if len(counts)!=2:raise RuntimeError('Expected exactly two original STUN source ports')
            selected_ports={int(row['local_candidate'].split()[5])for row in(left,right)}
            if selected_ports!=set(counts):raise RuntimeError('Data candidate ports differ from the original STUN sockets')
            for peer,data in ((offer,left),(answer,right)):
                port=int(data['local_candidate'].split()[5])
                diagnostics=[row for row in peer.events if row.get('event')=='ice_diagnostics']
                if any(row['local_port']!=port for row in diagnostics):
                    raise RuntimeError(peer.label+' diagnostic port changed from the original STUN socket')
                waiting=[row for row in pre_import_events[peer.role]if row.get('event')=='ice_diagnostics'and row.get('phase')=='waiting_peer']
                elapsed=[row['elapsed_ms']for row in waiting]
                if len(waiting)<12 or max(elapsed)-min(elapsed)<60000:
                    raise RuntimeError('Periodic diagnostic snapshots did not span the delayed import')
                if any(row.get('event')=='manual_peer_ready'for row in pre_import_events[peer.role]):
                    raise RuntimeError('Application became ready before the delayed ANSWER import')
                early_selected=[];last_snapshot=None
                for row in pre_import_events[peer.role]:
                    if row.get('event')=='ice_diagnostics':last_snapshot=row
                    elif row.get('event')=='selected_pair':
                        selected_port=int(row['local'].split()[5])
                        if selected_port!=port:raise RuntimeError('Pre-import selected pair used a different local socket')
                        early_selected.append({'time_ms':row['time_ms'],'path':row['path'],'local_port':selected_port,
                                               'preceding_phase':last_snapshot['phase']if last_snapshot else None,
                                               'preceding_elapsed_ms':last_snapshot['elapsed_ms']if last_snapshot else None})
                queries=[timestamp for timestamp in counts[port]if timestamp<=import_at]
                if not queries:raise RuntimeError('No STUN query observed before ANSWER import')
                span=max(queries)-min(queries)
                authenticated=max(row['check_responses_authenticated']for row in waiting)
                sustained_stun=len(queries)>=3 and span>=55
                # libjuice can pause SERVER keepalives after selecting a pair and
                # use that pair for ICE consent/application sends instead. Accept
                # this only with this role's explicit pre-import selection AND an
                # authenticated response counted while still waiting for the peer.
                if not sustained_stun and not (early_selected and authenticated>0):
                    raise RuntimeError(peer.label+' short STUN span without pre-import selected-pair/authentication evidence')
                stun_wait_by_role[peer.role]={
                    'local_port':port,'stun_query_count':len(queries),'stun_query_span_seconds':round(span,3),
                    'stun_total_query_count':len(counts[port]),
                    'keepalive_mode':'stun_server'if sustained_stun else'selected_pair',
                    'waiting_peer_snapshot_count':len(waiting),'waiting_peer_first_elapsed_ms':min(elapsed),
                    'waiting_peer_last_elapsed_ms':max(elapsed),'waiting_peer_span_ms':max(elapsed)-min(elapsed),
                    'waiting_peer_authenticated_responses':authenticated,'pre_import_selected_pairs':early_selected,
                    'copy_wait_seconds':round(import_at-hold_started,3),'alive_through_import':True,
                    'application_ready_before_import':False,'final_echo_verified':data['echo_verified'],
                    'final_completion_handshake':data['completion_handshake'],
                    'diagnostic_local_ports':sorted({row['local_port']for row in diagnostics})}
        return {'roles':['offer','answer'],'echo_verified':[left['echo_verified'],right['echo_verified']],'paths':[left['path'],right['path']],'pairing_wait_seconds':delay,'actual_copy_wait_seconds':round(import_at-hold_started,3),'both_alive_during_wait':True,'stun_source_count':len(counts),'stun_wait_by_role':stun_wait_by_role,'signaling_processes':0,'code_line_limit':64,'wait_go':wait_go,'answer_stdin_eof':answer_eof,'pac_timeout_ms':[left['check_diagnostics']['pac_timeout_ms'],right['check_diagnostics']['pac_timeout_ms']]}
    finally:offer.close();answer.close()

try:
    case('manual_two_process_no_stun',lambda:pair('direct',['--no-stun','--verbose']))
    stun=LocalStun()
    try:case('manual_stun_socket_survives_65_second_copy_wait',lambda:pair('delayed',['--stun',f'127.0.0.1:{stun.port}'],65,stun))
    finally:stun.close()
    case('manual_explicit_wait_go_compatibility',lambda:pair('wait-go',['--no-stun'],wait_go=True))
    def bad_offer(reorder=False):
        label='reordered'if reorder else'bad'
        offer=Peer('offer',label+'-offer-source',['--no-stun']);answer=Peer('answer',label+'-offer-recipient',['--no-stun'])
        try:
            code=offer.code(True);lines=code.splitlines()
            if reorder:
                if len(lines)<5 or lines[2]==lines[3]:raise RuntimeError('Insufficient distinct code lines for reorder test')
                lines[2],lines[3]=lines[3],lines[2]
            else:
                position=next(i for i,line in enumerate(lines)if line.startswith('NP2P1.O.'));line=lines[position];lines[position]=line[:12]+('A'if line[12]!='A'else'B')+line[13:]
            answer.send('\n'.join(lines)+'\n');answer.finish(1)
            return {'reordered_offer_rejected':True}if reorder else{'corrupted_offer_rejected':True}
        finally:offer.close();answer.close()
    case('manual_tampered_offer_rejected',bad_offer)
    case('manual_reordered_offer_rejected',lambda:bad_offer(True))
    def wrong_session():
        one=Peer('offer','session-one',['--no-stun']);two=Peer('offer','session-two',['--no-stun']);answer=Peer('answer','session-answer',['--no-stun'])
        try:
            one.code(True);other=two.code(True);answer.send(other);reply=answer.code(False);one.send(reply);one.finish(1);return {'answer_from_different_session_rejected':True}
        finally:one.close();two.close();answer.close()
    case('manual_wrong_session_answer_rejected',wrong_session)
    def eof_case():
        answer=Peer('answer','input-eof',['--no-stun'])
        try:
            answer.input_eof();answer.finish(1);return {'eof_rejected':True}
        finally:answer.close()
    case('manual_eof_before_code',eof_case)
    case('manual_data_stdin_eof_keeps_waiting',lambda:pair('data-eof',['--no-stun'],delay=1,answer_eof=True))
    def quit_case():
        for command in ('q','quit'):
            offer=Peer('offer','quit-source-'+command,['--no-stun']);answer=Peer('answer','quit-answer-'+command,['--no-stun'])
            try:
                answer.send(offer.code(True));answer.code(False);answer.event('manual_waiting_peer');answer.event('manual_connecting')
                # Old go and leftover empty lines are consumed without changing the wait.
                answer.send('\n\ngo\n');hold_alive((offer,answer),.2);answer.send(command+'\n');answer.finish(1)
                result=json.loads(answer.result.read_text(encoding='utf-8'))
                if result['status']!='FAIL' or 'cancelled'not in result.get('error','') or result.get('check_diagnostics')is None:
                    raise RuntimeError('Manual quit did not produce a bounded diagnostic result')
                offer.event('manual_waiting_answer');offer.send(command+'\n');offer.finish(1)
                source_result=json.loads(offer.result.read_text(encoding='utf-8'))
                if 'cancelled'not in source_result.get('error',''):
                    raise RuntimeError('Manual code-input quit did not report cancellation')
            finally:offer.close();answer.close()
        return {'q_and_quit_exit':True,'code_input_quit_exit':True,'legacy_go_and_empty_lines_consumed':True}
    case('manual_data_quit_commands',quit_case)
finally:
    for child in children:
        if child.poll()is None:child.terminate();child.wait(timeout=3)
    report={'format':'NativeP2PManualIntegration/v1','pass':len(results)==CASE_COUNT,'scope':'real loopback ICE processes and pasted bearer codes; no broker, no Internet NAT success claim','tests':results,'children_running':sum(child.poll()is None for child in children)}
    (a.out/'results.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
if len(results)!=CASE_COUNT:raise SystemExit(1)
