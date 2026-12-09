#!/usr/bin/env python3
"""Execute the resident TCP reset boundary in 16 KiB with synthetic NIC/tick leaves.

Checksums, parser, receive loop, transmitted frames and 3c501 fallback execute
emitted product bytes. This is not a provider, physical entropy or clock gate.
"""
from pathlib import Path
from types import SimpleNamespace
import argparse,hashlib,importlib.util,json,random,struct,sys
from unicorn import Uc,UC_ARCH_X86,UC_MODE_16,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.x86_const import *
ROOT=Path(__file__).resolve().parents[1]
ap=argparse.ArgumentParser(description=__doc__)
ap.add_argument('--core',type=Path,default=ROOT/'build/ibm_pc_5150/SEED.SYS')
ap.add_argument('--listing',type=Path,default=ROOT/'build/ibm_pc_5150/SEED.SYS.lst')
ap.add_argument('--driver',type=Path,default=ROOT/'build/ibm_pc_5150/drivers/3C501.DRV')
ap.add_argument('--json-out',type=Path,required=True)
a=ap.parse_args()
def module(name,path):
 spec=importlib.util.spec_from_file_location(name,path);obj=importlib.util.module_from_spec(spec);sys.modules[name]=obj;spec.loader.exec_module(obj);return obj
D=module('tcp_reset_dispatch',ROOT/'tools/check-tls13-core-dispatch.py')
L=module('tcp_reset_layout',ROOT/'tools/check-layout.py')
S=L.parse_equates([ROOT/'targets/ibm_pc_5150/boot/core/layout.inc',ROOT/'targets/ibm_pc_5150/boot/core/data.inc'])
R=SimpleNamespace(D=D);RETURN=0x04f0;RX=0x0540;FALLBACK=0x0542
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
inputs={'candidate':dict(core=a.core.read_bytes(),listing=a.listing.read_text())}
D.assert_callback_map('TCP reset',inputs['candidate']['listing'])
resolve=D.resolve_symbol;cache={}
def cached(listing,name):
 if name not in cache:cache[name]=resolve(listing,name)
 return cache[name]
D.resolve_symbol=cached
SERVER=b'\xc0\x00\x02\x01';CLIENT=b'\xc0\x00\x02\x02';PORT=49152;SEQ=0x11223344
def checksum(data):
    if len(data)%2:data+=b'\0'
    total=sum(struct.unpack('>'+str(len(data)//2)+'H',data))
    while total>>16:total=(total&65535)+(total>>16)
    return (~total)&65535
def packet(flags=4,payload=b'',seq=SEQ,source=SERVER,dest=CLIENT,sport=443,dport=PORT,options=b'',fragment=0):
    assert len(options)%4==0 and len(options)<=40
    tcp=bytearray(struct.pack('>HHIIBBHHH',sport,dport,seq,0x55667788,((20+len(options))//4)<<4,flags,256,0,0)+options+payload)
    pseudo=source+dest+b'\0\x06'+struct.pack('>H',len(tcp))
    tcp[16:18]=struct.pack('>H',checksum(pseudo+tcp))
    ip=bytearray(struct.pack('>BBHHHBBH4s4s',0x45,0,20+len(tcp),0,fragment,64,6,0,source,dest))
    ip[10:12]=struct.pack('>H',checksum(ip))
    return (bytes(12)+b'\x08\x00'+bytes(ip)+tcp).ljust(60,b'\0')
def mutate(data,offset,value,fix_ip=False):
    d=bytearray(data);d[offset:offset+len(value)]=value
    if fix_ip:d[24:26]=b'\0\0';d[24:26]=struct.pack('>H',checksum(d[14:34]))
    return bytes(d)

class VM:
    def __init__(self,which):
        self.which=which;self.info=inputs[which];self.u=Uc(UC_ARCH_X86,UC_MODE_16);self.u.mem_map(0,0x4000)
        self.u.mem_write(0x1000,self.info['core'][:2048]);self.counts=dict(receives=0,fallbacks=0,wait_calls=0,requested_bios_ticks=0)
        self.arrivals=[];self.fallback_arrivals=[];self.low=0x4000;self.trace=[]
        self.symbols={k:R.D.resolve_symbol(self.info['listing'],k) for k in ['tcp_receive_payload','parse_tcp_payload','wait_ticks','net_fail_al','nic_vt_receive','nic_vt_rx_fallback','build_tcp_segment_frame','write_ipv4_checksum','write_tcp_checksum']}
        for reg in (UC_X86_REG_CS,UC_X86_REG_DS,UC_X86_REG_ES,UC_X86_REG_SS):self.u.reg_write(reg,0)
        self.w16(self.symbols['nic_vt_receive'],RX);self.w16(self.symbols['nic_vt_rx_fallback'],FALLBACK)
        self.u.mem_write(S['tcp_target_ip'],SERVER);self.u.mem_write(S['handoff_addr']+S['handoff_ip_addr'],CLIENT)
        self.u.mem_write(S['tcp_dest_port_word'],struct.pack('>H',443));self.u.mem_write(S['tcp_source_port_word'],struct.pack('>H',PORT))
        self.u.mem_write(S['tcp_remote_ack'],struct.pack('>I',SEQ));self.u.mem_write(S['tcp_local_seq'],struct.pack('>I',0x55667788))
        self.u.mem_write(S['tls_key_schedule_ready'],b'\x01');self.u.mem_write(0x3600,b'\xa7'*104)
        self.resident=bytes(self.u.mem_read(0x1000,2048));self.running=False
        for a in [RX,FALLBACK,self.symbols['wait_ticks'],RETURN]:self.u.hook_add(UC_HOOK_CODE,self.hook,begin=a,end=a)
        self.u.hook_add(UC_HOOK_MEM_WRITE,self.write_hook)
    def w16(self,a,v):self.u.mem_write(a,struct.pack('<H',v))
    def write_hook(self,u,access,addr,size,value,data):
        if self.running and 0x3f00<=addr<0x4000:self.low=min(self.low,addr)
    def deliver(self,raw):
        if raw:self.u.mem_write(S['ne_tx_frame'],raw)
        self.w16(S['ne_rx_sample_count'],len(raw))
    def hook(self,u,address,size,data):
        if address==RX:
            i=self.counts['receives'];self.counts['receives']+=1
            self.deliver(self.arrivals[i] if i<len(self.arrivals) else b'');R.D.near_return(u,False)
        elif address==FALLBACK:
            i=self.counts['fallbacks'];self.counts['fallbacks']+=1
            if i<len(self.fallback_arrivals):
                self.deliver(self.fallback_arrivals[i]);u.reg_write(UC_X86_REG_IP,self.symbols['parse_tcp_payload'])
            else:R.D.near_return(u,True)
        elif address==self.symbols['wait_ticks']:
            n=u.reg_read(UC_X86_REG_CX);assert n==1
            self.counts['wait_calls']+=1;self.counts['requested_bios_ticks']+=n
            tick=int.from_bytes(u.mem_read(0x046c,4),'little')+n;u.mem_write(0x046c,struct.pack('<I',tick))
            u.reg_write(UC_X86_REG_AX,tick&65535);u.reg_write(UC_X86_REG_DX,tick&65535);u.reg_write(UC_X86_REG_CX,0)
            R.D.near_return(u,False)
        else:u.emu_stop()
    def call(self,name):
        self.w16(0x3ffe,RETURN);self.u.reg_write(UC_X86_REG_SP,0x3ffe);self.u.reg_write(UC_X86_REG_EFLAGS,2)
        self.running=True
        try:self.u.emu_start(self.symbols[name],RETURN+1,count=300000)
        finally:self.running=False
        assert self.u.reg_read(UC_X86_REG_IP)==RETURN and self.u.reg_read(UC_X86_REG_SP)==0x4000,name
        assert bytes(self.u.mem_read(0x1000,2048))==self.resident
        assert bytes(self.u.mem_read(0x3600,104))==b'\xa7'*104
        return bool(self.u.reg_read(UC_X86_REG_EFLAGS)&1)
    def state(self):
        return dict(port=int.from_bytes(self.u.mem_read(S['tcp_source_port_word'],2),'big'),
            ack=int.from_bytes(self.u.mem_read(S['tcp_remote_ack'],4),'big'),
            payload_bytes=int.from_bytes(self.u.mem_read(S['tcp_rx_payload_len'],2),'little'),
            net_error=int.from_bytes(self.u.mem_read(S['handoff_addr']+S['handoff_net_error'],1),'little'),
            ready=int.from_bytes(self.u.mem_read(S['tls_key_schedule_ready'],1),'little'))
valid=[('matching',packet()),('ack-reset',packet(0x14)),('df-reset',packet(fragment=0x4000))]
for n in [1,2,3,7,31,255,400]:valid.append((f'reset-data-{n}',packet(payload=bytes([n&255])*n)))
for n in [4,8,12,40]:valid.append((f'reset-options-{n}',packet(options=bytes(n),payload=b'x')))
invalid=[('wrong-seq-before',packet(seq=SEQ-1)),('wrong-seq-after',packet(seq=SEQ+1)),
    ('wrong-source',packet(source=b'\xc0\x00\x02\x03')),('wrong-destination',packet(dest=b'\xc0\x00\x02\x03')),
    ('wrong-source-port',packet(sport=444)),('wrong-destination-port',packet(dport=PORT+1)),
    ('reserved-ip-flag',packet(fragment=0x8000)),('more-fragments',packet(fragment=0x2000)),('fragment-offset',packet(fragment=1)),
    ('bad-ip-checksum',mutate(packet(),24,b'\0\0')),('bad-tcp-checksum',mutate(packet(),50,b'\0\0')),
    ('wrong-ether-type',mutate(packet(),12,b'\x08\x06')),('wrong-ip-version',mutate(packet(),14,b'\x65',True)),
    ('ip-options-not-supported',mutate(packet(),14,b'\x46',True)),('wrong-protocol',mutate(packet(),23,b'\x11',True)),
    ('short-tcp-header',mutate(packet(),46,b'\x40')),('long-tcp-header',mutate(packet(),46,b'\xf0')),
    ('short-ip-length',mutate(packet(),16,b'\0\x13',True)),('long-ip-length',mutate(packet(),16,b'\xff\xff',True)),
    ('claimed-missing-byte',mutate(packet(),16,b'\0\x2f',True)),('header-truncated',packet()[:53])]
rows=[]
for name,raw in valid+invalid:
 v=VM('candidate');v.deliver(raw);v.u.reg_write(UC_X86_REG_BP,0x4242)
 assert v.call('parse_tcp_payload')
 assert bytes(v.u.mem_read(S['ne_tx_frame'],len(raw)))==raw,(name,'received frame mutated')
 state=v.state();assert state['payload_bytes']==0 and state['ack']==SEQ and state['ready']==1
 assert v.u.reg_read(UC_X86_REG_BP)==0x4242
 assert state['port']==(0 if (name,raw) in valid else PORT),(name,state)
 rows.append(dict(name=name,**state,stack_low=v.low))
for name,raw in invalid:
 v=VM('candidate');v.deliver(raw)
 for repeat in range(10):
  assert v.call('parse_tcp_payload') and v.state()['port']==PORT
  assert bytes(v.u.mem_read(S['ne_tx_frame'],len(raw)))==raw,(name,repeat)
waits=[]
for name,arrivals,fallback,ticks,failed in [
 ('silence',[],[],512,True),('matching-reset',[packet()],[],1,True),
 ('reset-then-data',[packet(),packet(0x18,b'abc')],[],1,True),
 ('fallback-reset',[packet(0x10)],[packet()],1,True),
 ('bad-checksum',[invalid[10][1]],[],512,True),
 ('delayed-data',[b'']*4+[packet(0x18,b'abc')],[],4,False)]:
 v=VM('candidate');v.arrivals=arrivals;v.fallback_arrivals=fallback
 assert v.call('tcp_receive_payload')==failed
 assert v.counts['requested_bios_ticks']==ticks,(name,v.counts)
 waits.append(dict(name=name,**v.counts,**v.state(),stack_low=v.low))
v=VM('candidate');v.deliver(packet());assert v.call('parse_tcp_payload') and v.call('tcp_receive_payload')
assert v.counts['receives']==v.counts['requested_bios_ticks']==0
v=VM('candidate');v.u.mem_write(S['tcp_source_port_word'],bytes(2));v.deliver(packet(dport=0,payload=b'abc'))
assert v.call('parse_tcp_payload') and v.state()['payload_bytes']==0
rng=random.Random(4102);frames=[]
addresses=[(bytes(4),bytes(4)),(b'\xff'*4,b'\xff'*4),(b'\xff'*4,bytes(4)),(bytes(4),b'\xff'*4)]
addresses += [(rng.randbytes(4),rng.randbytes(4)) for _ in range(160)]
for i,(server,client) in enumerate(addresses):
 n=[0,1,2,3,458][i%5] if i<20 else rng.randrange(459);payload=rng.randbytes(n)
 v=VM('candidate');v.u.mem_write(S['tcp_target_ip'],server);v.u.mem_write(S['handoff_addr']+S['handoff_ip_addr'],client)
 v.u.mem_write(0x3000,payload or b'\0');v.u.reg_write(UC_X86_REG_SI,0x3000);v.u.reg_write(UC_X86_REG_CX,n);v.u.reg_write(UC_X86_REG_AX,0x18)
 v.call('build_tcp_segment_frame');frame=bytes(v.u.mem_read(S['ne_tx_frame'],v.u.reg_read(UC_X86_REG_CX)))
 assert len(frame)==max(60,54+n) and frame[54:54+n]==payload
 assert frame[26:34]==client+server and checksum(frame[14:34])==0
 tcp=frame[34:54+n];assert checksum(client+server+b'\0\x06'+struct.pack('>H',len(tcp))+tcp)==0
 v.deliver(packet(source=server,dest=client,payload=payload));assert v.call('parse_tcp_payload') and v.state()['port']==0
 frames.append(dict(bytes=n,sha256=hashlib.sha256(frame).hexdigest()))
driver=a.driver.read_bytes();assert len(driver)==512
rx=int.from_bytes(driver[6:8],'little');fallback=int.from_bytes(driver[8:10],'little');driver_rows=[]
assert 0x1600<=rx<0x1800 and 0x1600<=fallback<0x1800
for name,initial,poll,failed,ticks in [
 ('coalesced-ack-reset',packet(0x10)+packet(),[],True,1),
 ('coalesced-ack-data',packet(0x10)+packet(0x18,b'abc'),[],False,0),
 ('polled-reset',packet(0x10),[packet()],True,1),
 ('coalesced-reset-data',packet()+packet(0x18,b'abc'),[],True,1),
 ('bad-reset-then-data',mutate(packet(),50,b'\0\0')+packet(0x18,b'abc'),[],False,0)]:
 v=VM('candidate');v.u.mem_write(0x1600,driver);v.w16(v.symbols['nic_vt_rx_fallback'],fallback)
 v.resident=bytes(v.u.mem_read(0x1000,2048));v.arrivals=[initial];polled=[]
 def receive(u,addr,size,data):
  index=len(polled);polled.append(index);v.deliver(poll[index] if index<len(poll) else b'');D.near_return(u,False)
 v.u.hook_add(UC_HOOK_CODE,receive,begin=rx,end=rx)
 assert v.call('tcp_receive_payload')==failed and v.counts['requested_bios_ticks']==ticks,name
 assert v.state()['port']==(0 if failed else PORT) and v.state()['payload_bytes']==(0 if failed else 3)
 driver_rows.append(dict(name=name,**v.counts,driver_receive_polls=len(polled),stack_low=v.low,**v.state()))
# Execute the actual sender, including its closed selector and driver failure.
sends=[]
for kind,flags,n in [('ACK',16,0),('FIN',17,0),('RST',4,0),('data-empty',24,0),('data-one',24,1),('data-max',24,S['tcp_payload_max_len']),('data-oversize',24,S['tcp_payload_max_len']+1)]:
 for closed,driver_fails in [(False,False),(False,True),(True,False)]:
  v=VM('candidate');captured=[]
  for name in ['ne_transmit_tcp_flags','tcp_send_payload','nic_vt_transmit']:
   v.symbols[name]=D.resolve_symbol(v.info['listing'],name)
  v.w16(v.symbols['nic_vt_transmit'],0x0554);v.resident=bytes(v.u.mem_read(0x1000,2048))
  if closed:v.u.mem_write(S['tcp_source_port_word'],bytes(2))
  v.u.mem_write(S['handoff_addr']+S['handoff_net_status'],b'\x7b')
  initial_seq=bytes(v.u.mem_read(S['tcp_local_seq'],4))
  def transmit(u,addr,size,data):
   ptr=u.reg_read(UC_X86_REG_SI);count=u.reg_read(UC_X86_REG_CX);frame=bytes(u.mem_read(ptr,count));captured.append(frame)
   assert int.from_bytes(frame[34:36],'big')==PORT and frame[47]==flags
   size=n if kind.startswith('data') else 0
   assert len(frame)==max(60,54+size) and checksum(frame[14:34])==0
   tcp=frame[34:54+size];assert checksum(CLIENT+SERVER+b'\0\x06'+struct.pack('>H',len(tcp))+tcp)==0
   D.near_return(u,driver_fails)
  v.u.hook_add(UC_HOOK_CODE,transmit,begin=0x0554,end=0x0554)
  payload=b'\xff'*n;v.u.mem_write(0x3000,payload or b'\0');v.u.reg_write(UC_X86_REG_SI,0x3000);v.u.reg_write(UC_X86_REG_CX,n);v.u.reg_write(UC_X86_REG_AX,flags)
  is_data=kind.startswith('data');bad=closed or driver_fails or n>S['tcp_payload_max_len']
  actual=v.call('tcp_send_payload' if is_data else 'ne_transmit_tcp_flags')
  assert actual==bad,(kind,closed,driver_fails,n,actual,bad,len(captured))
  assert len(captured)==(0 if closed or n>S['tcp_payload_max_len'] else 1)
  sequence=int.from_bytes(v.u.mem_read(S['tcp_local_seq'],4),'big')
  assert sequence==int.from_bytes(initial_seq,'big')+(n if is_data and not bad else 0)
  status=v.u.mem_read(S['handoff_addr']+S['handoff_net_status'],1)[0]
  assert status==(123 if bad else S['net_status_tcp_connected'])
  sends.append(dict(kind=kind,closed=closed,driver_failure=driver_fails,frames=len(captured),carry_failure=bad,stack_low=v.low))
# The TLS cursor invokes fallback before ACK. Do not mock out that ACK sender:
# a reset consumed here must prevent even a control packet from port zero.
tls_fallback=[]
for actual_driver in [False,True]:
 v=VM('candidate');v.u.mem_write(0x1800,inputs['candidate']['core'][2048:6144]);v.w16(S['tls_buffered_payload_len'],0)
 for name in ['tls_load_server_payload','nic_vt_transmit']:v.symbols[name]=D.resolve_symbol(v.info['listing'],name)
 v.w16(v.symbols['nic_vt_transmit'],0x0554);captured=[]
 def unexpected_tx(u,addr,size,data):
  captured.append(u.reg_read(UC_X86_REG_CX));D.near_return(u,False)
 v.u.hook_add(UC_HOOK_CODE,unexpected_tx,begin=0x0554,end=0x0554)
 if actual_driver:
  v.u.mem_write(0x1600,driver);v.w16(v.symbols['nic_vt_rx_fallback'],fallback);v.deliver(packet(16)+packet())
  def empty_card(u,addr,size,data):v.deliver(b'');D.near_return(u,False)
  v.u.hook_add(UC_HOOK_CODE,empty_card,begin=rx,end=rx)
 else:v.fallback_arrivals=[packet()]
 v.resident=bytes(v.u.mem_read(0x1000,2048))
 assert v.call('tls_load_server_payload') and v.state()['port']==0 and not captured
 assert v.counts['requested_bios_ticks']==0
 tls_fallback.append(dict(actual_3c501_fallback=actual_driver,transmitted_frames=len(captured),ticks=0,stack_low=v.low,**v.state()))

report=dict(passed=True,core_sha256=sha(a.core),listing_sha256=sha(a.listing),driver_sha256=sha(a.driver),
 checker_sha256=sha(Path(__file__)),ram_bytes=16384,parser_cases=rows,repeated_invalid_cases=210,rx_frames_unchanged=True,wait_cases=waits,frame_cases=frames,
 fallback_cases=driver_rows,transmit_cases=sends,tls_fallback_cases=tls_fallback,closed_before_receive_waits=0,closed_port_rejected=True,
 limits=[__doc__,'TLS retirement and bounded human/no-tool replay require the scheduler composition gates.'])
a.json_out.parent.mkdir(parents=True,exist_ok=True);a.json_out.write_text(json.dumps(report,indent=2)+'\n')
print('TCP reset PASS:',len(rows),'parser,',len(waits),'wait,',len(frames),'frame,',len(driver_rows),'3c501 fallback cases')
