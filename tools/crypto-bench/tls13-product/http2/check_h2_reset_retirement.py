#!/usr/bin/env python3
"""Execute real reset ingress, TLS retirement and replay decisions in 16 KiB.

The independent HTTP/2 peer and authenticated route establishment are fixture
leaves. Real NIC register timing and provider acceptance are separate gates.
"""
from pathlib import Path
import hashlib,json,struct
import check_h2_tools as T
R=T.R;S=T.S
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import *
SERVER=b'\xc0\x00\x02\x01';CLIENT=b'\xc0\x00\x02\x02';PORT=49152;SEQ=0x11223344
def checksum(data):
 if len(data)%2:data+=b'\0'
 total=sum(struct.unpack('>'+str(len(data)//2)+'H',data))
 while total>>16:total=(total&65535)+(total>>16)
 return (~total)&65535
def packet():
 tcp=bytearray(struct.pack('>HHIIBBHHH',443,PORT,SEQ,0x55667788,0x50,4,256,0,0))
 tcp[16:18]=struct.pack('>H',checksum(SERVER+CLIENT+b'\0\x06\0\x14'+tcp))
 ip=bytearray(struct.pack('>BBHHHBBH4s4s',0x45,0,40,0,0,64,6,0,SERVER,CLIENT))
 ip[10:12]=struct.pack('>H',checksum(ip))
 return (bytes(12)+b'\x08\x00'+bytes(ip)+tcp).ljust(60,b'\0')
ns=dict(SERVER=SERVER,CLIENT=CLIENT,PORT=PORT,SEQ=SEQ,packet=packet)
original_symbol=R.symbol;symbol_cache={}
def symbol(name):
 if name not in symbol_cache:symbol_cache[name]=original_symbol(name)
 return symbol_cache[name]
R.symbol=symbol
class VM(T.VM):
 def __init__(self,*args,**kwargs):
  self.fin_sources=[];self.reset_count=0;self.tcp_ticks=0;self.real_receives=0;self.retire_checks=0
  super().__init__(*args,**kwargs)
  self.endpoint()
  self.u.mem_write(R.symbol('nic_vt_receive'),struct.pack('<H',0x0550))
  self.u.hook_add(UC_HOOK_CODE,self.nic_receive,begin=0x0550,end=0x0550)
 def transmit(self,u,a,z,d):
  size=u.reg_read(UC_X86_REG_CX);ptr=u.reg_read(UC_X86_REG_SI)
  if size>=54 and self.read(ptr+47,1)[0]&1:
   port=int.from_bytes(self.read(ptr+34,2),'big');assert port!=0,'port-zero FIN'
   self.fin_sources.append(port)
  return super().transmit(u,a,z,d)
 def endpoint(self):
  self.u.mem_write(S['tcp_target_ip'],ns['SERVER']);self.u.mem_write(S['handoff_addr']+S['handoff_ip_addr'],ns['CLIENT'])
  self.u.mem_write(S['tcp_dest_port_word'],struct.pack('>H',443));self.u.mem_write(S['tcp_source_port_word'],struct.pack('>H',ns['PORT']))
  self.u.mem_write(S['tcp_remote_ack'],struct.pack('>I',ns['SEQ']))
 def receive(self,u,a,z,d):
  if not hasattr(self,'reset_count') or self.pos!=len(self.wire):return super().receive(u,a,z,d)
  self.real_receives+=1
  # No near_return: execute tcp_receive_payload and its actual parser.
 def nic_receive(self,u,a,z,d):
  raw=ns['packet']() if self.reset_count==self.real_receives-1 else b''
  if raw:self.reset_count+=1;u.mem_write(S['ne_tx_frame'],raw)
  self.w16(S['ne_rx_sample_count'],len(raw));R.D.near_return(u,False)
 def tick(self,u,a,z,d):
  sp=u.reg_read(UC_X86_REG_SP);caller=int.from_bytes(u.mem_read(sp,2),'little')
  if R.symbol('tcp_receive_payload')<=caller<R.symbol('parse_tcp_payload'):
   assert u.reg_read(UC_X86_REG_CX)==1;self.tcp_ticks+=1
  return super().tick(u,a,z,d)
 def establish(self,u,a,z,d):
  assert not any(self.read(S['tls_client_write_key'],104)) and self.read(S['tls_key_schedule_ready'],1)==b'\0'
  self.retire_checks+=1;super().establish(u,a,z,d);self.endpoint()

def main():
 rows=[]
 for case in ['human-retry','retry-exhausted','tool-no-replay']:
  if case=='human-retry':
   v=VM(plans=[None,dict(text='fortytwo')]);v.run()
   assert v.routes==1 and v.rendered==b'fortytwo' and v.requests[0]['body']==v.requests[1]['body']
  elif case=='retry-exhausted':
   v=VM(plans=[None,None]);v.run(False)
   assert v.routes==1 and len(v.requests)==2 and not v.rendered
   v.finish_failed_turn();assert not any(v.read(S['tls_client_write_key'],104))
  else:
   call=dict(raw=T.tool_events('write_mem',dict(addr='0x3e40',bytes='b8 2a 00 cb'),'call_write'))
   v=VM(plans=[call,None]);v.run();v.loop_to_input()
   assert v.read(0x3e40,4)==b'\xb8\x2a\0\xcb' and len(v.arena_writes)==4 and v.routes==0 and len(v.requests)==2
   assert bytes(v.rendered).endswith(b'> response failed; try again> ')
   assert not any(v.read(S['tls_client_write_key'],104))
  assert v.tcp_ticks==v.reset_count and v.reset_count==(2 if case=='retry-exhausted' else 1)
  assert not v.fin_sources,'closed socket emitted FIN'
  row=dict(case=case,tcp_ticks=v.tcp_ticks,resets=v.reset_count,requests=len(v.requests),fresh_routes=v.routes,
   retirement_checks=v.retire_checks,disk_reads=len(v.disk_reads),stack_low=v.lowest_stack,tool_writes=len(v.arena_writes),fin_sources=v.fin_sources)
  rows.append(row);print('PASS',row,flush=True)
 report=dict(passed=True,core_sha256=hashlib.sha256(R.CORE).hexdigest(),rows=rows,
  checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),ram_bytes=16384,limits=__doc__)
 (T.OUT/'reset-retirement-gate.json').write_text(json.dumps(report,indent=2)+'\n')
if __name__=='__main__':main()
