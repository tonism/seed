#!/usr/bin/env python3
"""Exact-image native phase-load failures and next-human recovery.

Run the resident/M/O/DPI/R/X/T code, AEAD and independent HTTP/2 peer in
16 KiB or the actual 32 KiB phase-cache arrangement. BIOS storage, keyboard,
display, NIC and provider responses are synthetic leaves. No live claim.
"""
import argparse
import hashlib
import json
import struct
import time
import traceback

from unicorn import UC_HOOK_CODE
from unicorn.x86_const import *
import check_h2_tool_prompt as P

T, R, S, OUT = P.T, P.R, P.S, P.OUT
PROGRAM = bytes.fromhex('b8 2a 00 cb')
RECOVER = b'Reply recovered.'
FAILURE = b'> response failed; try again> '
LOAD_START = R.symbol('load_core_sectors_at')
LOAD_END = R.symbol('preload_loop_cache')
PHASES = {key: R.D.phase_geometry(R.CORE, key.encode()) for key in ('M','O','F')}
CURRENT = None


def plans(after_exec=False):
    result = [dict(raw=T.tool_events('write_mem',dict(addr='0x3e40',bytes=PROGRAM.hex(' ')),'write'))]
    if after_exec:
        result += [dict(raw=T.tool_events('exec',dict(addr='0x3e40'),'exec')),
                   dict(raw=T.tool_events('read_mem',dict(addr='0x3e40',len=4),'read'))]
    return result + [dict(text='recovered')]


class VM(P.VM):
    def __init__(self, ram_kib, replies, faults=()):
        global CURRENT
        CURRENT = self
        self.extended_ready = False
        self.cache = {}
        self.copy_span = None
        self.cache_hits = []
        self.faults = list(faults)
        self.load_counts = {}
        self.injections = []
        self.keys = bytearray()
        self.input_resume_ip = None
        self.operation_entries = []
        self.fatal_entries = 0
        self.hal_retries = 0
        self.stop_at_hal = False
        super().__init__(22)
        self.plans = replies
        # A preceding M cleared this before the real human prompt. The
        # inherited isolated fixture otherwise leaves the byte poisoned.
        self.u.mem_write(S['save_pending'], b'\0')
        if ram_kib==32:
            self.u.mem_map(0x4000,0x4000)
            self.stack_top = 0x8000
            self.w16(S['handoff_addr']+S['handoff_ram_top'],self.stack_top)
            for key, value in [('chat_context_len_var',224),('chat_effective_cap',224),
                               ('chat_compact_threshold',168)]:
                self.w16(S[key],value)
            self.u.mem_write(S['tools_cache']-224,P.CONTEXT+bytes(224-len(P.CONTEXT)))
            cursor = S['loop_cache_start']
            for index,(key,label) in enumerate([(b'Y','dpi'),(b'R','R'),(b'X','X'),
                                               (b'T','exchange'),(b'K','K')]):
                start,count,base = R.D.phase_geometry(R.CORE,key)
                size = count*512
                self.u.mem_write(cursor,R.CORE[start*512:start*512+size])
                load_key = count*256+start
                self.u.mem_write(S['loop_cache_table']+index*4,struct.pack('<HH',load_key,cursor))
                self.cache[load_key] = (label,cursor,size)
                cursor += size
            assert cursor<=S['loop_cache_table']
            for asset,dest in [('identity',S['prompt_id_cache']),('tools',S['tools_cache'])]:
                cluster,size,data = T.E.Q.ASSETS[asset]
                assert len(data)==size<=512
                self.u.mem_write(dest,data+bytes(512-size))
            self.w16(R.symbol('loop_cache_count'),len(self.cache))
            self.cached_before = self.read(0x4000,0x7a00-0x4000)
            self.extended_ready = True
        self.u.hook_add(UC_HOOK_CODE,self.loading,begin=LOAD_START,end=LOAD_START)
        self.u.hook_add(UC_HOOK_CODE,self.phase_entry,begin=0x0700,end=0x0700)
        self.u.hook_add(UC_HOOK_CODE,self.hal_entry,
                        begin=R.symbol('hal_start'),end=R.symbol('hal_start'))

    def loading(self,u,a,z,d):
        key = u.reg_read(UC_X86_REG_AX)
        self.copy_span = None
        if key in self.cache:
            label,source,count = self.cache[key]
            dest = u.reg_read(UC_X86_REG_BX)
            self.copy_span = (dest,dest+count)
            self.cache_hits.append(label)
            if label!='K':
                self.request_phase = label
        for label,(start,count,base) in PHASES.items():
            if key!=count*256+start:
                continue
            attempt = self.load_counts.get(label,0)+1
            self.load_counts[label] = attempt
            for phase,want_attempt,sector in self.faults:
                if (phase,want_attempt)==(label,attempt):
                    assert 0<=sector<count
                    self.fail_read = len(self.disk_reads)+sector+1
                    self.injections.append(dict(phase=phase,attempt=attempt,sector=sector,
                                                disk_ordinal=self.fail_read,requests=len(self.requests)))

    def phase_entry(self,u,a,z,d):
        if not self.main_active:
            return
        start,_,_ = PHASES['O']
        if self.read(a,8)==R.CORE[start*512:start*512+8]:
            self.operation_entries.append(chr(self.read(S['tool_helper_pending'],1)[0]))
        start,_,_ = PHASES['F']
        if self.read(a,8)==R.CORE[start*512:start*512+8]:
            self.fatal_entries += 1

    def hal_entry(self,u,a,z,d):
        if self.stop_at_hal:
            self.hal_retries += 1
            u.emu_stop()

    def bios(self,u,interrupt,data):
        ax = u.reg_read(UC_X86_REG_AX)
        if interrupt==0x16 and ax>>8==0:
            assert self.main_active and self.input_cursor_visible
            if self.keys:
                u.reg_write(UC_X86_REG_AX,self.keys.pop(0))
            else:
                self.await_input = True
                self.input_resume_ip = u.reg_read(UC_X86_REG_IP)
                u.emu_stop()
            return
        if interrupt==0x13:
            cx,dx = u.reg_read(UC_X86_REG_CX),u.reg_read(UC_X86_REG_DX)
            sector = (((cx>>8)|((cx&0xc0)<<2))+(dx>>8))*8+(cx&63)-1-11
            dest = (u.reg_read(UC_X86_REG_ES)<<4)+u.reg_read(UC_X86_REG_BX)
            start,count,base = PHASES['F']
            if start<=sector<start+count and dest==base+(sector-start)*512:
                assert ax==0x0201
                self.request_phase = 'failure'
                failed = self.fail_read==len(self.disk_reads)+1
                self.disk_reads.append(dict(sector=sector,destination=dest,failed=failed))
                u.mem_write(dest,b'\xcc'*256 if failed else R.CORE[sector*512:(sector+1)*512])
                u.ctl_remove_cache(dest,dest+512)
                R.D.set_carry(u,failed)
                return
        return super().bios(u,interrupt,data)

    def guard(self,u,access,addr,size,value,data):
        if self.running and self.extended_ready:
            if 0x7a00<=addr and addr+size<=0x8000:
                self.lowest_stack = min(self.lowest_stack,addr)
                return
            ip = u.reg_read(UC_X86_REG_IP)
            if LOAD_START<=ip<LOAD_END and self.copy_span and self.copy_span[0]<=addr and addr+size<=self.copy_span[1]:
                return
        if self.running and self.request_phase=='failure' and 0x0700<=addr and addr+size<=0x1000:
            return
        return super().guard(u,access,addr,size,value,data)

    def call(self,entry):
        if not self.extended_ready:
            return super().call(entry)
        self.entry = entry
        self.u.mem_write(self.stack_top-2,R.RETURN.to_bytes(2,'little'))
        self.u.reg_write(UC_X86_REG_SP,self.stack_top-2)
        self.u.reg_write(UC_X86_REG_EFLAGS,2)
        self.running = True
        try:
            self.u.emu_start(entry,R.RETURN+1,count=60_000_000)
        finally:
            self.running = False
        assert self.u.reg_read(UC_X86_REG_IP)==R.RETURN
        assert self.u.reg_read(UC_X86_REG_SP)==self.stack_top
        assert all(self.u.reg_read(r)==0 for r in (UC_X86_REG_DS,UC_X86_REG_ES,UC_X86_REG_SS))
        return not bool(self.u.reg_read(UC_X86_REG_EFLAGS)&1)

    def to_input(self,typed=None):
        if typed is None:
            self.u.reg_write(UC_X86_REG_SP,self.stack_top)
            self.u.reg_write(UC_X86_REG_EFLAGS,2)
            entry = R.symbol('chat_loop')
        else:
            assert self.await_input and self.input_resume_ip is not None
            self.keys = bytearray(typed+b'\r')
            self.u.reg_write(UC_X86_REG_AX,self.keys.pop(0))
            entry = self.input_resume_ip
        self.await_input = False
        self.phase='K';self.request_phase='dpi' if typed is not None else 'tool'
        self.in_swap=True;self.running=True;self.main_active=True
        try:
            self.u.emu_start(entry,R.RETURN+1,count=300_000_000)
        finally:
            self.running=False;self.main_active=False;self.in_swap=False;self.request_phase=None
        assert self.await_input or self.hal_retries
        assert self.u.reg_read(UC_X86_REG_SP)>=self.stack_top-256
        assert all(self.u.reg_read(r)==0 for r in (UC_X86_REG_DS,UC_X86_REG_ES,UC_X86_REG_SS))
        assert self.read(S['chat_key_cache'],S['seed_key_len'])==self.saved_key
        assert self.read(S['chat_model_cache'],S['seed_model_len']-1)==self.saved_model[:-1]
        if self.extended_ready:
            assert self.read(0x4000,0x7a00-0x4000)==self.cached_before
        return self

    def retired(self):
        for name in ('agent_loop_pending','agent_loop_count','tool_helper_pending','save_pending','chat_turn_failed'):
            assert self.read(S[name],1)==b'\0',name
        assert not any(self.read(S['tool_fc_state'],S['reconnect_state_end']-S['tool_fc_state']))
        assert not any(self.read(S['fc_capture_buf'],S['fc_capture_max']))


def main():
    ap=argparse.ArgumentParser();ap.add_argument('--quick',action='store_true');args=ap.parse_args()
    rows=[]
    report=dict(passed=False,core_sha256=T.E.INFO['core_sha256'],rows=rows,limits=__doc__)
    out=OUT/('tool-load-failure-quick.json' if args.quick else 'tool-load-failure-gate.json')
    def record(name,v,started,**extra):
        row=dict(name=name,ram_kib=v.stack_top//1024,operations=v.operation_entries,
                 exec_count=v.exec_count,arena_writes=len(v.arena_writes),requests=len(v.requests),
                 fresh_routes=v.routes,phase_loads=v.load_counts,faults=v.injections,
                 fatal_entries=v.fatal_entries,cache_hits=len(v.cache_hits),
                 rendered=bytes(v.rendered).decode('ascii'),seconds=round(time.monotonic()-started,3),**extra)
        rows.append(row);out.write_text(json.dumps(report,indent=2)+'\n')
        print(name,v.stack_top//1024,'PASS',flush=True)
    for ram in (16,32):
        for after in (False,True):
            attempt=3 if after else 1
            for phase in ('M','O'):
                for sector in (range(1) if args.quick else range(PHASES[phase][1])):
                    started=time.monotonic()
                    v=VM(ram,plans(after),[(phase,attempt,sector)])
                    v.run();v.to_input();v.retired()
                    assert len(v.injections)==1 and sum(r['failed'] for r in v.disk_reads)==1
                    assert len(v.requests)==attempt and not v.routes and not v.fatal_entries
                    assert v.operation_entries==(['w','e'] if after else [])
                    assert v.exec_count==int(after) and len(v.arena_writes)==4*int(after)
                    assert bytes(v.rendered).endswith(FAILURE)
                    assert v.load_counts['M']==attempt+1
                    count=len(v.requests);actions=v.operation_entries.copy();writes=v.arena_writes.copy()
                    v.to_input(RECOVER)
                    assert len(v.requests)==count+1 and not v.routes
                    doc=json.loads(v.requests[-1]['body'])
                    assert doc['input'][0]['content'].endswith(RECOVER.decode())
                    assert len(doc['input'])==1 and 'Completed tools:' not in doc['input'][0]['content']
                    assert v.operation_entries==actions and v.arena_writes==writes and v.exec_count==int(after)
                    assert bytes(v.rendered).endswith(b'recovered> ')
                    record(f'{phase}-sector-{sector}-'+('after-exec' if after else 'first'),v,started,next_human_recovered=True)
        if args.quick:
            continue
        for phase in ('M','O'):
            for recovery_sector in range(PHASES['M'][1]):
                started=time.monotonic()
                v=VM(ram,plans(True),[(phase,3,0),('M',4,recovery_sector)])
                v.run();v.to_input();v.retired()
                assert len(v.injections)==2 and sum(r['failed'] for r in v.disk_reads)==2
                assert len(v.requests)==3 and not v.routes and v.fatal_entries==1
                assert v.operation_entries==['w','e'] and v.exec_count==1 and len(v.arena_writes)==4
                assert v.load_counts['M']==4
                assert b'retry or restart?' in bytes(v.rendered)
                assert v.read(S['tls_key_schedule_ready'],1)==b'\0'
                assert not any(v.read(S['tls_client_write_key'],104))
                v.stop_at_hal=True;v.to_input(b'1')
                assert v.hal_retries==1 and len(v.requests)==3 and v.exec_count==1
                record(f'{phase}-cleanup-sector-{recovery_sector}-also-fails',v,started,fatal_retry_return=True)
        for kind in ('stop','panic','stop-and-load-error'):
            started=time.monotonic()
            faults=[('O',1,0)] if kind=='stop-and-load-error' else []
            v=VM(ram,plans(),faults);v.run()
            v.u.mem_write(S['esc_panic' if kind=='panic' else 'esc_stop'],b'\1')
            v.to_input()
            assert len(v.requests)==1 and not v.routes
            expected=['w'] if kind=='stop' else []
            assert v.operation_entries==expected and len(v.arena_writes)==4*len(expected) and v.exec_count==0
            if kind=='stop':
                assert b'> stopped' in bytes(v.rendered) and bytes(v.rendered).endswith(b'> ')
            else:
                assert bytes(v.rendered).endswith(b'> panic stopped> ' if kind=='panic' else b'> stopped> ')
            assert v.read(S['tool_helper_pending'],1)==v.read(S['agent_loop_pending'],1)==b'\0'
            if kind!='stop':v.retired()
            record(kind,v,started)
        for kind in ('exec-carry','range-result'):
            started=time.monotonic()
            address='0x3e40' if kind=='exec-carry' else '0'
            replies=[dict(raw=T.tool_events('exec',dict(addr=address),'exec')),
                     dict(text='recovered')]
            v=VM(ram,replies)
            v.u.mem_write(0x3e40,bytes.fromhex('b8 2a 00 f9 cb'))
            v.run();v.to_input()
            assert len(v.requests)==2 and not v.routes and not v.fatal_entries
            assert v.operation_entries==['e'] and v.exec_count==int(kind=='exec-carry')
            output=json.loads(v.requests[1]['body'])['input'][-1]['output']
            assert ('ax=002A cf=1' in output if kind=='exec-carry' else 'out of range' in output)
            assert v.load_counts['M']==2 and v.load_counts['O']==1
            assert bytes(v.rendered).endswith(b'recovered> ')
            record(kind,v,started,tool_output=output)
    report['passed']=True;report['cases']=len(rows)
    out.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items() if k!='rows'},indent=2))


if __name__=='__main__':
    try:
        main()
    except BaseException:
        failure=dict(traceback=traceback.format_exc(),core_sha256=T.E.INFO['core_sha256'])
        if CURRENT is not None and hasattr(CURRENT,'u'):
            v=CURRENT
            failure.update(requests=[json.loads(r['body']) for r in v.requests],
                operations=v.operation_entries,faults=v.injections,phase_loads=v.load_counts,
                exec_count=v.exec_count,arena_writes=v.arena_writes,
                rendered=bytes(v.rendered).decode('ascii',errors='replace'),
                ip=v.u.reg_read(UC_X86_REG_IP),sp=v.u.reg_read(UC_X86_REG_SP),
                state={k:v.read(S[k],1)[0] for k in ('tool_fc_state','agent_loop_pending',
                    'agent_loop_count','tool_helper_pending','save_pending','chat_turn_failed')})
        (OUT/f'tool-load-failure-error-{time.time_ns()}.json').write_text(json.dumps(failure,indent=2)+'\n')
        raise
