; The two offline FO owners call this only after installing their stable
; runner and abort continuation. ES=DS=0 and BX=1800h are already established.
; The runner consumes only CF from the load, then initializes its registers.
; Keep live PIT sampling and unusual geometries on the resident read path.
%macro sysram_emit_fo_phase_loader 0
%if (SYSRAM_FO_KEY >> 8) != 6
%error "bounded FO loading requires the current six-sector slot"
%endif
%ifndef SYSRAM_FO_GEOMETRY_SPT
%error "FO loader requires the emitted resident sectors-per-track address"
%endif
%ifndef SYSRAM_FO_GEOMETRY_HEADS
%error "FO loader requires the emitted resident head-count address"
%endif
sysram_load_fo_phase:
    cmp word [0x05fe],120
    jb sysram_fo_phase_fallback
    mov ax,(SYSRAM_FO_KEY & 0xff) + 11
    div byte [SYSRAM_FO_GEOMETRY_SPT]
    mov cl,ah
    mov dl,[SYSRAM_FO_GEOMETRY_SPT]
    sub dl,cl
    cmp dl,6
    jb sysram_fo_phase_fallback
    inc cl
    xor ah,ah
    div byte [SYSRAM_FO_GEOMETRY_HEADS]
    mov ch,al
    mov dh,ah
    mov dl,[0x060a]
    mov ax,0x0206
sysram_fo_phase_bios_read:
    int 0x13
    ret
sysram_fo_phase_fallback:
    mov ax,SYSRAM_FO_KEY
    jmp resident_load_phase
sysram_load_fo_phase_end:
%endmacro
