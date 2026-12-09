; Build 12 NIC HAL: the family-agnostic TCP payload parser stays resident — every driver fills
; ne_tx_frame / ne_rx_sample_count the same way, so this validates the received frame (addresses,
; ports, ack, header length) and publishes tcp_rx_payload_ptr/len identically for all of them. The
; per-family receive code (the DP8390 ring, el1) moved to the floppy driver modules.
parse_tcp_payload:
    cmp word [ne_rx_sample_count], tcp_offset + 20
    jb .not_payload_early
    cmp word [ne_tx_frame + 12], 0x0008
    jne .not_payload_early
    cmp byte [ne_tx_frame + eth_header_len], 0x45
    jne .not_payload_early
    cmp byte [ne_tx_frame + eth_header_len + 9], 6
    jne .not_payload_early

    push ds
    pop es
    mov si, ne_tx_frame + eth_header_len + 12
    mov di, tcp_target_ip
    mov cx, 2
    repe cmpsw
    jne .not_payload_early

    ; SI already points at the destination address after the source match.
    mov di, handoff_addr + handoff_ip_addr
    mov cl, 2
    repe cmpsw
    jne .not_payload_early

    mov ax, [tcp_dest_port_word]
    cmp word [ne_tx_frame + tcp_offset], ax
    je .ports_ready
.not_payload_early:
    stc
    ret
.ports_ready:
    mov ax, [tcp_source_port_word]
    or ax, ax
    jz .not_payload
    cmp word [ne_tx_frame + tcp_offset + 2], ax
    jne .not_payload
    mov si, ne_tx_frame + tcp_offset + 4
    mov di, tcp_remote_ack
    mov cl, 2
    repe cmpsw
    jne .not_payload

    mov bx, [ne_tx_frame + tcp_offset + 12]
    and bx, 0x00f0
    shr bl, 1
    shr bl, 1
    cmp bl, 20
    jb .not_payload

    mov ax, [ne_tx_frame + eth_header_len + 2]
    xchg al, ah
    mov dx, [ne_rx_sample_count]
    sub dx, eth_header_len
    cmp ax, dx
    ja .not_payload
    sub ax, ipv4_header_len
    jc .not_payload
    cmp ax, bx
    jb .not_payload
    sub ax, bx
    mov cx, ax
    test byte [ne_tx_frame + tcp_offset + 13], 0x04
    jnz .reset
    jcxz .not_payload
    mov [tcp_rx_payload_len], ax
    add bx, ne_tx_frame + tcp_offset
    mov [tcp_rx_payload_ptr], bx

    ; The sequence comparison already proved the current ACK is identical.
    mov di, tcp_remote_ack
    call tcp_add_cx_to_seq
    clc
    ret
.reset:
    ; No fragments or reserved IPv4 flag; DF is allowed. A reset is never
    ; application data, even when its segment carries bytes after the header.
    test word [ne_tx_frame + eth_header_len + 6], 0xffbf
    jnz .not_payload
    call tcp_validate_reset_checksums
    jnz .not_payload
    ; A valid checksum returned BX=0. Retire only the connection selector.
    mov [tcp_source_port_word], bx
    jmp .not_payload
.not_payload equ .not_payload_early
%if ($-$$) > 0x05d7
%error "TCP parser reaches the fixed application/vtable data"
%endif
times 0x05d7-($-$$) db 0
