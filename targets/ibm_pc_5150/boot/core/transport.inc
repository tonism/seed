tcp_receive_payload:
    ; Keep this distinct from dhcp_rx_frame_len, which enables the DHCP prefix filter.
%if tcp_payload_read_len != tcp_payload_wait_count
%error "shared receive initializer requires the same read/wait bounds"
%endif
    mov ax, tcp_payload_read_len
    mov [ne_rx_read_limit], ax
    mov [dhcp_wait_count], ax
.poll:
    call tcp_check_connected
    jc .failed
    call [nic_vt_receive]
    jc .failed
    mov cx, [ne_rx_sample_count]
    jcxz .wait
    call parse_tcp_payload
    jnc .done
    call [nic_vt_rx_fallback]
    jnc .done
.wait:
    mov cx, 1
    call wait_ticks
    dec word [dhcp_wait_count]
    jnz .poll
.failed:
    mov al, net_error_tcp
    jmp net_fail_al
.done equ net_fail_al.done
