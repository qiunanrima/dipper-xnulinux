/* SPDX-License-Identifier: MIT */
/*
 * Linux AArch64 PID 1 smoke test. No libc, shell, storage, or networking.
 * The kernel opens /dev/console before it execs /init.
 */
.section .text
.global _start
.type _start, %function
_start:
    mov x8, #172             // getpid()
    svc #0
    cmp x0, #1
    b.ne fail

    adr x19, ready
    mov x20, #(ready_end - ready)
    b emit

fail:
    adr x19, bad_pid
    mov x20, #(bad_pid_end - bad_pid)

emit:
    mov x0, #1               // stdout
    mov x1, x19
    mov x2, x20
    mov x8, #64              // write()
    svc #0
    cmn x0, #4               // EINTR
    b.eq emit
    cmp x0, #0
    b.le idle
    add x19, x19, x0         // consume partial write
    subs x20, x20, x0
    b.ne emit

idle:
    adr x0, idle_time
    mov x1, #0
    mov x8, #101             // nanosleep()
    svc #0
    b idle                   // PID 1 must not exit

.size _start, . - _start
.section .rodata
ready:
    .ascii "XNL49_INITRAMFS_READY pid=1\n"
ready_end:
bad_pid:
    .ascii "XNL49_INITRAMFS_FAIL expected-pid=1\n"
bad_pid_end:
.balign 8
idle_time:
    .quad 60, 0
.section .note.GNU-stack,"",%progbits
