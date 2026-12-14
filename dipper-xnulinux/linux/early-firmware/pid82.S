// SPDX-License-Identifier: MIT
// Minimal noninteractive lab PID 1. Only getpid, write, nanosleep.
.section .text
.global _start
.type _start, %function
_start:
    mov x8, #172
    svc #0
    cmp x0, #1
    b.ne 1f
    mov x0, #1
    adr x1, greeting
    mov x2, #(greeting_end-greeting)
    mov x8, #64
    svc #0
1:
    adr x0, delay
    mov x1, #0
    mov x8, #101
    svc #0
    b 1b
greeting:
    .ascii "R82 userspace getpid=1\n"
greeting_end:
.balign 8
delay:
    .quad 5, 0
.section .note.GNU-stack,"",%progbits
