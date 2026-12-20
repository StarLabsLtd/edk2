;------------------------------------------------------------------------------
; Copyright (c) 2026, Star Labs Systems. All rights reserved.<BR>
; SPDX-License-Identifier: BSD-2-Clause-Patent
;------------------------------------------------------------------------------

SECTION .text

;------------------------------------------------------------------------------
; UINT32
; EFIAPI
; TriggerSmi (
;   IN UINT32  Command,
;   IN UINT32  Tries
;   );
;
; The handler answers in EAX. The SMI may arrive some time after the write, so
; EAX is watched here: a C compiler could keep something else in it meanwhile.
; Returns Command if no handler answered.
;------------------------------------------------------------------------------
global ASM_PFX(TriggerSmi)
ASM_PFX(TriggerSmi):
    push    ebx
    mov     ecx, [esp + 8]
    mov     edx, [esp + 12]
    mov     eax, ecx
.Trigger:
    out     0b2h, al
    mov     ebx, 10000
.Wait:
    cmp     eax, ecx
    jne     .Return
    pause
    dec     ebx
    jnz     .Wait
    dec     edx
    jnz     .Trigger
.Return:
    pop     ebx
    ret
