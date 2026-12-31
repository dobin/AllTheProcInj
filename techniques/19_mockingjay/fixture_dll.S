/* RWX .autoloa section with the same 16-byte autoload stub pattern and name
 * layout that msys-2.0.dll uses. The stub jumps through the relocated pointer
 * at +0x25 to fixture_target; the name string starts at +0x2d. */
.section .autoloa,"awx"
.global fixture_stub
fixture_stub:
    .byte 0x48,0x8b,0x05,0x1e,0x00,0x00,0x00
    .byte 0xff,0xe0
    .byte 0x48,0x8b,0x05,0x09,0x00,0x00,0x00
    .fill 0x15, 1, 0x90
    .quad fixture_target
    .asciz "GetForegroundWindow"
    .fill 0x2000 - (. - fixture_stub), 1, 0x00

.text
.global fixture_target
fixture_target:
    xor %eax, %eax
    ret
