#ifndef PRIMO_ASM_COMPAT_H
#define PRIMO_ASM_COMPAT_H

/*
 * ELF / Mach-O differences for the hand-written AArch64 assembly (.S files).
 *
 * The kernels are written for ELF (Linux, Android). Apple's assembler
 * (Mach-O, macOS) differs in four ways that matter here:
 *   - C-visible symbols carry a leading underscore: C_SYM(name).
 *   - .type / .size don't exist: FUNC_TYPE, OBJ_TYPE and ASM_SIZE expand to
 *     nothing there.
 *   - Page addressing is sym@PAGE / sym@PAGEOFF instead of sym / :lo12:sym:
 *     the adr_page assembler macro hides it (an assembler macro, not a C one,
 *     because the two instructions need a statement separator and ';' starts
 *     a comment in Apple's assembler).
 *   - Read-only data lives in __TEXT,__const, and there is no
 *     .note.GNU-stack: RODATA_SECTION and GNU_STACK_NOTE.
 */

#if defined(__APPLE__)
#define C_SYM(name) _##name
#define FUNC_TYPE(name)
#define OBJ_TYPE(name)
#define ASM_SIZE(name)
#define RODATA_SECTION .section __TEXT,__const
#define GNU_STACK_NOTE
#else
#define C_SYM(name) name
#define FUNC_TYPE(name) .type name, %function
#define OBJ_TYPE(name) .type name, %object
#define ASM_SIZE(name) .size name, . - name
#define RODATA_SECTION .section .rodata
#define GNU_STACK_NOTE .section .note.GNU-stack,"",%progbits
#endif

/* adr_page reg, sym: reg = address of sym (+/-4 GiB, PC-relative). */
.macro adr_page reg, sym
#if defined(__APPLE__)
    adrp    \reg, \sym@PAGE
    add     \reg, \reg, \sym@PAGEOFF
#else
    adrp    \reg, \sym
    add     \reg, \reg, :lo12:\sym
#endif
.endm

#endif /* PRIMO_ASM_COMPAT_H */
