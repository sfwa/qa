/*
 * Reusable bare-metal Cortex-M startup for SFWA QEMU target test execution.
 *
 * Features:
 *   - Default DIV_0_TRP (-DSFWA_QA_QEMU_TRAP_DIV_ZERO) to trap integer divide-by-zero
 *   - Optional UNALIGN_TRP (-DSFWA_QA_QEMU_TRAP_UNALIGNED) to trap unaligned memory accesses
 *   - Hardware FPU enable when compiled with __ARM_FP
 *   - Full .data copy, .bss zeroing, and C++ .init_array execution
 *   - Exact runtime stack high-water mark measured from &_estack via 0xA5A5A5A5 stack painting
 *   - ARM semihosting console output and exact exit status propagation
 */
#include <stddef.h>
#include <stdint.h>

#ifdef SFWA_QA_QEMU_RDIMON
#include <stdio.h>
extern void initialise_monitor_handles(void);
#endif

extern uint32_t _estack;
extern uint32_t _sstack;
extern uint32_t _sidata;
extern uint32_t _sdata;
extern uint32_t _edata;
extern uint32_t _sbss;
extern uint32_t _ebss;

typedef void (*init_fn_t)(void);
extern const init_fn_t __preinit_array_start[];
extern const init_fn_t __preinit_array_end[];
extern const init_fn_t __init_array_start[];
extern const init_fn_t __init_array_end[];
extern int main(void);

#define SCB_CCR  (*(volatile uint32_t *)0xE000ED14U)
#define SCB_CFSR (*(volatile uint32_t *)0xE000ED28U)
#define SCB_HFSR (*(volatile uint32_t *)0xE000ED2CU)
#define CPACR    (*(volatile uint32_t *)0xE000ED88U)

__attribute__((weak)) void _init(void) {}
__attribute__((weak)) void _fini(void) {}

#ifdef SFWA_QA_QEMU_TRAP_UNALIGNED
/*
 * Newlib's ARMv7-M assembly memcpy/memmove/memset assume CCR.UNALIGN_TRP=0 and
 * issue unaligned ldrh/ldr instructions on odd-length copies. Provide strictly
 * aligned byte helpers only when UNALIGN_TRP is explicitly opted in so valid
 * std::memcpy/memset calls work while unaligned pointer dereferences still trap.
 */
__attribute__((optimize("no-tree-loop-distribute-patterns")))
void *memcpy(void *dst, const void *src, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    for (size_t i = 0U; i < n; ++i) {
        d[i] = s[i];
    }
    return dst;
}

__attribute__((optimize("no-tree-loop-distribute-patterns")))
void *memmove(void *dst, const void *src, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    if (d < s) {
        for (size_t i = 0U; i < n; ++i) {
            d[i] = s[i];
        }
    } else if (d > s) {
        for (size_t i = n; i > 0U; --i) {
            d[i - 1U] = s[i - 1U];
        }
    }
    return dst;
}

__attribute__((optimize("no-tree-loop-distribute-patterns")))
void *memset(void *dst, int c, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char v = (unsigned char)c;
    for (size_t i = 0U; i < n; ++i) {
        d[i] = v;
    }
    return dst;
}

__attribute__((optimize("no-tree-loop-distribute-patterns")))
int memcmp(const void *a, const void *b, size_t n) {
    const unsigned char *pa = (const unsigned char *)a;
    const unsigned char *pb = (const unsigned char *)b;
    for (size_t i = 0U; i < n; ++i) {
        if (pa[i] != pb[i]) {
            return (int)pa[i] - (int)pb[i];
        }
    }
    return 0;
}
#endif

static void run_init_arrays(void) {
    for (const init_fn_t *fn = __preinit_array_start; fn < __preinit_array_end; ++fn) {
        if (*fn != 0) {
            (*fn)();
        }
    }
    for (const init_fn_t *fn = __init_array_start; fn < __init_array_end; ++fn) {
        if (*fn != 0) {
            (*fn)();
        }
    }
}

static int semihost(int op, const void *arg) {
    register int r0 __asm__("r0") = op;
    register const void *r1 __asm__("r1") = arg;
    __asm__ volatile("bkpt 0xAB" : "+r"(r0) : "r"(r1) : "memory");
    return r0;
}

static void sh_print(const char *s) {
    (void)semihost(0x04, s);
}

static void sh_print_hex32(uint32_t v) {
    static const char hex[] = "0123456789abcdef";
    char buf[11];
    buf[0] = '0';
    buf[1] = 'x';
    for (int i = 0; i < 8; ++i) {
        buf[9 - i] = hex[v & 0xFU];
        v >>= 4U;
    }
    buf[10] = '\0';
    sh_print(buf);
}

static void sh_print_u32(uint32_t v) {
    char buf[16];
    int i = 15;
    buf[i] = '\0';
    do {
        buf[--i] = (char)('0' + (v % 10U));
        v /= 10U;
    } while (v != 0U);
    sh_print(&buf[i]);
}

static void sh_print_i32(int32_t v) {
    if (v < 0) {
        sh_print("-");
        sh_print_u32((uint32_t)(-(v + 1)) + 1U);
    } else {
        sh_print_u32((uint32_t)v);
    }
}

static void sh_exit(int code) {
    /* SYS_EXIT_EXTENDED (0x20): { ADP_Stopped_ApplicationExit (0x20026), exit_code } */
    uint32_t block[2];
    block[0] = 0x20026U;
    block[1] = (uint32_t)code;
    (void)semihost(0x20, block);
    /* Fallback to legacy SYS_EXIT (0x18) */
    (void)semihost(0x18, (const void *)(uintptr_t)(code == 0 ? 0x20026U : 0x20023U));
    for (;;) {
    }
}

/*
 * Paint the entire free stack region [&_sstack, SP) with 0xA5A5A5A5 using
 * register-only assembly so zero unpainted gap is left below SP.
 */
__attribute__((noinline)) static void paint_stack(void) {
    uint32_t *cur = &_sstack;
    uint32_t *end = 0;
    uint32_t pattern = 0xA5A5A5A5U;
    __asm__ volatile(
        "  mov %1, sp\n"
        "0:\n"
        "  cmp %0, %1\n"
        "  bhs 1f\n"
        "  str %2, [%0], #4\n"
        "  b 0b\n"
        "1:\n"
        : "+r"(cur), "=&r"(end)
        : "r"(pattern)
        : "cc", "memory");
}

__attribute__((noinline)) static uint32_t measure_stack_hwm(int *overflow_out) {
    const volatile uint32_t *p = &_sstack;
    const volatile uint32_t *const top = &_estack;
    while (p < top && *p == 0xA5A5A5A5U) {
        ++p;
    }
    if (overflow_out != 0) {
        *overflow_out = (p == &_sstack) ? 1 : 0;
    }
    return (uint32_t)((uintptr_t)top - (uintptr_t)p);
}

void Fault_Handler(void) {
    sh_print("\n[SFWA-QEMU] FAULT CFSR=");
    sh_print_hex32(SCB_CFSR);
    sh_print(" HFSR=");
    sh_print_hex32(SCB_HFSR);
    sh_print("\n");
    sh_exit(99);
}

void Default_Handler(void) {
    sh_print("\n[SFWA-QEMU] UNEXPECTED_IRQ\n");
    sh_exit(98);
}

void Reset_Handler(void) {
#ifdef SFWA_QA_QEMU_TRAP_UNALIGNED
    SCB_CCR |= (1U << 3U);
    __asm__ volatile("dsb\n isb");
#endif
#ifdef SFWA_QA_QEMU_TRAP_DIV_ZERO
    SCB_CCR |= (1U << 4U);
    __asm__ volatile("dsb\n isb");
#endif
#if defined(__ARM_FP)
    CPACR |= (0xFU << 20U);
    __asm__ volatile("dsb\n isb");
#endif
    const volatile uint32_t *src = &_sidata;
    for (volatile uint32_t *dst = &_sdata; dst < &_edata; ++dst) {
        *dst = *src++;
    }
    for (volatile uint32_t *dst = &_sbss; dst < &_ebss; ++dst) {
        *dst = 0U;
    }

    paint_stack();

#ifdef SFWA_QA_QEMU_RDIMON
    initialise_monitor_handles();
#endif
    run_init_arrays();

    const int rc = main();

#ifdef SFWA_QA_QEMU_RDIMON
    (void)fflush(NULL);
#endif
    int overflow = 0;
    const uint32_t hwm = measure_stack_hwm(&overflow);
    if (overflow != 0) {
        sh_print("\n[SFWA-QEMU] STACK_OVERFLOW\n");
    }
    sh_print("\n[SFWA-QEMU] EXIT=");
    sh_print_i32((int32_t)rc);
    sh_print(" STACK_HWM=");
    sh_print_u32(hwm);
    sh_print("\n");
    sh_exit(overflow != 0 ? 97 : rc);
}

__attribute__((section(".vectors"), used)) void (*const vectors[16])(void) = {
    (void (*)(void))&_estack,
    Reset_Handler,
    Fault_Handler,
    Fault_Handler,
    Fault_Handler,
    Fault_Handler,
    Fault_Handler,
    0,
    0,
    0,
    0,
    Default_Handler,
    Default_Handler,
    0,
    Default_Handler,
    Default_Handler,
};
