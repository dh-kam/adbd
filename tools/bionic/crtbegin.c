/* Minimal Bionic crtbegin_dynamic replacement (no NDK): `_start` -> `__libc_init`.
 * Mirrors bionic/libc/arch-common/bionic/crtbegin.c. Built with the host's aarch64 gcc. */
typedef struct {
  void (**preinit_array)(void);
  void (**init_array)(void);
  void (**fini_array)(void);
} structors_array_t;

extern int main(int, char**, char**);
extern void __libc_init(void* raw_args, void (*onexit)(void),
                        int (*slingshot)(int, char**, char**),
                        structors_array_t const* const structors) __attribute__((noreturn));

/* -1 sentinels open the arrays (crtend.c closes them with 0); bionic skips both. */
__attribute__((section(".preinit_array"), used)) static void (*__PREINIT_ARRAY__)(void) = (void (*)(void))-1;
__attribute__((section(".init_array"), used)) static void (*__INIT_ARRAY__)(void) = (void (*)(void))-1;
__attribute__((section(".fini_array"), used)) static void (*__FINI_ARRAY__)(void) = (void (*)(void))-1;

__attribute__((used, visibility("hidden"))) void _start_main(void* raw_args) {
  structors_array_t a = {&__PREINIT_ARRAY__, &__INIT_ARRAY__, &__FINI_ARRAY__};
  __libc_init(raw_args, 0, &main, &a);
}

__asm__(".globl _start\n"
        ".type _start, %function\n"
        "_start:\n"
        "  mov x0, sp\n"
        "  b _start_main\n");

__attribute__((visibility("hidden"))) void* __dso_handle = &__dso_handle;

/* ARM64 Bionic requires the executable's TLS segment to be >= 64-byte aligned. */
__attribute__((aligned(64), used)) __thread char __bionic_tls_align_pad;
