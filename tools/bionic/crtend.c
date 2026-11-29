/* Terminators for the arrays opened in crtbegin.c. */
__attribute__((section(".preinit_array"), used)) static void (*__PREINIT_END__)(void) = 0;
__attribute__((section(".init_array"), used)) static void (*__INIT_END__)(void) = 0;
__attribute__((section(".fini_array"), used)) static void (*__FINI_END__)(void) = 0;
