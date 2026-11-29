/* The Android platform ships no libunwind.so for executables; with panic=abort Rust never
 * unwinds, so the only remaining user is backtrace capture, which simply reports no frames. */
typedef int _Unwind_Reason_Code;
typedef void* _Unwind_Trace_Fn;
#define _URC_END_OF_STACK 5
_Unwind_Reason_Code _Unwind_Backtrace(_Unwind_Trace_Fn f, void* a) { (void)f; (void)a; return _URC_END_OF_STACK; }
unsigned long _Unwind_GetIP(void* c) { (void)c; return 0; }
unsigned long _Unwind_GetIPInfo(void* c, int* b) { (void)c; if (b) *b = 0; return 0; }
unsigned long _Unwind_GetCFA(void* c) { (void)c; return 0; }
unsigned long _Unwind_GetLanguageSpecificData(void* c) { (void)c; return 0; }
unsigned long _Unwind_GetRegionStart(void* c) { (void)c; return 0; }
unsigned long _Unwind_GetDataRelBase(void* c) { (void)c; return 0; }
unsigned long _Unwind_GetTextRelBase(void* c) { (void)c; return 0; }
void* _Unwind_FindEnclosingFunction(void* pc) { (void)pc; return 0; }
void _Unwind_SetGR(void* c, int i, unsigned long v) { (void)c; (void)i; (void)v; }
void _Unwind_SetIP(void* c, unsigned long v) { (void)c; (void)v; }
void _Unwind_DeleteException(void* e) { (void)e; }
_Unwind_Reason_Code _Unwind_RaiseException(void* e) { (void)e; __builtin_trap(); }
void _Unwind_Resume(void* e) { (void)e; __builtin_trap(); }
