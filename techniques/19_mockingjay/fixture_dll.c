/* Minimal self-contained host DLL fixture for the Mockingjay lab.
 * It provides an RWX .autoloa section with an msys-style autoload stub so the
 * technique has a stable vulnerable DLL even on Windows hosts without Git/MSYS
 * (msys-2.0.dll). It is only used as a test precondition by the lab victim. */
#include <windows.h>

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved)
{
    (void)hinst;
    (void)reason;
    (void)reserved;
    return TRUE;
}
