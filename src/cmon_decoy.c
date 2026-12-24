#include <windows.h>

/* Harmless idle Windows decoy process for CMon Pro sandbox analysis.
 * Runs inside the isolated bwrap prefix under a chosen process name so
 * CMon Pro can record cross-process API calls targeting it.
 */
static LRESULT CALLBACK decoy_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_DESTROY) {
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

int WINAPI WinMain(HINSTANCE hInst, HINSTANCE hPrev, LPSTR cmdLine, int showCmd) {
    (void)hPrev;
    (void)showCmd;

    WNDCLASSW wc;
    ZeroMemory(&wc, sizeof(wc));
    wc.lpfnWndProc = decoy_wndproc;
    wc.hInstance = hInst;
    wc.lpszClassName = L"CMonDecoyWindow";
    RegisterClassW(&wc);

    wchar_t title[256];
    MultiByteToWideChar(CP_UTF8, 0, (cmdLine && cmdLine[0]) ? cmdLine : "CMon Decoy", -1, title, 255);
    title[255] = 0;

    /* Hidden message-only window so EnumWindows / FindWindowW can see it too. */
    CreateWindowExW(0, wc.lpszClassName, title, WS_OVERLAPPEDWINDOW,
                    0, 0, 160, 90, NULL, NULL, hInst, NULL);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}
