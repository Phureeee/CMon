#include <windows.h>
#include <stdio.h>

int main(void) {
    const wchar_t *path = L"C:\\cmon_test.txt";
    const char *msg = "Hello from CMon test target!\n";
    DWORD written = 0, read_bytes = 0;
    char buf[128] = {0};

    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "CreateFileW failed: %lu\n", GetLastError());
        return 1;
    }

    WriteFile(h, msg, (DWORD)strlen(msg), &written, NULL);
    SetFilePointer(h, 0, NULL, FILE_BEGIN);
    ReadFile(h, buf, sizeof(buf) - 1, &read_bytes, NULL);
    CloseHandle(h);

    printf("Wrote %lu bytes, read %lu bytes: %s", written, read_bytes, buf);
    return 0;
}
