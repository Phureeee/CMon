/*
 * cmon_powershell.exe — lightweight sandbox PowerShell shim for WMI/CIM HWID queries.
 * Placed strictly inside the isolated bwrap Wine prefix at
 *   C:\windows\system32\WindowsPowerShell\v1.0\powershell.exe
 * so commands like:
 *   powershell -Command "Get-CimInstance -ClassName Win32_BaseBoard | Select-Object -ExpandProperty SerialNumber"
 * return the configured Sandbox Registry Profile values instead of failing in Wine's stub.
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <ctype.h>

static int ci_contains(const char *hay, const char *needle) {
    size_t nlen = strlen(needle);
    if (!nlen) return 1;
    for (; *hay; hay++) {
        size_t i = 0;
        while (i < nlen && hay[i] &&
               tolower((unsigned char)hay[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) return 1;
    }
    return 0;
}

static const char *get_env_or(const char *name, const char *fallback, char *buf, DWORD sz) {
    DWORD n = GetEnvironmentVariableA(name, buf, sz);
    if (n > 0 && n < sz) return buf;
    return fallback;
}

static void write_line(const char *s) {
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD written = 0;
    if (h && h != INVALID_HANDLE_VALUE) {
        WriteFile(h, s, (DWORD)strlen(s), &written, NULL);
        WriteFile(h, "\r\n", 2, &written, NULL);
    } else {
        printf("%s\r\n", s);
        fflush(stdout);
    }
}

int main(void) {
    const char *cmd = GetCommandLineA();
    char buf[256];

    if (!cmd) return 0;

    if (ci_contains(cmd, "Win32_BaseBoard")) {
        if (ci_contains(cmd, "Manufacturer"))
            write_line(get_env_or("CMON_SYS_MANUFACTURER", "ASUS", buf, sizeof(buf)));
        else if (ci_contains(cmd, "Product"))
            write_line(get_env_or("CMON_BOARD_PRODUCT", "PRIME B660M-A", buf, sizeof(buf)));
        else
            write_line(get_env_or("CMON_BASEBOARD_SERIAL", "220198475601234", buf, sizeof(buf)));
        return 0;
    }

    if (ci_contains(cmd, "Win32_BIOS")) {
        if (ci_contains(cmd, "SMBIOSBIOSVersion") || ci_contains(cmd, "BIOSVersion") || ci_contains(cmd, "Version"))
            write_line(get_env_or("CMON_BIOS_VERSION", "2403", buf, sizeof(buf)));
        else if (ci_contains(cmd, "Manufacturer"))
            write_line(get_env_or("CMON_BIOS_VENDOR", "American Megatrends Inc.", buf, sizeof(buf)));
        else
            write_line(get_env_or("CMON_BASEBOARD_SERIAL", "220198475601234", buf, sizeof(buf)));
        return 0;
    }

    if (ci_contains(cmd, "Win32_ComputerSystemProduct")) {
        if (ci_contains(cmd, "UUID"))
            write_line(get_env_or("CMON_MACHINE_GUID", "00000000-0000-4000-8000-000000000001", buf, sizeof(buf)));
        else if (ci_contains(cmd, "Vendor"))
            write_line(get_env_or("CMON_SYS_MANUFACTURER", "ASUS", buf, sizeof(buf)));
        else if (ci_contains(cmd, "Name"))
            write_line(get_env_or("CMON_SYS_PRODUCT", "System Product Name", buf, sizeof(buf)));
        else
            write_line(get_env_or("CMON_MACHINE_GUID", "00000000-0000-4000-8000-000000000001", buf, sizeof(buf)));
        return 0;
    }

    if (ci_contains(cmd, "Win32_DiskDrive")) {
        write_line(get_env_or("CMON_DISK_SERIAL", "S5GXNF0R123456", buf, sizeof(buf)));
        return 0;
    }

    if (ci_contains(cmd, "Win32_Processor")) {
        write_line(get_env_or("CMON_CPU_ID", "BFEBFBFF000906EA", buf, sizeof(buf)));
        return 0;
    }

    if (ci_contains(cmd, "Win32_ComputerSystem")) {
        if (ci_contains(cmd, "Manufacturer"))
            write_line(get_env_or("CMON_SYS_MANUFACTURER", "ASUS", buf, sizeof(buf)));
        else if (ci_contains(cmd, "Model"))
            write_line(get_env_or("CMON_SYS_PRODUCT", "System Product Name", buf, sizeof(buf)));
        else
            write_line(get_env_or("CMON_COMPUTER_NAME", "DESKTOP-CMON", buf, sizeof(buf)));
        return 0;
    }

    return 0;
}
