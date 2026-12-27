#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Realistic Fake Discord process for CMon Pro sandbox analysis.
 * - Runs as Discord.exe with a Chrome_WidgetWin_1 window titled "Discord".
 * - Serves \\.\pipe\discord-ipc-0 through discord-ipc-9 using Discord's
 *   binary IPC framing: [u32 opcode LE][u32 length LE][JSON].
 * - Handles HANDSHAKE (0), FRAME (1: SET_ACTIVITY, GET_USER, SUBSCRIBE,
 *   UNSUBSCRIBE, AUTHORIZE, AUTHENTICATE, GET_GUILDS, GET_CHANNELS),
 *   CLOSE (2), and PING (3 -> PONG 4).
 * - Logs all calls and JSON payloads to CMON_DISCORD_LOG.
 */

struct fake_guild {
    char id[64];
    char name[128];
};

struct fake_channel {
    char id[64];
    char guild_id[64];
    char name[128];
};

static char g_user[128] = "cmon_user";
static char g_uid[64] = "123456789012345678";
static char g_avatar[128] = "0";
static struct fake_guild g_guilds[16];
static int g_guild_count = 0;
static struct fake_channel g_channels[32];
static int g_channel_count = 0;
static char g_log_path[MAX_PATH] = "";

static void init_default_lists(void) {
    if (g_guild_count == 0) {
        strcpy(g_guilds[0].id, "111111111111111111");
        strcpy(g_guilds[0].name, "CMon Server");
        g_guild_count = 1;
    }
    if (g_channel_count == 0) {
        strcpy(g_channels[0].id, "222222222222222222");
        strcpy(g_channels[0].guild_id, g_guilds[0].id);
        strcpy(g_channels[0].name, "general");
        g_channel_count = 1;
    }
}

/* Format: "name:id;name:id;..." */
static void parse_guilds_env(const char *raw) {
    char buf[2048];
    strncpy(buf, raw, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = 0;
    char *tok = strtok(buf, ";");
    while (tok && g_guild_count < 16) {
        while (*tok == ' ') tok++;
        char *sep = strrchr(tok, ':');
        if (sep && sep != tok) {
            *sep = 0;
            const char *name = tok;
            const char *id = sep + 1;
            if (name[0] && id[0]) {
                snprintf(g_guilds[g_guild_count].name, sizeof(g_guilds[0].name), "%s", name);
                snprintf(g_guilds[g_guild_count].id, sizeof(g_guilds[0].id), "%s", id);
                g_guild_count++;
            }
        }
        tok = strtok(NULL, ";");
    }
}

/* Format: "name:id[:guild_id];..." */
static void parse_channels_env(const char *raw) {
    char buf[4096];
    strncpy(buf, raw, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = 0;
    char *tok = strtok(buf, ";");
    while (tok && g_channel_count < 32) {
        while (*tok == ' ') tok++;
        char *c1 = strchr(tok, ':');
        if (c1 && c1 != tok) {
            *c1 = 0;
            char *c2 = strchr(c1 + 1, ':');
            const char *name = tok;
            const char *id = c1 + 1;
            const char *gid = (g_guild_count > 0) ? g_guilds[0].id : "111111111111111111";
            if (c2) {
                *c2 = 0;
                if (c2[1]) gid = c2 + 1;
            }
            if (name[0] && id[0]) {
                snprintf(g_channels[g_channel_count].name, sizeof(g_channels[0].name), "%s", name);
                snprintf(g_channels[g_channel_count].id, sizeof(g_channels[0].id), "%s", id);
                snprintf(g_channels[g_channel_count].guild_id, sizeof(g_channels[0].guild_id), "%s", gid);
                g_channel_count++;
            }
        }
        tok = strtok(NULL, ";");
    }
}
static CRITICAL_SECTION g_log_cs;

static void log_line(const char *tag, const char *msg) {
    if (!g_log_path[0]) return;
    EnterCriticalSection(&g_log_cs);
    HANDLE h = CreateFileA(g_log_path, FILE_APPEND_DATA,
                           FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        char buf[4096];
        int n = snprintf(buf, sizeof(buf), "[%s] %s\r\n", tag, msg ? msg : "");
        if (n > 0) {
            if (n >= (int)sizeof(buf)) n = (int)sizeof(buf) - 1;
            DWORD written = 0;
            WriteFile(h, buf, (DWORD)n, &written, NULL);
        }
        CloseHandle(h);
    }
    LeaveCriticalSection(&g_log_cs);
}

static BOOL read_exact(HANDLE pipe, void *buf, DWORD len) {
    unsigned char *p = (unsigned char *)buf;
    DWORD got = 0;
    while (got < len) {
        DWORD n = 0;
        if (!ReadFile(pipe, p + got, len - got, &n, NULL) || n == 0) {
            return FALSE;
        }
        got += n;
    }
    return TRUE;
}

static BOOL write_frame(HANDLE pipe, unsigned int opcode, const char *json, unsigned int len) {
    unsigned char hdr[8];
    memcpy(hdr, &opcode, 4);
    memcpy(hdr + 4, &len, 4);
    DWORD written = 0;
    if (!WriteFile(pipe, hdr, 8, &written, NULL) || written != 8) return FALSE;
    if (len > 0) {
        if (!WriteFile(pipe, json, len, &written, NULL) || written != len) return FALSE;
    }
    return TRUE;
}

static void extract_json_str(const char *json, const char *key, char *out, size_t out_sz) {
    out[0] = 0;
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != ':') return;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != '"') return;
    p++;
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < out_sz) {
        if (*p == '\\' && p[1]) p++;
        out[i++] = *p++;
    }
    out[i] = 0;
}

struct pipe_arg {
    int index;
};

static DWORD WINAPI pipe_server_thread(LPVOID param) {
    struct pipe_arg *pa = (struct pipe_arg *)param;
    int idx = pa->index;
    free(pa);

    wchar_t pipe_name[64];
    swprintf(pipe_name, 64, L"\\\\.\\pipe\\discord-ipc-%d", idx);
    char tag[32];
    snprintf(tag, sizeof(tag), "ipc-%d", idx);

    for (;;) {
        HANDLE pipe = CreateNamedPipeW(
            pipe_name,
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES,
            65536,
            65536,
            0,
            NULL
        );
        if (pipe == INVALID_HANDLE_VALUE) {
            Sleep(500);
            continue;
        }

        BOOL connected = ConnectNamedPipe(pipe, NULL) ? TRUE : (GetLastError() == ERROR_PIPE_CONNECTED);
        if (!connected) {
            CloseHandle(pipe);
            continue;
        }

        log_line(tag, "CONNECT client opened pipe");

        for (;;) {
            unsigned int hdr[2];
            if (!read_exact(pipe, hdr, 8)) break;
            unsigned int opcode = hdr[0];
            unsigned int length = hdr[1];
            if (length > 1024 * 1024) break;

            char *payload = (char *)malloc(length + 1);
            if (!payload) break;
            if (length > 0 && !read_exact(pipe, payload, length)) {
                free(payload);
                break;
            }
            payload[length] = 0;

            if (opcode == 0) {
                /* HANDSHAKE -> READY */
                char msg[1536];
                snprintf(msg, sizeof(msg), "HANDSHAKE %s", payload);
                log_line(tag, msg);
                char resp[1024];
                int rlen = snprintf(
                    resp, sizeof(resp),
                    "{\"cmd\":\"DISPATCH\",\"data\":{\"v\":1,"
                    "\"config\":{\"cdn_host\":\"cdn.discordapp.com\","
                    "\"api_endpoint\":\"//discord.com/api\","
                    "\"environment\":\"production\"},"
                    "\"user\":{\"id\":\"%s\",\"username\":\"%s\","
                    "\"discriminator\":\"0\",\"global_name\":\"%s\","
                    "\"avatar\":\"%s\",\"bot\":false,\"flags\":0,\"premium_type\":0}},"
                    "\"evt\":\"READY\",\"nonce\":null}",
                    g_uid, g_user, g_user, g_avatar
                );
                if (rlen > 0) write_frame(pipe, 1, resp, (unsigned int)rlen);
            } else if (opcode == 1) {
                /* FRAME */
                char cmd[64], nonce[128], evt[64];
                extract_json_str(payload, "cmd", cmd, sizeof(cmd));
                extract_json_str(payload, "nonce", nonce, sizeof(nonce));
                extract_json_str(payload, "evt", evt, sizeof(evt));
                if (!cmd[0]) strcpy(cmd, "UNKNOWN");

                char msg[2048];
                snprintf(msg, sizeof(msg), "CMD:%s %s", cmd, payload);
                log_line(tag, msg);

                char nonce_json[160];
                if (nonce[0]) snprintf(nonce_json, sizeof(nonce_json), "\"%s\"", nonce);
                else strcpy(nonce_json, "null");

                char resp[1536];
                int rlen;
                if (!strcmp(cmd, "GET_USER")) {
                    rlen = snprintf(
                        resp, sizeof(resp),
                        "{\"cmd\":\"GET_USER\",\"data\":{"
                        "\"id\":\"%s\",\"username\":\"%s\","
                        "\"discriminator\":\"0\",\"global_name\":\"%s\","
                        "\"avatar\":\"%s\",\"bot\":false,\"flags\":0,\"premium_type\":0},"
                        "\"evt\":null,\"nonce\":%s}",
                        g_uid, g_user, g_user, g_avatar, nonce_json
                    );
                } else if (!strcmp(cmd, "SUBSCRIBE") || !strcmp(cmd, "UNSUBSCRIBE")) {
                    rlen = snprintf(
                        resp, sizeof(resp),
                        "{\"cmd\":\"%s\",\"data\":{\"evt\":\"%s\"},\"evt\":null,\"nonce\":%s}",
                        cmd, evt, nonce_json
                    );
                } else if (!strcmp(cmd, "GET_GUILDS")) {
                    char list_buf[3072];
                    int lp = 0;
                    for (int gi = 0; gi < g_guild_count && lp < (int)sizeof(list_buf) - 256; gi++) {
                        if (gi > 0) list_buf[lp++] = ',';
                        lp += snprintf(list_buf + lp, sizeof(list_buf) - lp,
                                       "{\"id\":\"%s\",\"name\":\"%s\",\"icon_url\":null}",
                                       g_guilds[gi].id, g_guilds[gi].name);
                    }
                    list_buf[lp] = 0;
                    rlen = snprintf(
                        resp, sizeof(resp),
                        "{\"cmd\":\"GET_GUILDS\",\"data\":{\"guilds\":[%s]},\"evt\":null,\"nonce\":%s}",
                        list_buf, nonce_json
                    );
                } else if (!strcmp(cmd, "GET_GUILD")) {
                    char req_gid[64];
                    extract_json_str(payload, "guild_id", req_gid, sizeof(req_gid));
                    int picked = 0;
                    for (int gi = 0; gi < g_guild_count; gi++) {
                        if (req_gid[0] && !strcmp(g_guilds[gi].id, req_gid)) { picked = gi; break; }
                    }
                    rlen = snprintf(
                        resp, sizeof(resp),
                        "{\"cmd\":\"GET_GUILD\",\"data\":{\"id\":\"%s\",\"name\":\"%s\",\"icon_url\":null,\"members\":[],\"vanity_url_code\":null},\"evt\":null,\"nonce\":%s}",
                        g_guilds[picked].id, g_guilds[picked].name, nonce_json
                    );
                } else if (!strcmp(cmd, "GET_CHANNELS")) {
                    char req_gid[64];
                    extract_json_str(payload, "guild_id", req_gid, sizeof(req_gid));
                    char list_buf[3072];
                    int lp = 0, added = 0;
                    for (int ci = 0; ci < g_channel_count && lp < (int)sizeof(list_buf) - 256; ci++) {
                        if (req_gid[0] && strcmp(g_channels[ci].guild_id, req_gid) != 0) continue;
                        if (added > 0) list_buf[lp++] = ',';
                        lp += snprintf(list_buf + lp, sizeof(list_buf) - lp,
                                       "{\"id\":\"%s\",\"guild_id\":\"%s\",\"name\":\"%s\",\"type\":0}",
                                       g_channels[ci].id, g_channels[ci].guild_id, g_channels[ci].name);
                        added++;
                    }
                    list_buf[lp] = 0;
                    rlen = snprintf(
                        resp, sizeof(resp),
                        "{\"cmd\":\"GET_CHANNELS\",\"data\":{\"channels\":[%s]},\"evt\":null,\"nonce\":%s}",
                        list_buf, nonce_json
                    );
                } else if (!strcmp(cmd, "GET_CHANNEL")) {
                    char req_cid[64];
                    extract_json_str(payload, "channel_id", req_cid, sizeof(req_cid));
                    int picked = 0;
                    for (int ci = 0; ci < g_channel_count; ci++) {
                        if (req_cid[0] && !strcmp(g_channels[ci].id, req_cid)) { picked = ci; break; }
                    }
                    rlen = snprintf(
                        resp, sizeof(resp),
                        "{\"cmd\":\"GET_CHANNEL\",\"data\":{\"id\":\"%s\",\"guild_id\":\"%s\",\"name\":\"%s\",\"type\":0,\"topic\":\"\"},\"evt\":null,\"nonce\":%s}",
                        g_channels[picked].id, g_channels[picked].guild_id, g_channels[picked].name, nonce_json
                    );
                } else if (!strcmp(cmd, "SET_ACTIVITY")) {
                    rlen = snprintf(
                        resp, sizeof(resp),
                        "{\"cmd\":\"SET_ACTIVITY\",\"data\":{\"state\":\"active\"},\"evt\":null,\"nonce\":%s}",
                        nonce_json
                    );
                } else {
                    rlen = snprintf(
                        resp, sizeof(resp),
                        "{\"cmd\":\"%s\",\"data\":{},\"evt\":null,\"nonce\":%s}",
                        cmd, nonce_json
                    );
                }
                if (rlen > 0) write_frame(pipe, 1, resp, (unsigned int)rlen);
            } else if (opcode == 2) {
                log_line(tag, "CLOSE client requested close");
                free(payload);
                break;
            } else if (opcode == 3) {
                log_line(tag, "PING -> PONG");
                write_frame(pipe, 4, payload, length);
            }

            free(payload);
        }

        log_line(tag, "DISCONNECT client closed pipe");
        FlushFileBuffers(pipe);
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
    }
    return 0;
}

static LRESULT CALLBACK discord_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_DESTROY) {
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

int WINAPI WinMain(HINSTANCE hInst, HINSTANCE hPrev, LPSTR cmdLine, int showCmd) {
    (void)hPrev;
    (void)cmdLine;
    (void)showCmd;

    InitializeCriticalSection(&g_log_cs);

    DWORD n;
    char tmp[MAX_PATH];
    n = GetEnvironmentVariableA("CMON_DISCORD_USER", tmp, sizeof(tmp));
    if (n > 0 && n < sizeof(g_user)) strcpy(g_user, tmp);
    n = GetEnvironmentVariableA("CMON_DISCORD_ID", tmp, sizeof(tmp));
    if (n > 0 && n < sizeof(g_uid)) strcpy(g_uid, tmp);
    n = GetEnvironmentVariableA("CMON_DISCORD_AVATAR", tmp, sizeof(tmp));
    if (n > 0 && n < sizeof(g_avatar)) strcpy(g_avatar, tmp);
    {
        char big[4096];
        DWORD gn = GetEnvironmentVariableA("CMON_DISCORD_GUILDS", big, sizeof(big));
        if (gn > 0 && gn < sizeof(big)) parse_guilds_env(big);
        else {
            char gid[64] = "", gname[128] = "";
            if (GetEnvironmentVariableA("CMON_DISCORD_GUILD_ID", gid, sizeof(gid)) > 0 &&
                GetEnvironmentVariableA("CMON_DISCORD_GUILD_NAME", gname, sizeof(gname)) > 0) {
                snprintf(g_guilds[0].id, sizeof(g_guilds[0].id), "%s", gid);
                snprintf(g_guilds[0].name, sizeof(g_guilds[0].name), "%s", gname);
                g_guild_count = 1;
            }
        }
        gn = GetEnvironmentVariableA("CMON_DISCORD_CHANNELS", big, sizeof(big));
        if (gn > 0 && gn < sizeof(big)) parse_channels_env(big);
        else {
            char cid[64] = "", cname[128] = "";
            if (GetEnvironmentVariableA("CMON_DISCORD_CHANNEL_ID", cid, sizeof(cid)) > 0 &&
                GetEnvironmentVariableA("CMON_DISCORD_CHANNEL_NAME", cname, sizeof(cname)) > 0) {
                snprintf(g_channels[0].id, sizeof(g_channels[0].id), "%s", cid);
                snprintf(g_channels[0].name, sizeof(g_channels[0].name), "%s", cname);
                snprintf(g_channels[0].guild_id, sizeof(g_channels[0].guild_id), "%s",
                         g_guild_count > 0 ? g_guilds[0].id : "111111111111111111");
                g_channel_count = 1;
            }
        }
    }
    init_default_lists();
    n = GetEnvironmentVariableA("CMON_DISCORD_LOG", tmp, sizeof(tmp));
    if (n > 0 && n < sizeof(g_log_path)) strcpy(g_log_path, tmp);

    log_line("discord", "READY listening on \\\\.\\pipe\\discord-ipc-0..9");

    /* Real Discord clients probe discord-ipc-0 through discord-ipc-9. */
    for (int i = 0; i < 10; i++) {
        struct pipe_arg *pa = (struct pipe_arg *)malloc(sizeof(*pa));
        if (pa) {
            pa->index = i;
            HANDLE th = CreateThread(NULL, 0, pipe_server_thread, pa, 0, NULL);
            if (th) CloseHandle(th);
        }
    }

    WNDCLASSW wc;
    ZeroMemory(&wc, sizeof(wc));
    wc.lpfnWndProc = discord_wndproc;
    wc.hInstance = hInst;
    wc.lpszClassName = L"Chrome_WidgetWin_1";
    RegisterClassW(&wc);

    CreateWindowExW(0, wc.lpszClassName, L"Discord", WS_OVERLAPPEDWINDOW,
                    0, 0, 200, 120, NULL, NULL, hInst, NULL);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}
