#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PROTON_DIR="${CMON_PROTON_DIR:-$HOME/.local/share/Steam/compatibilitytools.d/GE-Proton11-19-x86_64/files}"
OVERLAY_NTDLL="${CMON_OVERLAY_NTDLL:-$ROOT/overlay/ntdll.dll}"
USE_DXVK=1
ALLOW_NET=1
SHOW_DISPLAY=1
FAKE_DEBUGGER=0
INSECURE_TLS=0
BLOCK_SCREENSHOT=0
PROXY_URL=""
MOCK_CERT=""
REG_FILE=""
FILTER=""
EXCLUDE=""
INCLUDE_NTDLL=0
TRACE_ALL=0
LOG_HOST=""
PREFIX_DIR=""
USE_XVFB=0

usage() {
    cat <<EOF
Usage: $0 [options] <program.exe> [args...]

Runs a Windows program using GE-Proton11-19 with the CMon ntdll.dll tracing
overlay inside a strict bubblewrap (bwrap) sandbox. Your real Linux /home,
processes, IPC, network, and Proton install are never modified or exposed.

Options:
  --proton <dir>      Path to Proton's files/ dir (default: GE-Proton11-19-x86_64)
  --no-dxvk           Disable DXVK/VKD3D-Proton/NVAPI overrides
  --filter <dlls>     Comma-separated DLL allowlist (e.g. kernel32,ws2_32,winhttp)
  --exclude <dlls>    Comma-separated DLL blocklist
  --include-ntdll     Also trace ntdll exports
  --trace-all         Trace all processes in the sandbox (default: target exe only)
  --log <file.jsonl>  Write structured JSONL trace to host file
  --prefix <dir>      Reuse a specific sandbox prefix directory (default: temp dir)
  --net               Allow network access (default: enabled)
  --no-net            Disable network access via --unshare-net
  --proxy <url>       Set HTTP/HTTPS proxy inside sandbox (e.g. http://127.0.0.1:8080)
  --mock-cert <file>  Mock certificate (PEM/DER) for WinHTTP reporting only (TLS verification unchanged)
  --reg <file.reg>    Import a .reg file into the sandbox prefix before launching
  --no-display        Run headless without exposing X11 display
  --xvfb              Run under an isolated virtual X11 display (xvfb-run)
  -h, --help          Show this help
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --proton) PROTON_DIR="$(realpath "$2")"; shift 2 ;;
        --no-dxvk) USE_DXVK=0; shift ;;
        --filter) FILTER="$2"; shift 2 ;;
        --exclude) EXCLUDE="$2"; shift 2 ;;
        --include-ntdll) INCLUDE_NTDLL=1; shift ;;
        --trace-all) TRACE_ALL=1; shift ;;
        --log) LOG_HOST="$(realpath -m "$2")"; shift 2 ;;
        --prefix) PREFIX_DIR="$(realpath -m "$2")"; shift 2 ;;
        --net) ALLOW_NET=1; shift ;;
        --no-net) ALLOW_NET=0; shift ;;
        --proxy) PROXY_URL="$2"; shift 2 ;;
        --mock-cert) MOCK_CERT="$(realpath "$2")"; shift 2 ;;
        --reg) REG_FILE="$(realpath "$2")"; shift 2 ;;
        --no-display) SHOW_DISPLAY=0; shift ;;
        --fake-debugger) FAKE_DEBUGGER=1; shift ;;
        --insecure-tls) INSECURE_TLS=1; shift ;;
        --block-screenshot) BLOCK_SCREENSHOT=1; shift ;;
        --xvfb) USE_XVFB=1; shift ;;
        -h|--help) usage; exit 0 ;;
        --) shift; break ;;
        -*) echo "Unknown option: $1" >&2; usage; exit 1 ;;
        *) break ;;
    esac
done

if [ $# -lt 1 ]; then
    usage
    exit 1
fi

if [ ! -f "$OVERLAY_NTDLL" ]; then
    echo "Missing CMon ntdll overlay: $OVERLAY_NTDLL" >&2
    exit 1
fi

EXE_HOST="$(realpath "$1")"
EXE_DIR="$(dirname "$EXE_HOST")"
EXE_NAME="$(basename "$EXE_HOST")"
shift

TMP_SANDBOX=""
if [ -z "$PREFIX_DIR" ]; then
    TMP_SANDBOX="$(mktemp -d -t cmon-sandbox-XXXXXX)"
    PREFIX_DIR="$TMP_SANDBOX/prefix"
    cleanup() {
        if [ -n "$TMP_SANDBOX" ] && [ -d "$TMP_SANDBOX" ]; then
            rm -rf "$TMP_SANDBOX"
        fi
    }
    trap cleanup EXIT
fi

mkdir -p "$PREFIX_DIR/drive_c/cmon_out" "$PREFIX_DIR/home"
if [ -n "$LOG_HOST" ]; then
    mkdir -p "$(dirname "$LOG_HOST")"
    touch "$LOG_HOST"
fi

DLL_OVERRIDES="mscoree,mshtml="
if [ "$USE_DXVK" -eq 1 ] && [ -d "$PROTON_DIR/lib" ]; then
    mkdir -p "$PREFIX_DIR/drive_c/windows/system32" "$PREFIX_DIR/drive_c/windows/syswow64"
    for src in \
        "$PROTON_DIR/lib/wine/dxvk/x86_64-windows" \
        "$PROTON_DIR/lib/wine/vkd3d-proton/x86_64-windows" \
        "$PROTON_DIR/lib/wine/nvapi/x86_64-windows" \
        "$PROTON_DIR/lib/vkd3d/x86_64-windows"; do
        [ -d "$src" ] && cp -f "$src"/*.dll "$PREFIX_DIR/drive_c/windows/system32/" 2>/dev/null || true
    done
    for src in \
        "$PROTON_DIR/lib/wine/dxvk/i386-windows" \
        "$PROTON_DIR/lib/wine/vkd3d-proton/i386-windows" \
        "$PROTON_DIR/lib/wine/nvapi/i386-windows" \
        "$PROTON_DIR/lib/vkd3d/i386-windows"; do
        [ -d "$src" ] && cp -f "$src"/*.dll "$PREFIX_DIR/drive_c/windows/syswow64/" 2>/dev/null || true
    done
    DLL_OVERRIDES="mscoree,mshtml=;d3d8,d3d9,d3d10core,d3d11,d3d12,d3d12core,dxgi,nvapi64,nvofapi64=n,b"
fi

BWRAP_ARGS=(
    --tmpfs /
    --ro-bind /usr /usr
    --symlink usr/bin /bin
    --symlink usr/lib /lib
    --symlink usr/lib64 /lib64
    --symlink usr/sbin /sbin
    --ro-bind /etc/alternatives /etc/alternatives
    --ro-bind /etc/ld.so.cache /etc/ld.so.cache
    --ro-bind /etc/fonts /etc/fonts
    --dev /dev
    --proc /proc
    --ro-bind /sys /sys
    --tmpfs /tmp
    --ro-bind "$PROTON_DIR" /proton
    --ro-bind "$OVERLAY_NTDLL" /proton/lib/wine/x86_64-windows/ntdll.dll
    --bind "$PREFIX_DIR" /sandbox
    --ro-bind "$EXE_DIR" /target
    --setenv HOME /sandbox/home
    --setenv WINEPREFIX /sandbox
    --setenv WINEDLLOVERRIDES "$DLL_OVERRIDES"
    --setenv WINEDEBUG "-all,err+module,err+loaddll"
    --setenv DXVK_LOG_LEVEL "none"
    --setenv CMON_TRACE "1"
    --setenv CMON_PROTECT_SYS_PROCS "1"
    --setenv CMON_HIDE_WINE_REG "1"
    --setenv CMON_EXCLUDE_NOISY "1"
    --setenv PATH "/proton/bin:/usr/bin:/bin"
    --unsetenv DISPLAY
    --unsetenv WAYLAND_DISPLAY
    --unsetenv XAUTHORITY
    --unshare-pid
    --unshare-ipc
    --unshare-uts
    --die-with-parent
    --chdir /target
)

if [ -f "$ROOT/overlay/winhttp.dll" ]; then
    BWRAP_ARGS+=(--ro-bind "$ROOT/overlay/winhttp.dll" /proton/lib/wine/x86_64-windows/winhttp.dll)
fi
if [ -f /etc/machine-id ]; then
    BWRAP_ARGS+=(--ro-bind /etc/machine-id /etc/machine-id)
fi
if [ -d /dev/dri ]; then
    BWRAP_ARGS+=(--dev-bind /dev/dri /dev/dri)
fi
for nvdev in /dev/nvidia0 /dev/nvidiactl /dev/nvidia-modeset /dev/nvidia-uvm /dev/nvidia-uvm-tools /dev/nvidia-caps; do
    if [ -e "$nvdev" ]; then
        BWRAP_ARGS+=(--dev-bind "$nvdev" "$nvdev")
    fi
done
if [ -d /dev/shm ]; then
    BWRAP_ARGS+=(--tmpfs /dev/shm)
fi
BWRAP_ARGS+=(--unsetenv EGL_PLATFORM)
if [ -d /etc/vulkan ]; then
    BWRAP_ARGS+=(--ro-bind /etc/vulkan /etc/vulkan)
fi
if [ -d /etc/glvnd ]; then
    BWRAP_ARGS+=(--ro-bind /etc/glvnd /etc/glvnd)
fi
if [ -d /etc/nvidia ]; then
    BWRAP_ARGS+=(--ro-bind /etc/nvidia /etc/nvidia)
fi

if [ "$ALLOW_NET" -eq 0 ]; then
    BWRAP_ARGS+=(--unshare-net)
else
    [ -f /etc/resolv.conf ] && BWRAP_ARGS+=(--ro-bind /etc/resolv.conf /etc/resolv.conf)
    [ -f /etc/hosts ] && BWRAP_ARGS+=(--ro-bind /etc/hosts /etc/hosts)
    [ -f /etc/nsswitch.conf ] && BWRAP_ARGS+=(--ro-bind /etc/nsswitch.conf /etc/nsswitch.conf)
    [ -d /etc/ssl ] && BWRAP_ARGS+=(--ro-bind /etc/ssl /etc/ssl)
    [ -d /etc/pki ] && BWRAP_ARGS+=(--ro-bind /etc/pki /etc/pki)
    if [ -f /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem ]; then
        BWRAP_ARGS+=(--setenv SSL_CERT_FILE /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem)
    elif [ -f /etc/ssl/certs/ca-certificates.crt ]; then
        BWRAP_ARGS+=(--setenv SSL_CERT_FILE /etc/ssl/certs/ca-certificates.crt)
    fi
    [ -d /etc/ssl/certs ] && BWRAP_ARGS+=(--setenv SSL_CERT_DIR /etc/ssl/certs)
fi

if [ "$USE_XVFB" -eq 0 ] && [ "$SHOW_DISPLAY" -eq 1 ] && [ -n "${DISPLAY:-}" ] && [ -d /tmp/.X11-unix ]; then
    BWRAP_ARGS+=(--ro-bind /tmp/.X11-unix /tmp/.X11-unix --setenv DISPLAY "$DISPLAY")
    if [ -n "${XAUTHORITY:-}" ] && [ -f "$XAUTHORITY" ]; then
        BWRAP_ARGS+=(--ro-bind "$XAUTHORITY" /tmp/.Xauthority --setenv XAUTHORITY /tmp/.Xauthority)
    elif [ -f "$HOME/.Xauthority" ]; then
        BWRAP_ARGS+=(--ro-bind "$HOME/.Xauthority" /tmp/.Xauthority --setenv XAUTHORITY /tmp/.Xauthority)
    fi
fi

if [ -n "$FILTER" ]; then
    BWRAP_ARGS+=(--setenv CMON_FILTER "$FILTER")
fi
if [ -n "$EXCLUDE" ]; then
    BWRAP_ARGS+=(--setenv CMON_EXCLUDE "$EXCLUDE")
fi
if [ "$TRACE_ALL" -eq 0 ]; then
    BWRAP_ARGS+=(--setenv CMON_TARGET "$EXE_NAME")
fi
if [ "$INCLUDE_NTDLL" -eq 1 ]; then
    BWRAP_ARGS+=(--setenv CMON_INCLUDE_NTDLL "1")
fi
if [ "$FAKE_DEBUGGER" -eq 1 ]; then
    BWRAP_ARGS+=(--setenv CMON_FAKE_DEBUGGER "1")
fi
if [ "$INSECURE_TLS" -eq 1 ]; then
    BWRAP_ARGS+=(--setenv CMON_INSECURE_TLS "1")
fi
if [ "$BLOCK_SCREENSHOT" -eq 1 ]; then
    BWRAP_ARGS+=(--setenv CMON_BLOCK_SCREENSHOT "1")
fi
if [ -n "$MOCK_CERT" ] && [ -f "$MOCK_CERT" ]; then
    cp -f "$MOCK_CERT" "$PREFIX_DIR/cmon-mock-cert.crt"
    BWRAP_ARGS+=(--setenv CMON_MOCK_CERT 'Z:\sandbox\cmon-mock-cert.crt')
fi
if [ -n "$PROXY_URL" ]; then
    BWRAP_ARGS+=(
        --setenv HTTP_PROXY "$PROXY_URL"
        --setenv HTTPS_PROXY "$PROXY_URL"
        --setenv ALL_PROXY "$PROXY_URL"
        --setenv http_proxy "$PROXY_URL"
        --setenv https_proxy "$PROXY_URL"
        --setenv all_proxy "$PROXY_URL"
        --setenv CMON_PROXY "$PROXY_URL"
    )
fi
if [ -n "$LOG_HOST" ]; then
    LOG_HOST_DIR="$(dirname "$LOG_HOST")"
    LOG_HOST_FILE="$(basename "$LOG_HOST")"
    BWRAP_ARGS+=(--bind "$LOG_HOST_DIR" /cmon_out)
    BWRAP_ARGS+=(--setenv CMON_LOG "\\??\\Z:\\cmon_out\\$LOG_HOST_FILE")
    BWRAP_ARGS+=(--setenv CMON_CERT_REPORT_LOG "Z:\\cmon_out\\$LOG_HOST_FILE.certs.jsonl")
fi

if [ -n "$REG_FILE" ] && [ -f "$REG_FILE" ]; then
    cp -f "$REG_FILE" "$PREFIX_DIR/drive_c/cmon_profile.reg"
    bwrap "${BWRAP_ARGS[@]}" /proton/bin/wine regedit /s 'C:\cmon_profile.reg' >/dev/null 2>&1 || true
fi

set +e
if [ "$USE_XVFB" -eq 1 ]; then
    xvfb-run -a bash -c '
        args=("$@")
        if [ -n "${DISPLAY:-}" ] && [ -d /tmp/.X11-unix ]; then
            extra=(--ro-bind /tmp/.X11-unix /tmp/.X11-unix --setenv DISPLAY "$DISPLAY")
            if [ -n "${XAUTHORITY:-}" ] && [ -f "$XAUTHORITY" ]; then
                extra+=(--ro-bind "$XAUTHORITY" /tmp/.Xauthority --setenv XAUTHORITY /tmp/.Xauthority)
            fi
            exec bwrap "${extra[@]}" "${args[@]}"
        fi
        exec bwrap "${args[@]}"
    ' _ "${BWRAP_ARGS[@]}" /proton/bin/wine "/target/$EXE_NAME" "$@"
    RC=$?
else
    bwrap "${BWRAP_ARGS[@]}" /proton/bin/wine "/target/$EXE_NAME" "$@"
    RC=$?
fi
set -e

exit "$RC"
