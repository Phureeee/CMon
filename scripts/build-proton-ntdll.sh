#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="$ROOT/proton-wine-build"
OUT="$ROOT/overlay/ntdll.dll"

mkdir -p "$ROOT/overlay"
cd "$BUILD"
make -j"$(nproc)" dlls/ntdll/x86_64-windows/ntdll.dll
cp -f dlls/ntdll/x86_64-windows/ntdll.dll "$OUT"
echo "Updated GE-Proton11-19 CMon overlay: $OUT"
