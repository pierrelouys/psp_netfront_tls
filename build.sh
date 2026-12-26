#!/bin/sh
# Build pspnetfronttls with a PSPDEV toolchain. Fetches wolfSSL on the first run.
#   ./build.sh          build everything into dist/, with the log
#   ./build.sh release  the same without any logging
#   ./build.sh clean
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$ROOT"
JOBS=$(nproc 2>/dev/null || sysctl -n hw.ncpu)

DEFS=
case "${1:-}" in
"") ;;
release) DEFS=-DNFTLS_RELEASE ;;
clean)
    rm -rf build dist
    for d in kernel user; do make -C $d clean >/dev/null 2>&1 || true; done
    exit 0 ;;
*)
    echo "usage: $0 [release|clean]" >&2
    exit 1 ;;
esac

sh tools/fetch_wolfssl.sh
# always rebuild our own objects: make does not track their headers
for d in kernel user; do make -C $d clean >/dev/null 2>&1 || true; done
# plain compile + archive: no CMake, no configure step, no feature probes
make -f wolfssl.mk -j"$JOBS"

make -C kernel -j"$JOBS" NFTLS_DEFS="$DEFS"
make -C user -j"$JOBS" NFTLS_DEFS="$DEFS"
mkdir -p dist/seplugins/nftls
cp kernel/nftls_kernel.prx user/nftls_user.prx assets/ca_bundle.der assets/search.txt dist/seplugins/nftls/

# size report: send this back if the module does not load
REPORT=dist/size-report.txt
{
    echo "== files"; wc -c dist/seplugins/nftls/*.prx
    echo "== nftls_user sections"; psp-size user/nftls_user.elf
    echo "== 40 largest symbols"; psp-nm -S --size-sort -r user/nftls_user.elf | head -40
} > "$REPORT"
cat "$REPORT"
TOTAL=$(psp-size user/nftls_user.elf | awk 'NR==2 {print $4}')
echo "nftls_user image: $TOTAL bytes (its partition had about 1.8 MB free on the test PSP-1000)"
echo "OK (${1:-logging} build): copy dist/seplugins to the memory stick."
