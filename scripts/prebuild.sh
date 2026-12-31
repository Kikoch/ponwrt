#!/usr/bin/env bash
# Prebuild gate for the Kikoch/ponwrt xg040g-md branch.
# Run on the builder VM (or any Linux host with the build deps) before pushing
# or triggering the cloud build.
#
# Usage:
#   scripts/prebuild.sh                 # feeds + config check + full image build
#   scripts/prebuild.sh --no-feeds      # skip ./scripts/feeds update/install
#   scripts/prebuild.sh --config-only   # only seed zero-drift check (~10 s)
#   scripts/prebuild.sh --fast          # prepare + PON driver/userspace packages
#   JOBS=4 scripts/prebuild.sh ...      # parallelism (default 4)
#
# What it catches:
#   feeds/update + install : feed pin drift, missing packages, scan errors
#   --config-only          : make defconfig changing the seed (symbols dropped)
#   --fast                 : kernel patch conflicts / fuzz, PON stack regressions
#   full                   : everything, produces sysupgrade.itb + manifest
set -euo pipefail
cd "$(dirname "$0")/.."

JOBS="${JOBS:-4}"
FEEDS=1
MODE=full
for arg in "$@"; do
  case "$arg" in
    --no-feeds)    FEEDS=0 ;;
    --config-only) MODE=config ;;
    --fast)        MODE=fast ;;
    --full)        MODE=full ;;
    -h|--help)     sed -n '2,16p' "$0"; exit 0 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

if [ ! -f configs/xg040g-md.config ] || [ ! -f feeds.conf ]; then
  echo "FATAL: not an xg040g-md tree (missing configs/xg040g-md.config or feeds.conf)" >&2
  exit 1
fi
BR="$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo unknown)"
if [ "$BR" != "xg040g-md" ]; then
  echo "WARN: HEAD is '$BR', expected 'xg040g-md'"
fi

if [ "$FEEDS" = 1 ] && [ "$MODE" != config ]; then
  ./scripts/feeds update -a
  ./scripts/feeds install -a
fi

cp configs/xg040g-md.config .config
make defconfig
if ! cmp -s configs/xg040g-md.config .config; then
  echo "FATAL: seed drift after make defconfig:" >&2
  diff -u configs/xg040g-md.config .config | head -40 >&2 || true
  exit 1
fi
echo "OK: config seed zero drift"
[ "$MODE" = config ] && exit 0

if [ "$MODE" = fast ]; then
  make target/linux/prepare -j"$JOBS"
  make package/feeds/pon_drivers/compile package/feeds/pon_userspace/compile -j"$((JOBS + 2))"
  exit 0
fi

make -j"$JOBS"
OUT=bin/targets/airoha/an7581
ls -l "$OUT"/*sysupgrade* "$OUT"/*.manifest 2>/dev/null || true
