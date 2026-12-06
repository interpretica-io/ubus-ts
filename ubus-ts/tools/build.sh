#!/bin/bash
#
# ubus-ts tool builder.
#
# Produces, under $WORK (default ~/aob/ubus-ts-build), everything the TE tests
# drive:
#
#   install/                libubox (shared) installed prefix
#   install-vuln/           ubusd, ubus (cli), libubus, lua ubus.so   (upstream)
#   install-fixed/          same, with tools/patches/000{1,2} applied (fixed)
#   sec_vuln  sec_fixed      standalone libubox parse harness, ASan, A/B
#
# Upstream is pinned: libubox 1844187, ubus faa929a.  Sources are taken from
# $UBUS_TS_LIBUBOX_SRC / $UBUS_TS_UBUS_SRC when set (an already-checked-out
# tree), otherwise cloned from git.openwrt.org at those SHAs.
#
# Copyright (C) 2025-2026 Interpretica Unipessoal Lda
# @author Maxim Menshikov <maxim.menshikov@interpretica.io>
set -eu

HERE="$(cd "$(dirname "$0")" && pwd -P)"
PATCHES="$HERE/patches"
WORK="${WORK:-$HOME/aob/ubus-ts-build}"
LIBUBOX_SHA="1844187"
UBUS_SHA="faa929a"
JOBS="$(nproc 2>/dev/null || echo 4)"

mkdir -p "$WORK"
cd "$WORK"

say() { echo "=== $* ==="; }

# Already built?  The suite prologue calls this builder every run; skip the
# whole clone/compile when every artifact is present (UBUS_TS_FORCE_BUILD=1
# forces a rebuild).
ARTIFACTS="install-vuln/sbin/ubusd install-vuln/bin/ubus
install-vuln/lib/lua/ubus.so install-fixed/sbin/ubusd
install-fixed/lib/lua/ubus.so install/lib/lua/uloop.so sec_vuln sec_fixed"
if [ "${UBUS_TS_FORCE_BUILD:-0}" != 1 ]; then
    all=1
    for f in $ARTIFACTS; do [ -e "$WORK/$f" ] || all=0; done
    if [ "$all" = 1 ]; then
        say "already built (set UBUS_TS_FORCE_BUILD=1 to rebuild)"
        echo "WORK=$WORK"
        exit 0
    fi
fi

# -- sources ----------------------------------------------------------------
get_src() { # <destdir> <env-src> <repo> <sha>
    local dest="$1" envsrc="$2" repo="$3" sha="$4"
    rm -rf "$dest"
    if [ -n "$envsrc" ] && [ -d "$envsrc" ]; then
        cp -a "$envsrc" "$dest"
    else
        git clone "$repo" "$dest"
        ( cd "$dest" && git checkout -q "$sha" )
    fi
}

say "fetch libubox @ $LIBUBOX_SHA"
get_src "$WORK/libubox" "${UBUS_TS_LIBUBOX_SRC:-}" \
        "https://git.openwrt.org/project/libubox.git" "$LIBUBOX_SHA"
say "fetch ubus @ $UBUS_SHA"
get_src "$WORK/ubus" "${UBUS_TS_UBUS_SRC:-}" \
        "https://git.openwrt.org/project/ubus.git" "$UBUS_SHA"

# -- libubox ----------------------------------------------------------------
# libubox (and ubus) install their generated .pc from the source dir, so they
# must be configured in-source (the classic OpenWrt build); out-of-source
# fails at `make install`.
say "build libubox -> install/"
rm -rf "$WORK/install"
( cd "$WORK/libubox" && \
  cmake . -DCMAKE_INSTALL_PREFIX="$WORK/install" \
          -DBUILD_LUA=ON -DBUILD_EXAMPLES=OFF \
          -DLUAPATH="$WORK/install/lib/lua" >/dev/null && \
  make -j"$JOBS" >/dev/null && make install >/dev/null )

# -- ubus (vuln then fixed) -------------------------------------------------
build_ubus() { # <variant> <srcdir>
    local variant="$1" src="$2"
    say "build ubus ($variant) -> install-$variant/"
    rm -rf "$WORK/install-$variant"
    ( cd "$src" && \
      cmake . -DCMAKE_INSTALL_PREFIX="$WORK/install-$variant" \
          -DCMAKE_PREFIX_PATH="$WORK/install" \
          -DCMAKE_C_FLAGS="-I$WORK/install/include" \
          -DCMAKE_EXE_LINKER_FLAGS="-L$WORK/install/lib -Wl,-rpath,$WORK/install/lib" \
          -DCMAKE_SHARED_LINKER_FLAGS="-L$WORK/install/lib -Wl,-rpath,$WORK/install/lib" \
          -DBUILD_LUA=ON -DBUILD_EXAMPLES=ON \
          -DLUAPATH="$WORK/install-$variant/lib/lua" >/dev/null && \
      make -j"$JOBS" >/dev/null && make install >/dev/null )
}

rm -rf "$WORK/ubus-fixed"
cp -a "$WORK/ubus" "$WORK/ubus-fixed"
say "apply fix patches to ubus-fixed"
( cd "$WORK/ubus-fixed" && \
  patch -p1 < "$PATCHES/0001-lua-fix-oob-read-nonextended-attr.patch" && \
  patch -p1 < "$PATCHES/0002-lua-limit-parse-blob-recursion-depth.patch" )

build_ubus vuln  "$WORK/ubus"
build_ubus fixed "$WORK/ubus-fixed"

# -- security harness: real libubox blob/blobmsg + a real lua_State, ASan ----
# It links liblua so the recursion exercises the real Lua value stack (the
# bug2 Lua-stack measurement) and parses a well-formed table back (the bug1
# regression); bug1-oob keeps its OOB strlen in instrumented harness code so
# ASan can see it (system liblua is not ASan-instrumented).
say "build sec harness (vuln + fixed)"
LUA_FLAGS="$(pkg-config --cflags --libs lua5.1 2>/dev/null || echo -llua)"
clang -fsanitize=address -g -O1 -I "$WORK/libubox" -I "$WORK" $LUA_FLAGS \
      -o "$WORK/sec_vuln"  "$HERE/src/sec_harness.c" \
      "$WORK/libubox/blob.c" "$WORK/libubox/blobmsg.c" -lpthread
clang -fsanitize=address -g -O1 -DUBUS_TS_FIXED -I "$WORK/libubox" -I "$WORK" $LUA_FLAGS \
      -o "$WORK/sec_fixed" "$HERE/src/sec_harness.c" \
      "$WORK/libubox/blob.c" "$WORK/libubox/blobmsg.c" -lpthread
# libubox includes itself as <libubox/...>; give it a self-named view.
ln -sfn "$WORK/libubox" "$WORK/libubox-inc" 2>/dev/null || true

say "DONE"
echo "WORK=$WORK"
for f in install-vuln/sbin/ubusd install-vuln/bin/ubus \
         install-vuln/lib/lua/ubus.so install-fixed/sbin/ubusd \
         install-fixed/lib/lua/ubus.so sec_vuln sec_fixed ; do
    [ -e "$WORK/$f" ] && echo "  ok   $f" || echo "  MISS $f"
done
