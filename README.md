# ubus-ts — ubus test suite

A [Test Environment](https://github.com/interpretica-io/test-environment) (TE)
test suite for the OpenWrt **ubus** project — the `ubusd` daemon, the `libubus`
client library and the **Lua binding** — with functional coverage and
regression tests for two security defects found in upstream ubus `faa929a`.

Everything runs against a **real ubusd** built from pinned upstream sources
(libubox `1844187`, ubus `faa929a`) in two variants: `vuln` (upstream, as-is)
and `fixed` (with the patches in `ubus-ts/tools/patches/` applied). The tests
run both and must pass on both — the fixes must not change behaviour.

## Layout

```
ubus-ts/
├── conf/                     TE configs (localhost by default) + trc.xml
├── scripts/                  run.sh wrapper around dispatcher.sh
└── ubus-ts/                  suite source
    ├── prologue.c            builds the ubus tool tree once (tools/build.sh)
    ├── lib/ubus_ts.{c,h}     run a scenario, parse RESULT/MEAS, emit MI charts
    ├── core/                 connect, objects, invoke, event
    ├── lua/                  roundtrip, types (both sides of a call)
    ├── security/             bug1_oob, bug2_recursion (vuln + fixed)
    └── tools/
        ├── build.sh          build libubox + ubus (vuln & fixed) + harnesses
        ├── patches/          the two upstream Lua-binding fixes (+ README)
        ├── src/sec_harness.c standalone ASan parse harness (A/B, UBUS_TS_FIXED)
        └── scenarios/*.sh    self-contained runners (ubusd/lua/harness)
```

A test is a thin engine-side driver: it runs one `tools/scenarios/*.sh` runner
(which does all ubusd / libubus / Lua / ASan-harness orchestration and prints
`RESULT ok|fail` plus `MEAS <name> <value>` lines), asserts the result, and
turns the measurements into native TE **MI line-graphs** (`te_mi_log`). ubus is
a localhost service here, so running the scenario on the engine host is
correct. The daemon and services run as root (ubusd denies `PUBLISH` to a
non-root client with an empty ACL), via `sudo -n` when the suite is not already
root.

## The two security defects (`lua/ubus.c`)

1. **OOB read / type confusion** — `ubus_lua_parse_blob()` passes a
   non-extended attribute through `blobmsg_check_attr(attr, false)` and then
   `strlen()`s `blobmsg_name(attr)` off the end of the allocation. Unfixed
   sibling of GHSA-r59q-rcp6-w5j2.
2. **Unbounded recursion / stack overflow** — nested TABLE/ARRAY attributes
   recurse with no depth limit, overflowing the C stack of the (often root)
   Lua service.

Both are reachable by any client invoking any Lua ubus method. See
`ubus-ts/tools/patches/README.md` for the fixes and reachability.

## Run

Requires TE cloned as a sibling (`../test-environment`) and, on the host:
`cmake`, `clang` (ASan), `lua5.1` + dev, `meson`/`ninja`, and passwordless
`sudo` for the functional groups.

```sh
git clone https://github.com/interpretica-io/test-environment ../test-environment
./scripts/run.sh guess --cfg=localhost      # native
./scripts/run.sh docker guess --cfg=localhost   # or in the build image
```

Then from the build directory: `cat log.txt`, or `./scripts/html-log.sh` for
the HTML report — each numeric test shows its MI line-graph.

Override where the ubus tree is built with `UBUS_TS_BUILD` (default
`~/aob/ubus-ts-build`); the builder can take pre-staged upstream checkouts via
`UBUS_TS_LIBUBOX_SRC` / `UBUS_TS_UBUS_SRC` instead of cloning.
