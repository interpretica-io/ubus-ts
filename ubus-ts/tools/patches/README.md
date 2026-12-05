# ubus Lua binding security fixes

Two patches against upstream ubus (`git.openwrt.org/project/ubus.git`,
master `faa929a`), both in `lua/ubus.c`. They apply in order to a pristine
checkout:

```sh
git checkout faa929a
git apply 0001-lua-fix-oob-read-nonextended-attr.patch
git apply 0002-lua-limit-parse-blob-recursion-depth.patch
```

`tools/build.sh` applies them to the `fixed` build variant; the `ubus-ts`
security group regresses both the vulnerable and the fixed binding.

## 0001 — OOB read on a non-extended attribute

`ubus_lua_parse_blob()` validates each attribute with
`blobmsg_check_attr(attr, false)`, which returns success for a **non-extended**
attribute (no name header), then unconditionally calls `blobmsg_name(attr)` —
a blind cast to `struct blobmsg_hdr` — and `lua_pushstring()`s the result.
`lua_pushstring()` runs `strlen()` on that pointer, which for a non-extended
attribute points into the payload with no guaranteed in-bounds NUL: a heap
out-of-bounds read (adjacent heap bytes leak into a Lua string key, or the
process crashes).

This is the unfixed sibling of GHSA-r59q-rcp6-w5j2, which upstream libubox
fixed only in `blobmsg_json.c` by adding a `blob_is_extended()` guard. The
same one-line guard is added here:

```c
-	if (table && blobmsg_name(attr)[0])
+	if (table && blob_is_extended(attr) && blobmsg_name(attr)[0])
```

One guard in the shared `ubus_lua_parse_blob()` covers every entry point
(`ubus_method_handler` — every Lua-registered method — plus the call-reply,
signature and event paths).

## 0002 — Unbounded recursion / stack overflow on deep nesting

`ubus_lua_parse_blob()` recurses into `ubus_lua_parse_blob_array()` for every
nested `BLOBMSG_TYPE_ARRAY` / `BLOBMSG_TYPE_TABLE` with no depth limit.
`UBUS_ATTR_DATA` is not type-checked by the daemon's untrusted parse, so a
client can nest tables/arrays arbitrarily deep and overflow the C stack,
crashing the (often root) Lua service — a remotely reachable DoS.

The patch threads a `depth` counter through the recursive pair and stops at
`UBUS_LUA_MAX_BLOB_DEPTH` (32), returning an empty table for an over-deep
subtree so the Lua stack stays balanced. The five external call sites pass
depth 0.

## Reachability

Both funnel through `ubus_lua_parse_blob(table=true)`, reached by
`ubus_method_handler` on **every** method of a Lua ubus service. Any client
that can invoke such a service — frequently a root daemon (rpcd/LuCI helpers,
system services) — can trigger either defect with a crafted `UBUS_ATTR_DATA`
argument, so both are unprivileged-triggerable.
