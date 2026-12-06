/** @file
 * @brief ubus-ts security regression harness (real-Lua edition)
 *
 * Validates the two ubus Lua-binding fixes against the REAL libubox parser and,
 * where it matters, a REAL lua_State.  The two parse functions below are the
 * verbatim pristine (vulnerable) upstream pair from lua/ubus.c @ faa929a;
 * building with -DUBUS_TS_FIXED applies the exact one-line fixes carried by
 * tools/patches/000{1,2} (bug1: blob_is_extended() guard; bug2: depth counter
 * capped at UBUS_LUA_MAX_BLOB_DEPTH).  The Lua C-API calls are the real ones,
 * so the parse exercises the real Lua value stack.
 *
 * Detection notes: the system liblua is NOT ASan-instrumented, so a fault
 * INSIDE liblua (e.g. the strlen in lua_pushstring, or a value-stack overrun)
 * is invisible to ASan.  Therefore:
 *   - bug1-oob keeps the fault in instrumented harness code: it runs exactly
 *     the strlen() that lua_pushstring() performs first, so ASan reports the
 *     heap OOB on the VULN build.
 *   - bug2-recursion proves the C-stack DoS with plain recursion on a bounded
 *     stack (ASan: stack-overflow on VULN).
 *   - bug2-luastack MEASURES peak Lua-slot demand with a real lua_State (a
 *     generous stack reserved up front so the measurement itself cannot
 *     corrupt), exposing whether the depth cap keeps demand within the
 *     LUA_MINSTACK (20) budget the real caller guarantees.
 *   - bug1-regress parses a well-formed named table on a real lua_State and
 *     reads the keys back, proving the guard drops no legitimate name.
 *
 * Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */

#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <lua.h>
#include <lauxlib.h>
#include <lualib.h>

#include <libubox/blob.h>
#include <libubox/blobmsg.h>

#ifndef UBUS_LUA_MAX_BLOB_DEPTH
#define UBUS_LUA_MAX_BLOB_DEPTH 16
#endif

static int    g_depth_exceeded = 0;       /* fixed build hit the cap          */
static int    g_max_slots      = 0;       /* peak lua_gettop() seen in parse  */
static volatile size_t g_name_sink = 0;   /* bug1 strlen sink (ASan target)   */

static inline void
track_slots(lua_State *L)
{
    int t = lua_gettop(L);
    if (t > g_max_slots)
        g_max_slots = t;
}

/* ---- VERBATIM vuln pair from lua/ubus.c @ faa929a; fixes via UBUS_TS_FIXED -- */

#ifdef UBUS_TS_FIXED
static int ubus_lua_parse_blob(lua_State *L, struct blob_attr *attr, bool table,
                               int depth);

static int
ubus_lua_parse_blob_array(lua_State *L, struct blob_attr *attr, size_t len,
                          bool table, int depth)
#else
static int ubus_lua_parse_blob(lua_State *L, struct blob_attr *attr, bool table);

static int
ubus_lua_parse_blob_array(lua_State *L, struct blob_attr *attr, size_t len,
                          bool table)
#endif
{
    int rv;
    int idx = 1;
    size_t rem = len;
    struct blob_attr *pos;

    lua_newtable(L);
    track_slots(L);

#ifdef UBUS_TS_FIXED
    if (depth > UBUS_LUA_MAX_BLOB_DEPTH) {
        g_depth_exceeded = 1;
        return 1;
    }
    if (!lua_checkstack(L, 4))
        return 1;
#endif

    __blob_for_each_attr(pos, attr, rem)
    {
#ifdef UBUS_TS_FIXED
        rv = ubus_lua_parse_blob(L, pos, table, depth);
#else
        rv = ubus_lua_parse_blob(L, pos, table);
#endif
        if (rv > 1)
            lua_rawset(L, -3);
        else if (rv > 0)
            lua_rawseti(L, -2, idx++);
    }

    return 1;
}

static int
#ifdef UBUS_TS_FIXED
ubus_lua_parse_blob(lua_State *L, struct blob_attr *attr, bool table, int depth)
#else
ubus_lua_parse_blob(lua_State *L, struct blob_attr *attr, bool table)
#endif
{
    int len;
    int off = 0;
    void *data;

    if (!blobmsg_check_attr(attr, false))
        return 0;

#ifdef UBUS_TS_FIXED
    if (table && blob_is_extended(attr) && blobmsg_name(attr)[0])
#else
    if (table && blobmsg_name(attr)[0])
#endif
    {
        lua_pushstring(L, blobmsg_name(attr));
        track_slots(L);
        off++;
    }

    data = blobmsg_data(attr);
    len = blobmsg_data_len(attr);

    switch (blob_id(attr))
    {
    case BLOBMSG_TYPE_BOOL:
        lua_pushboolean(L, *(uint8_t *)data);
        break;
    case BLOBMSG_TYPE_INT16:
        lua_pushinteger(L, be16_to_cpu(*(uint16_t *)data));
        break;
    case BLOBMSG_TYPE_INT32:
        lua_pushinteger(L, be32_to_cpu(*(uint32_t *)data));
        break;
    case BLOBMSG_TYPE_INT64:
        lua_pushnumber(L, (double) be64_to_cpu(*(uint64_t *)data));
        break;
    case BLOBMSG_TYPE_DOUBLE:
        {
            union { double d; uint64_t u64; } v;
            v.u64 = be64_to_cpu(*(uint64_t *)data);
            lua_pushnumber(L, v.d);
        }
        break;
    case BLOBMSG_TYPE_STRING:
        lua_pushstring(L, data);
        break;
    case BLOBMSG_TYPE_ARRAY:
#ifdef UBUS_TS_FIXED
        ubus_lua_parse_blob_array(L, data, len, false, depth + 1);
#else
        ubus_lua_parse_blob_array(L, data, len, false);
#endif
        break;
    case BLOBMSG_TYPE_TABLE:
#ifdef UBUS_TS_FIXED
        ubus_lua_parse_blob_array(L, data, len, true, depth + 1);
#else
        ubus_lua_parse_blob_array(L, data, len, true);
#endif
        break;
    default:
        lua_pushnil(L);
        break;
    }

    track_slots(L);
    return off + 1;
}

static int
run_parse(lua_State *L, struct blob_attr *data, size_t len)
{
#ifdef UBUS_TS_FIXED
    return ubus_lua_parse_blob_array(L, data, len, true, 0);
#else
    return ubus_lua_parse_blob_array(L, data, len, true);
#endif
}

#ifdef UBUS_TS_FIXED
const char *BUILD = "fixed";
#else
const char *BUILD = "vuln";
#endif

/* ---- crafted inputs ------------------------------------------------------ */

static struct blob_buf g_bb;

/* bug1: one NON-EXTENDED TABLE child whose payload has no NUL byte. */
static struct blob_attr *
make_oob_input(size_t *len_out)
{
    const size_t payload = 12;
    const size_t raw = sizeof(struct blob_attr) + payload;
    struct blob_attr *a = malloc(raw);
    uint32_t id_len;

    id_len = ((BLOBMSG_TYPE_TABLE << BLOB_ATTR_ID_SHIFT) & BLOB_ATTR_ID_MASK) |
             (raw & BLOB_ATTR_LEN_MASK);
    a->id_len = cpu_to_be32(id_len);
    memset(a->data, 'A', payload);
    *len_out = raw;
    return a;
}

/* bug2: a chain of `depth` nested empty-named extended TABLEs. */
static struct blob_attr *
make_nested(int depth, size_t *len_out)
{
    void **cookies = calloc(depth, sizeof(*cookies));
    int i;

    blob_buf_init(&g_bb, 0);
    for (i = 0; i < depth; i++)
        cookies[i] = blobmsg_open_table(&g_bb, "");
    for (i = depth - 1; i >= 0; i--)
        blobmsg_close_table(&g_bb, cookies[i]);
    free(cookies);

    *len_out = blob_len(g_bb.head);
    return (struct blob_attr *)blob_data(g_bb.head);
}

/* ---- bug2 C-stack DoS surrogate (ASan-visible, no Lua) -------------------- */

#ifdef UBUS_TS_FIXED
static void cstack_descend(struct blob_attr *attr, size_t len, int depth)
#else
static void cstack_descend(struct blob_attr *attr, size_t len)
#endif
{
    size_t rem = len;
    struct blob_attr *pos;
#ifdef UBUS_TS_FIXED
    if (depth > UBUS_LUA_MAX_BLOB_DEPTH) { g_depth_exceeded = 1; return; }
#endif
    __blob_for_each_attr(pos, attr, rem) {
        if (!blobmsg_check_attr(pos, false))
            continue;
        if (blob_id(pos) == BLOBMSG_TYPE_TABLE ||
            blob_id(pos) == BLOBMSG_TYPE_ARRAY) {
#ifdef UBUS_TS_FIXED
            cstack_descend(blobmsg_data(pos), blobmsg_data_len(pos), depth + 1);
#else
            cstack_descend(blobmsg_data(pos), blobmsg_data_len(pos));
#endif
        }
    }
}

struct cstack_arg { struct blob_attr *data; size_t len; };

static void *
cstack_thread(void *p)
{
    struct cstack_arg *a = p;
#ifdef UBUS_TS_FIXED
    cstack_descend(a->data, a->len, 0);
#else
    cstack_descend(a->data, a->len);
#endif
    return NULL;
}

/* ---- modes --------------------------------------------------------------- */

static int
mode_bug1_oob(void)
{
    size_t len = 0;
    struct blob_attr *in = make_oob_input(&len);

    fprintf(stderr, "[%s] bug1-oob: non-extended TABLE, %zu B; running the "
            "strlen() lua_pushstring() would run\n", BUILD, len);

    /* The exact operation lua_pushstring() performs first.  Mirrors the fixed
     * guard so the fixed build never reaches it. */
#ifdef UBUS_TS_FIXED
    if (blob_is_extended(in) && blobmsg_name(in)[0])
#else
    if (blobmsg_name(in)[0])
#endif
        g_name_sink += strlen(blobmsg_name(in));

    fprintf(stderr, "[%s] bug1-oob: survived (name_sink=%zu)\n",
            BUILD, g_name_sink);
    free(in);
    return 0;
}

static int
mode_bug1_regress(lua_State *L)
{
    void *t;
    size_t len;
    int ok = 1;
    const char *s;

    /* well-formed extended table: {name="hello", n=42, s="str"} */
    blob_buf_init(&g_bb, 0);
    blobmsg_add_string(&g_bb, "name", "hello");
    blobmsg_add_u32(&g_bb, "n", 42);
    blobmsg_add_string(&g_bb, "s", "str");
    len = blob_len(g_bb.head);

    lua_checkstack(L, 64);
    run_parse(L, (struct blob_attr *)blob_data(g_bb.head), len);
    /* result table on top */
    lua_getfield(L, -1, "name");
    s = lua_tostring(L, -1);
    if (!s || strcmp(s, "hello")) { ok = 0; fprintf(stderr, "  name mismatch: %s\n", s ? s : "(nil)"); }
    lua_pop(L, 1);
    lua_getfield(L, -1, "n");
    if (lua_tointeger(L, -1) != 42) { ok = 0; fprintf(stderr, "  n mismatch: %lld\n", (long long)lua_tointeger(L, -1)); }
    lua_pop(L, 1);
    lua_getfield(L, -1, "s");
    s = lua_tostring(L, -1);
    if (!s || strcmp(s, "str")) { ok = 0; fprintf(stderr, "  s mismatch: %s\n", s ? s : "(nil)"); }
    lua_pop(L, 1);

    fprintf(stderr, "[%s] bug1-regress: keys name/n/s %s (max_lua_slots=%d)\n",
            BUILD, ok ? "preserved" : "LOST", g_max_slots);
    blob_buf_free(&g_bb);
    return ok ? 0 : 1;
}

static int
mode_bug2_luastack(lua_State *L, int depth)
{
    size_t len = 0;
    struct blob_attr *in = make_nested(depth, &len);

    /* Reserve a huge stack so the MEASUREMENT cannot itself corrupt; the real
     * binding reserves nothing, so the peak we measure is what it demands. */
    lua_checkstack(L, depth * 4 + 256);
    g_max_slots = 0;
    run_parse(L, in, len);

    fprintf(stderr, "[%s] bug2-luastack: depth=%d max_lua_slots=%d "
            "depth_exceeded=%d  (LUA_MINSTACK=%d)\n",
            BUILD, depth, g_max_slots, g_depth_exceeded, LUA_MINSTACK);
    blob_buf_free(&g_bb);
    return 0;
}

static int
mode_bug2_recursion(int depth)
{
    size_t len = 0;
    struct blob_attr *in = make_nested(depth, &len);
    pthread_t th;
    pthread_attr_t attr;
    struct cstack_arg ta = { in, len };

    fprintf(stderr, "[%s] bug2-recursion: depth=%d, %zu B (bounded 512K stack)\n",
            BUILD, depth, len);

    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 512 * 1024);
    if (pthread_create(&th, &attr, cstack_thread, &ta) == 0)
        pthread_join(th, NULL);
    pthread_attr_destroy(&attr);

    fprintf(stderr, "[%s] bug2-recursion: survived (depth_exceeded=%d)\n",
            BUILD, g_depth_exceeded);
    blob_buf_free(&g_bb);
    return 0;
}

int
main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "benign";
    lua_State *L;
    int rc = 0;

    if (!strcmp(mode, "bug1-oob"))
        return mode_bug1_oob();

    if (!strcmp(mode, "bug2-recursion")) {
        int depth = argc > 2 ? atoi(argv[2]) : 100000;
        return mode_bug2_recursion(depth);
    }

    /* modes that need a real lua_State */
    L = luaL_newstate();
    luaL_openlibs(L);

    if (!strcmp(mode, "bug1-regress"))
        rc = mode_bug1_regress(L);
    else if (!strcmp(mode, "bug2-luastack")) {
        int depth = argc > 2 ? atoi(argv[2]) : 32;
        rc = mode_bug2_luastack(L, depth);
    } else {
        fprintf(stderr, "usage: %s {bug1-oob|bug1-regress|"
                "bug2-recursion [depth]|bug2-luastack [depth]}\n", argv[0]);
        rc = 2;
    }

    lua_close(L);
    return rc;
}
