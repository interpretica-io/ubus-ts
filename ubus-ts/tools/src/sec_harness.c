/** @file
 * @brief ubus-ts security regression harness
 *
 * Reproduces, against the REAL libubox blob/blobmsg parser, the two defects
 * found in the ubus Lua binding (ubus/lua/ubus.c @ faa929a,
 * ubus_lua_parse_blob / ubus_lua_parse_blob_array):
 *
 *   bug1-oob        Type confusion / heap OOB read. The Lua binding validates
 *                   each child with blobmsg_check_attr(attr, /name=/false),
 *                   which lets a NON-EXTENDED attribute through, then calls
 *                   blobmsg_name(attr) -- a blind cast to struct blobmsg_hdr --
 *                   and lua_pushstring()s the result. lua_pushstring() runs
 *                   strlen() on that pointer, which for a non-extended attr
 *                   points into the payload with no in-bounds NUL -> OOB read.
 *                   This harness performs exactly that strlen(), which is the
 *                   first thing lua_pushstring() does, so no Lua is required to
 *                   trigger the identical fault.
 *
 *   bug2-recursion  Unbounded recursion. ubus_lua_parse_blob() recurses into
 *                   ubus_lua_parse_blob_array() for every nested ARRAY/TABLE
 *                   with no depth limit; UBUS_ATTR_DATA is not type-checked by
 *                   the daemon's untrusted parse, so a client can nest tables
 *                   arbitrarily deep and overflow the C stack -> SIGSEGV of the
 *                   (often root) Lua service.
 *
 * The two ~25-line parse functions below are copied verbatim from upstream
 * lua/ubus.c @ faa929a, with the Lua C-API calls replaced by the fault-
 * preserving primitive each performs (strlen for the string push; plain
 * recursion for the table/array descent). Building with -DUBUS_TS_FIXED applies
 * the exact upstream one-line fixes:
 *   bug1: add `blob_is_extended(attr) &&` before the blobmsg_name() deref;
 *   bug2: carry a depth counter and stop at UBUS_TS_MAX_DEPTH.
 *
 * Exit codes (read by the TE test):
 *   0  survived cleanly (expected on the FIXED build)
 *   with ASan on the VULN build: process aborts (heap-buffer-overflow READ for
 *   bug1-oob, stack-overflow for bug2-recursion) -- the abort/!=0 exit is the
 *   positive detection.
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

#include <libubox/blob.h>
#include <libubox/blobmsg.h>

#ifndef UBUS_TS_MAX_DEPTH
#define UBUS_TS_MAX_DEPTH 32
#endif

/* Set by the parse when the depth cap (fixed build) rejects the input. */
static int g_depth_exceeded = 0;
/* Set when the vulnerable name path was entered (string push reached). */
static volatile size_t g_name_sink = 0;

/* ---- vendored from upstream ubus lua/ubus.c @ faa929a -------------------- */

#ifdef UBUS_TS_FIXED
static int ubus_ts_parse_blob(struct blob_attr *attr, bool table, int depth);

static int
ubus_ts_parse_blob_array(struct blob_attr *attr, size_t len, bool table,
                         int depth)
#else
static int ubus_ts_parse_blob(struct blob_attr *attr, bool table);

static int
ubus_ts_parse_blob_array(struct blob_attr *attr, size_t len, bool table)
#endif
{
    size_t rem = len;
    struct blob_attr *pos;

#ifdef UBUS_TS_FIXED
    if (depth > UBUS_TS_MAX_DEPTH) {
        g_depth_exceeded = 1;
        return 0;
    }
#endif

    __blob_for_each_attr(pos, attr, rem)
    {
#ifdef UBUS_TS_FIXED
        ubus_ts_parse_blob(pos, table, depth);
#else
        ubus_ts_parse_blob(pos, table);
#endif
    }

    return 1;
}

static int
#ifdef UBUS_TS_FIXED
ubus_ts_parse_blob(struct blob_attr *attr, bool table, int depth)
#else
ubus_ts_parse_blob(struct blob_attr *attr, bool table)
#endif
{
    int len;
    void *data;

    if (!blobmsg_check_attr(attr, false))
        return 0;

    /* The vulnerable site.  lua_pushstring(L, blobmsg_name(attr)) runs
     * strlen(blobmsg_name(attr)); we perform exactly that strlen().  */
#ifdef UBUS_TS_FIXED
    if (table && blob_is_extended(attr) && blobmsg_name(attr)[0])
#else
    if (table && blobmsg_name(attr)[0])
#endif
    {
        g_name_sink += strlen(blobmsg_name(attr));
    }

    data = blobmsg_data(attr);
    len = blobmsg_data_len(attr);

    switch (blob_id(attr))
    {
    case BLOBMSG_TYPE_ARRAY:
#ifdef UBUS_TS_FIXED
        ubus_ts_parse_blob_array(data, len, false, depth + 1);
#else
        ubus_ts_parse_blob_array(data, len, false);
#endif
        break;

    case BLOBMSG_TYPE_TABLE:
#ifdef UBUS_TS_FIXED
        ubus_ts_parse_blob_array(data, len, true, depth + 1);
#else
        ubus_ts_parse_blob_array(data, len, true);
#endif
        break;

    default:
        break;
    }

    return 1;
}

static int
run_parse(struct blob_attr *data, size_t len)
{
#ifdef UBUS_TS_FIXED
    return ubus_ts_parse_blob_array(data, len, true, 0);
#else
    return ubus_ts_parse_blob_array(data, len, true);
#endif
}

/* ---- crafted inputs ------------------------------------------------------ */

/*
 * bug1-oob: one NON-EXTENDED TABLE child whose payload has no NUL byte.
 * Allocated to its exact length so the strlen() in blobmsg_name() reads past
 * the allocation (ASan: heap-buffer-overflow READ).
 */
static struct blob_attr *
make_oob_input(size_t *len_out)
{
    const size_t payload = 12;                 /* keep 4+payload 4-aligned   */
    const size_t raw = sizeof(struct blob_attr) + payload;
    struct blob_attr *a = malloc(raw);         /* exact size -> tight redzone */
    uint32_t id_len;

    /* TABLE type, NON-extended, length = raw.  id_len is stored big-endian. */
    id_len = ((BLOBMSG_TYPE_TABLE << BLOB_ATTR_ID_SHIFT) & BLOB_ATTR_ID_MASK) |
             (raw & BLOB_ATTR_LEN_MASK);
    a->id_len = cpu_to_be32(id_len);
    memset(a->data, 'A', payload);             /* no NUL anywhere            */

    *len_out = raw;
    return a;
}

/*
 * bug2-recursion: a deeply nested chain of extended empty-named TABLEs, built
 * with the real blob_buf API.  Depth drives the C recursion in the parser.
 * Empty names keep the name-path inert so only recursion is exercised.
 */
static struct blob_buf g_bb;

static struct blob_attr *
make_recursion_input(int depth, size_t *len_out)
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

struct thread_arg {
    struct blob_attr *data;
    size_t len;
};

static void *
parse_thread(void *p)
{
    struct thread_arg *a = p;
    run_parse(a->data, a->len);
    return NULL;
}

/* Run the recursive parse on a bounded stack so the overflow is deterministic
 * (and ASan reports stack-overflow) on the vulnerable build. */
static int
run_on_small_stack(struct blob_attr *data, size_t len)
{
    pthread_t th;
    pthread_attr_t attr;
    struct thread_arg ta = { data, len };

    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 512 * 1024);
    if (pthread_create(&th, &attr, parse_thread, &ta) != 0) {
        pthread_attr_destroy(&attr);
        return -1;
    }
    pthread_join(th, NULL);
    pthread_attr_destroy(&attr);
    return 0;
}

int
main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "benign";
    size_t len = 0;

#ifdef UBUS_TS_FIXED
    const char *build = "fixed";
#else
    const char *build = "vuln";
#endif

    if (!strcmp(mode, "bug1-oob") || !strcmp(mode, "oob")) {
        struct blob_attr *in = make_oob_input(&len);
        fprintf(stderr, "[%s] bug1-oob: parsing non-extended TABLE, %zu B\n",
                build, len);
        run_parse(in, len);
        fprintf(stderr, "[%s] bug1-oob: survived (name_sink=%zu)\n",
                build, g_name_sink);
        free(in);
        return 0;
    }

    if (!strcmp(mode, "bug2-recursion") || !strcmp(mode, "recursion")) {
        int depth = argc > 2 ? atoi(argv[2]) : 100000;
        struct blob_attr *in = make_recursion_input(depth, &len);
        fprintf(stderr, "[%s] bug2-recursion: depth=%d, %zu B\n",
                build, depth, len);
        run_on_small_stack(in, len);
        fprintf(stderr, "[%s] bug2-recursion: survived (depth_exceeded=%d)\n",
                build, g_depth_exceeded);
        blob_buf_free(&g_bb);
        return 0;
    }

    if (!strcmp(mode, "benign")) {
        /* A well-formed extended table with one named string child: must be
         * parsed cleanly by both builds. */
        void *t;
        blob_buf_init(&g_bb, 0);
        t = blobmsg_open_table(&g_bb, "cfg");
        blobmsg_add_string(&g_bb, "name", "hello");
        blobmsg_add_u32(&g_bb, "n", 42);
        blobmsg_close_table(&g_bb, t);
        len = blob_len(g_bb.head);
        fprintf(stderr, "[%s] benign: parsing well-formed table, %zu B\n",
                build, len);
        run_parse((struct blob_attr *)blob_data(g_bb.head), len);
        fprintf(stderr, "[%s] benign: survived (name_sink=%zu)\n",
                build, g_name_sink);
        blob_buf_free(&g_bb);
        return 0;
    }

    fprintf(stderr, "usage: %s {bug1-oob|bug2-recursion [depth]|benign}\n",
            argv[0]);
    return 2;
}
