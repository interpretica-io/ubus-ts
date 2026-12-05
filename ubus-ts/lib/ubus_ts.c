/** @file
 * @brief ubus-ts shared helpers (tapi_job based)
 *
 * Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */

#include "te_config.h"

#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "ubus_ts.h"
#include "te_str.h"
#include "te_string.h"
#include "logger_api.h"
#include "rcf_api.h"
#include "tapi_file.h"
#include "tapi_job.h"
#include "tapi_job_factory_rpc.h"

/* Generous default for a client/harness invocation. */
#define UBUS_TS_DEFAULT_TIMEOUT_MS 60000

static const char *
build_dir(void)
{
    const char *b = getenv("UBUS_TS_BUILD");
    static char def[256];

    if (b != NULL && b[0] != '\0')
        return b;
    TE_SPRINTF(def, "%s/aob/ubus-ts-build", getenv("HOME") ?: "/root");
    return def;
}

te_errno
ubus_ts_ctx_init(ubus_ts_ctx *ctx)
{
    char    list[256] = "";
    size_t  len = sizeof(list);
    char   *sp;
    te_errno rc;

    memset(ctx, 0, sizeof(*ctx));

    rc = rcf_get_ta_list(list, &len);
    if (rc != 0)
    {
        ERROR("rcf_get_ta_list() failed: %r", rc);
        return rc;
    }
    /* The list is NUL-separated; take the first agent. */
    sp = list;
    if (*sp == '\0')
    {
        ERROR("no Test Agent is configured (conf/rcf.conf)");
        return TE_RC(TE_TAPI, TE_ENOENT);
    }
    te_strlcpy(ctx->ta, sp, sizeof(ctx->ta));

    rc = rcf_rpc_server_get(ctx->ta, "ubus_rpcs", NULL,
                            RCF_RPC_SERVER_GET_REUSE, &ctx->rpcs);
    if (rc != 0)
    {
        ERROR("rcf_rpc_server_get(%s) failed: %r", ctx->ta, rc);
        return rc;
    }

    rc = tapi_job_factory_rpc_create(ctx->rpcs, &ctx->factory);
    if (rc != 0)
    {
        ERROR("tapi_job_factory_rpc_create() failed: %r", rc);
        return rc;
    }

    te_strlcpy(ctx->build, build_dir(), sizeof(ctx->build));
    te_strlcpy(ctx->lua, getenv("UBUS_TS_LUA") ?: "/usr/bin/lua",
               sizeof(ctx->lua));

    RING("ubus-ts: agent=%s build=%s lua=%s", ctx->ta, ctx->build, ctx->lua);
    return 0;
}

void
ubus_ts_ctx_fini(ubus_ts_ctx *ctx)
{
    if (ctx->factory != NULL)
    {
        tapi_job_factory_destroy(ctx->factory);
        ctx->factory = NULL;
    }
}

void
ubus_ts_prefix(const ubus_ts_ctx *ctx, const char *variant, char *buf,
               size_t size)
{
    const char *v = (variant != NULL && strcmp(variant, "fixed") == 0)
                    ? "fixed" : "vuln";

    te_snprintf(buf, size, "%s/install-%s", ctx->build, v);
}

void
ubus_ts_env(const ubus_ts_ctx *ctx, const char *variant, char *buf,
            size_t size, const char *env[2])
{
    char pfx[256];

    ubus_ts_prefix(ctx, variant, pfx, sizeof(pfx));
    te_snprintf(buf, size, "LD_LIBRARY_PATH=%s/install/lib:%s/lib",
                ctx->build, pfx);
    env[0] = buf;
    env[1] = NULL;
}

/* Drain a readable filter into @p output after the job has terminated. */
static void
drain_filter(tapi_job_channel_t *filter, te_string *output)
{
    tapi_job_buffer_t buf = TAPI_JOB_BUFFER_INIT;

    /*
     * Drain every queued message.  Do NOT stop on buf.eos: TE may deliver the
     * end-of-stream marker before all buffered lines have been received, and
     * stopping there would silently drop the tail of the output.  The caller
     * uses this only after the job has exited, so an empty receive
     * (TE_ETIMEDOUT) reliably means the channel is drained.
     */
    while (true)
    {
        te_errno rc = tapi_job_receive(TAPI_JOB_CHANNEL_SET(filter), 1000,
                                       &buf);

        if (rc != 0)
            break;                         /* TE_ETIMEDOUT => nothing left */
        if (buf.data.len > 0)
            te_string_append(output, "%s\n", buf.data.ptr);
        te_string_reset(&buf.data);
    }
    te_string_free(&buf.data);
}

te_errno
ubus_ts_run_wait(ubus_ts_ctx *ctx, const char *const argv[],
                 const char *const env[], int timeout_ms, int *exit_code,
                 te_string *output)
{
    tapi_job_t          *job = NULL;
    tapi_job_channel_t  *out_chan = NULL;
    tapi_job_channel_t  *err_chan = NULL;
    tapi_job_channel_t  *filter = NULL;
    tapi_job_status_t    status;
    te_errno             rc;

    if (timeout_ms < 0)
        timeout_ms = UBUS_TS_DEFAULT_TIMEOUT_MS;

    rc = tapi_job_simple_create(ctx->factory, &(tapi_job_simple_desc_t){
            .program    = argv[0],
            .argv       = (const char **)argv,
            .env        = (const char **)env,
            .job_loc    = &job,
            .stdout_loc = &out_chan,
            .stderr_loc = &err_chan,
            .filters = TAPI_JOB_SIMPLE_FILTERS(
                {.use_stdout = true, .use_stderr = true, .readable = true,
                 .log_level = TE_LL_RING, .re = ".*", .extract = 0,
                 .filter_var = &filter}),
        });
    if (rc != 0)
    {
        ERROR("tapi_job_simple_create(%s) failed: %r", argv[0], rc);
        return rc;
    }

    rc = tapi_job_start(job);
    if (rc != 0)
    {
        ERROR("tapi_job_start(%s) failed: %r", argv[0], rc);
        tapi_job_destroy(job, -1);
        return rc;
    }

    rc = tapi_job_wait(job, timeout_ms, &status);
    if (rc != 0)
    {
        ERROR("tapi_job_wait(%s) failed: %r", argv[0], rc);
        tapi_job_destroy(job, -1);
        return rc;
    }

    if (output != NULL)
        drain_filter(filter, output);

    if (exit_code != NULL)
    {
        *exit_code = (status.type == TAPI_JOB_STATUS_EXITED)
                     ? status.value : -1;
    }

    tapi_job_destroy(job, -1);
    return 0;
}

te_errno
ubus_ts_job_spawn(ubus_ts_ctx *ctx, const char *const argv[],
                  const char *const env[], tapi_job_t **job)
{
    tapi_job_channel_t *out_chan = NULL;
    tapi_job_channel_t *err_chan = NULL;
    te_errno rc;

    *job = NULL;
    rc = tapi_job_simple_create(ctx->factory, &(tapi_job_simple_desc_t){
            .program    = argv[0],
            .argv       = (const char **)argv,
            .env        = (const char **)env,
            .job_loc    = job,
            .stdout_loc = &out_chan,
            .stderr_loc = &err_chan,
            .filters = TAPI_JOB_SIMPLE_FILTERS(
                {.use_stdout = true, .use_stderr = true, .readable = false,
                 .log_level = TE_LL_RING}),
        });
    if (rc != 0)
    {
        ERROR("tapi_job_simple_create(%s) failed: %r", argv[0], rc);
        return rc;
    }

    rc = tapi_job_start(*job);
    if (rc != 0)
    {
        ERROR("tapi_job_start(%s) failed: %r", argv[0], rc);
        tapi_job_destroy(*job, -1);
        *job = NULL;
        return rc;
    }
    return 0;
}

void
ubus_ts_job_kill(tapi_job_t *job)
{
    if (job != NULL)
        tapi_job_destroy(job, 1000);
}

te_errno
ubus_ts_cli(ubus_ts_ctx *ctx, const char *variant, const char *sock,
            const char *const tail[], int timeout_ms, int *exit_code,
            te_string *out)
{
    char        pfx[256];
    char        ld[320];
    char        ubus[320];
    const char *env[2];
    const char *argv[32];
    size_t      n = 0;
    size_t      i;

    ubus_ts_prefix(ctx, variant, pfx, sizeof(pfx));
    ubus_ts_env(ctx, variant, ld, sizeof(ld), env);
    te_snprintf(ubus, sizeof(ubus), "%s/bin/ubus", pfx);

    argv[n++] = ubus;
    argv[n++] = "-s";
    argv[n++] = sock;
    for (i = 0; tail != NULL && tail[i] != NULL && n < 31; i++)
        argv[n++] = tail[i];
    argv[n] = NULL;

    return ubus_ts_run_wait(ctx, argv, env, timeout_ms, exit_code, out);
}

te_errno
ubus_ts_ubusd_start(ubus_ts_ctx *ctx, const char *variant, const char *sock,
                    tapi_job_t **job)
{
    char         pfx[256];
    char         ld[320];
    char         ubusd[320];
    const char  *env[2];
    const char  *argv[4];
    te_errno     rc;
    int          i;

    ubus_ts_prefix(ctx, variant, pfx, sizeof(pfx));
    ubus_ts_env(ctx, variant, ld, sizeof(ld), env);
    te_snprintf(ubusd, sizeof(ubusd), "%s/sbin/ubusd", pfx);

    argv[0] = ubusd;
    argv[1] = "-s";
    argv[2] = sock;
    argv[3] = NULL;

    rc = ubus_ts_job_spawn(ctx, argv, env, job);
    if (rc != 0)
        return rc;

    /* Readiness: the daemon answers `ubus list`. */
    for (i = 0; i < 30; i++)
    {
        te_string    o = TE_STRING_INIT;
        const char  *tail[] = { "list", NULL };
        int          code = -1;

        rc = ubus_ts_cli(ctx, variant, sock, tail, 5000, &code, &o);
        te_string_free(&o);
        if (rc == 0 && code == 0)
            return 0;
        usleep(100000);
    }

    ERROR("ubusd (%s) did not become ready on %s", variant, sock);
    ubus_ts_job_kill(*job);
    *job = NULL;
    return TE_RC(TE_TAPI, TE_ETIMEDOUT);
}

te_errno
ubus_ts_lua_service(ubus_ts_ctx *ctx, const char *variant,
                    const char *lua_src, tapi_job_t **job)
{
    static unsigned     seq = 0;
    char                path[128];
    char                ld[320];
    const char         *env[2];
    const char         *argv[3];
    tapi_job_t         *j = NULL;
    tapi_job_channel_t *out_chan = NULL;
    tapi_job_channel_t *err_chan = NULL;
    tapi_job_channel_t *ready = NULL;
    tapi_job_buffer_t   buf = TAPI_JOB_BUFFER_INIT;
    te_errno            rc;
    int                 i;

    *job = NULL;
    te_snprintf(path, sizeof(path), "/tmp/ubus-ts-svc-%d-%u.lua",
                (int)getpid(), seq++);

    rc = tapi_file_create_ta(ctx->ta, path, "%s", lua_src);
    if (rc != 0)
    {
        ERROR("tapi_file_create_ta(%s) failed: %r", path, rc);
        return rc;
    }

    ubus_ts_env(ctx, variant, ld, sizeof(ld), env);
    argv[0] = ctx->lua;
    argv[1] = path;
    argv[2] = NULL;

    rc = tapi_job_simple_create(ctx->factory, &(tapi_job_simple_desc_t){
            .program    = ctx->lua,
            .argv       = (const char **)argv,
            .env        = (const char **)env,
            .job_loc    = &j,
            .stdout_loc = &out_chan,
            .stderr_loc = &err_chan,
            .filters = TAPI_JOB_SIMPLE_FILTERS(
                {.use_stdout = true, .readable = true, .log_level = TE_LL_RING,
                 .re = "UBUS_TS_READY", .extract = 0, .filter_var = &ready},
                {.use_stderr = true, .readable = false,
                 .log_level = TE_LL_RING}),
        });
    if (rc != 0)
    {
        ERROR("tapi_job_simple_create(lua service) failed: %r", rc);
        return rc;
    }

    rc = tapi_job_start(j);
    if (rc != 0)
    {
        tapi_job_destroy(j, -1);
        return rc;
    }

    for (i = 0; i < 50; i++)
    {
        rc = tapi_job_receive(TAPI_JOB_CHANNEL_SET(ready), 200, &buf);
        if (rc == 0)
        {
            te_string_free(&buf.data);
            *job = j;
            return 0;
        }
    }

    ERROR("Lua service did not signal readiness");
    tapi_job_destroy(j, -1);
    return TE_RC(TE_TAPI, TE_ETIMEDOUT);
}

void
ubus_ts_lua_cpath(const ubus_ts_ctx *ctx, const char *variant, char *buf,
                  size_t size)
{
    char pfx[256];

    ubus_ts_prefix(ctx, variant, pfx, sizeof(pfx));
    te_snprintf(buf, size, "%s/lib/lua/?.so;%s/install/lib/lua/?.so",
                pfx, ctx->build);
}

te_errno
ubus_ts_lua_run(ubus_ts_ctx *ctx, const char *variant, const char *lua_src,
                int timeout_ms, int *exit_code, te_string *out)
{
    static unsigned  seq = 0;
    char             path[128];
    char             ld[320];
    const char      *env[2];
    const char      *argv[3];
    te_errno         rc;

    te_snprintf(path, sizeof(path), "/tmp/ubus-ts-cli-%d-%u.lua",
                (int)getpid(), seq++);
    rc = tapi_file_create_ta(ctx->ta, path, "%s", lua_src);
    if (rc != 0)
    {
        ERROR("tapi_file_create_ta(%s) failed: %r", path, rc);
        return rc;
    }

    ubus_ts_env(ctx, variant, ld, sizeof(ld), env);
    argv[0] = ctx->lua;
    argv[1] = path;
    argv[2] = NULL;

    return ubus_ts_run_wait(ctx, argv, env, timeout_ms, exit_code, out);
}

te_errno
ubus_ts_build_tools(ubus_ts_ctx *ctx)
{
    const char *src   = getenv("UBUS_TS_TOOLS");
    const char *tesrc = getenv("TE_TS_SRC");
    char        buildsh[512];
    te_string   out = TE_STRING_INIT;
    int         code = -1;
    te_errno    rc;

    if (src != NULL && src[0] != '\0')
        te_snprintf(buildsh, sizeof(buildsh), "%s/build.sh", src);
    else if (tesrc != NULL && tesrc[0] != '\0')
        te_snprintf(buildsh, sizeof(buildsh), "%s/tools/build.sh", tesrc);
    else
        te_strlcpy(buildsh, "tools/build.sh", sizeof(buildsh));

    /* Build via tapi_job: the TE API runs the builder program on the agent. */
    {
        const char *argv[] = { "/bin/bash", buildsh, NULL };
        char        e_work[320], e_path[1024], e_home[256], e_lib[320],
                    e_ubus[320];
        const char *env[8];
        size_t      n = 0;

        te_snprintf(e_work, sizeof(e_work), "WORK=%s", ctx->build);
        te_snprintf(e_path, sizeof(e_path), "PATH=%s",
                    getenv("PATH") ?: "/usr/local/bin:/usr/bin:/bin");
        te_snprintf(e_home, sizeof(e_home), "HOME=%s", getenv("HOME") ?: "/root");
        env[n++] = e_work;
        env[n++] = e_path;
        env[n++] = e_home;
        if (getenv("UBUS_TS_LIBUBOX_SRC") != NULL)
        {
            te_snprintf(e_lib, sizeof(e_lib), "UBUS_TS_LIBUBOX_SRC=%s",
                        getenv("UBUS_TS_LIBUBOX_SRC"));
            env[n++] = e_lib;
        }
        if (getenv("UBUS_TS_UBUS_SRC") != NULL)
        {
            te_snprintf(e_ubus, sizeof(e_ubus), "UBUS_TS_UBUS_SRC=%s",
                        getenv("UBUS_TS_UBUS_SRC"));
            env[n++] = e_ubus;
        }
        env[n] = NULL;

        RING("ubus-ts: building tools via %s", buildsh);
        rc = ubus_ts_run_wait(ctx, argv, env, 600000, &code, &out);
    }

    if (rc == 0 && code != 0)
    {
        ERROR("tools/build.sh exited with code %d", code);
        rc = TE_RC(TE_TAPI, TE_EFAIL);
    }
    te_string_free(&out);
    return rc;
}

void
ubus_ts_chart_point(const char *tool, te_mi_meas_type type, const char *name,
                    const char *title, double value,
                    te_mi_meas_multiplier multiplier)
{
    te_mi_logger *logger = NULL;

    if (te_mi_logger_meas_create(tool, &logger) != 0 || logger == NULL)
        return;

    te_mi_logger_add_meas(logger, NULL, type, name, TE_MI_MEAS_AGGR_SINGLE,
                          value, multiplier);
    te_mi_logger_add_meas_view(logger, NULL, TE_MI_MEAS_VIEW_LINE_GRAPH,
                               name, title);
    te_mi_logger_meas_graph_axis_add_name(logger, NULL,
                               TE_MI_MEAS_VIEW_LINE_GRAPH, name,
                               TE_MI_GRAPH_AXIS_X, TE_MI_GRAPH_AUTO_SEQNO);
    te_mi_logger_meas_graph_axis_add(logger, NULL,
                               TE_MI_MEAS_VIEW_LINE_GRAPH, name,
                               TE_MI_GRAPH_AXIS_Y, type, name);
    te_mi_logger_destroy(logger);
}
