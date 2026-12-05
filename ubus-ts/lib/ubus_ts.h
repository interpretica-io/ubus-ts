/** @file
 * @brief ubus-ts shared helpers
 *
 * Engine-side helpers shared by every ubus-ts group.  A test is a pure TE
 * orchestrator: it drives the real ubus binaries on a Test Agent through
 * @ref tapi_job (every process -- ubusd, the ubus CLI, the Lua interpreter,
 * the ASan parse harness -- is a job the agent runs), reads back exit status
 * and captured output, asserts, and turns the numbers into native TE MI
 * line-graphs.  No shell orchestration: the agent acts, the test only drives.
 *
 * The agent runs as root (ubusd denies PUBLISH to a non-root client with an
 * empty ACL), via the rcfunix @c sudo option in conf/rcf.conf.
 *
 * Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */

#ifndef __UBUS_TS_H__
#define __UBUS_TS_H__

#include "te_defs.h"
#include "te_errno.h"
#include "te_string.h"
#include "te_mi_log.h"
#include "rcf_rpc.h"
#include "tapi_job.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Per-test ubus context: the agent, its RPC server and job factory. */
typedef struct ubus_ts_ctx {
    char                 ta[RCF_MAX_NAME];  /**< resolved Test Agent name   */
    rcf_rpc_server      *rpcs;              /**< RPC server on the agent    */
    tapi_job_factory_t  *factory;           /**< job factory over @c rpcs   */
    char                 build[256];        /**< $UBUS_TS_BUILD on the agent*/
    char                 lua[128];          /**< lua interpreter path       */
} ubus_ts_ctx;

/**
 * Resolve the (single localhost) Test Agent, create an RPC server and a job
 * factory on it, and record the ubus build directory.  Call once per test.
 */
extern te_errno ubus_ts_ctx_init(ubus_ts_ctx *ctx);

/** Release the RPC server and job factory. */
extern void ubus_ts_ctx_fini(ubus_ts_ctx *ctx);

/** Install prefix (install-vuln / install-fixed) of a build variant. */
extern void ubus_ts_prefix(const ubus_ts_ctx *ctx, const char *variant,
                           char *buf, size_t size);

/**
 * Format the LD_LIBRARY_PATH entry a ubus binary of @p variant needs
 * (libubox + the variant's libubus), into @p buf, and return a
 * NULL-terminated environment vector { "LD_LIBRARY_PATH=...", NULL } in
 * @p env (which must hold at least 2 entries, pointing @p env[0] at @p buf).
 */
extern void ubus_ts_env(const ubus_ts_ctx *ctx, const char *variant,
                        char *buf, size_t size, const char *env[2]);

/**
 * Run a program on the agent to completion.
 *
 * @param ctx         context
 * @param argv        NULL-terminated argv (argv[0] is the program path)
 * @param env         NULL-terminated environment, or NULL
 * @param timeout_ms  wait timeout (< 0 => a generous default)
 * @param exit_code   filled with the exit code (-1 if signalled/unknown)
 * @param output      combined stdout+stderr, appended (caller inits/frees)
 *
 * @return 0 if the job ran and terminated, an error code otherwise.
 */
extern te_errno ubus_ts_run_wait(ubus_ts_ctx *ctx, const char *const argv[],
                                 const char *const env[], int timeout_ms,
                                 int *exit_code, te_string *output);

/**
 * Start a long-running program on the agent (e.g. ubusd, a Lua service) and
 * leave it running.  Stop it with ubus_ts_job_kill().
 */
extern te_errno ubus_ts_job_spawn(ubus_ts_ctx *ctx, const char *const argv[],
                                  const char *const env[], tapi_job_t **job);

/** Kill and destroy a job started with ubus_ts_job_spawn() (NULL-safe). */
extern void ubus_ts_job_kill(tapi_job_t *job);

/**
 * Start ubusd of @p variant on unix socket @p sock as a held job, and wait
 * until the daemon answers a `ubus list` (readiness).  Stop with
 * ubus_ts_job_kill().
 */
extern te_errno ubus_ts_ubusd_start(ubus_ts_ctx *ctx, const char *variant,
                                    const char *sock, tapi_job_t **job);

/**
 * Run the ubus CLI: `ubus -s <sock> <tail...>` (@p tail NULL-terminated),
 * to completion.  Fills @p exit_code and appends combined output to @p out.
 */
extern te_errno ubus_ts_cli(ubus_ts_ctx *ctx, const char *variant,
                            const char *sock, const char *const tail[],
                            int timeout_ms, int *exit_code, te_string *out);

/**
 * Create a Lua service file on the agent from @p lua_src, start `lua <file>`
 * as a held job, and wait until it prints the line "UBUS_TS_READY" (the
 * service must print it after registering).  Stop with ubus_ts_job_kill().
 */
extern te_errno ubus_ts_lua_service(ubus_ts_ctx *ctx, const char *variant,
                                    const char *lua_src, tapi_job_t **job);

/**
 * Format the Lua cpath a client/service of @p variant needs to `require`
 * ubus.so (the variant's) and uloop.so (libubox's), into @p buf.
 */
extern void ubus_ts_lua_cpath(const ubus_ts_ctx *ctx, const char *variant,
                              char *buf, size_t size);

/**
 * Create a one-shot Lua script on the agent from @p lua_src and run it to
 * completion with the variant's library path.  Fills @p exit_code and appends
 * combined output to @p out.
 */
extern te_errno ubus_ts_lua_run(ubus_ts_ctx *ctx, const char *variant,
                                const char *lua_src, int timeout_ms,
                                int *exit_code, te_string *out);

/**
 * Build the ubus tool tree (tools/build.sh) on the agent via tapi_job:
 * libubox, ubus vulnerable + fixed (with the Lua binding), and the ASan
 * harnesses.  Idempotent.  Called from the suite prologue.
 */
extern te_errno ubus_ts_build_tools(ubus_ts_ctx *ctx);

/**
 * Emit a single-point MI line-graph for one value, using the measurement's
 * sequence number as the X axis (TE_MI_GRAPH_AUTO_SEQNO).
 */
extern void ubus_ts_chart_point(const char *tool, te_mi_meas_type type,
                                const char *name, const char *title,
                                double value,
                                te_mi_meas_multiplier multiplier);

#ifdef __cplusplus
}
#endif

#endif /* __UBUS_TS_H__ */
