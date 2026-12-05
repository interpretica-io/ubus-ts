/** @file
 * @brief Core Group
 *
 * Send a ubus event and confirm a concurrent listener receives it.  The
 * listener runs as its own job with a readable stdout filter; the sender is a
 * second ubus CLI invocation.  Passes on both builds.
 *
 * Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 *
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */

#define TE_TEST_NAME    "core/event"

#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/time.h>

#include "te_config.h"
#include "tapi_test.h"
#include "te_mi_log.h"
#include "ubus_ts.h"

int
main(int argc, char **argv)
{
    const char         *variant;
    ubus_ts_ctx         ctx = {.factory = NULL};
    tapi_job_t         *ubusd = NULL;
    tapi_job_t         *listener = NULL;
    tapi_job_channel_t *evfilter = NULL;
    tapi_job_channel_t *lout = NULL;
    tapi_job_channel_t *lerr = NULL;
    tapi_job_buffer_t   buf = TAPI_JOB_BUFFER_INIT;
    te_string           out = TE_STRING_INIT;
    char                sock[64];
    char                ubus[320];
    char                pfx[256];
    char                ld[320];
    const char         *env[2];
    int                 code = -1;
    te_bool             delivered = false;
    struct timeval      t0, t1;
    double              ms = 0.0;
    int                 i;

    TEST_START;

    TEST_STEP("Parse parameters");
    TEST_GET_STRING_PARAM(variant);

    TEST_STEP("Initialise the ubus context and start ubusd (%s)", variant);
    CHECK_RC(ubus_ts_ctx_init(&ctx));
    TE_SPRINTF(sock, "/tmp/ubus-ts-%d.sock", (int)getpid());
    CHECK_RC(ubus_ts_ubusd_start(&ctx, variant, sock, &ubusd));

    TEST_STEP("Start a listener on event test.event");
    ubus_ts_prefix(&ctx, variant, pfx, sizeof(pfx));
    ubus_ts_env(&ctx, variant, ld, sizeof(ld), env);
    TE_SPRINTF(ubus, "%s/bin/ubus", pfx);
    {
        /* `ubus listen` block-buffers stdout to a pipe, so the live filter
         * would never see the event; force line buffering with stdbuf. */
        const char *largv[] = { "/usr/bin/stdbuf", "-oL", "-eL",
                                ubus, "-s", sock, "listen", "test.event",
                                NULL };

        CHECK_RC(tapi_job_simple_create(ctx.factory,
            &(tapi_job_simple_desc_t){
                .program    = "/usr/bin/stdbuf",
                .argv       = (const char **)largv,
                .env        = (const char **)env,
                .job_loc    = &listener,
                .stdout_loc = &lout,
                .stderr_loc = &lerr,
                .filters = TAPI_JOB_SIMPLE_FILTERS(
                    {.use_stdout = true, .readable = true,
                     .log_level = TE_LL_RING, .re = ".*",
                     .extract = 0, .filter_var = &evfilter}),
            }));
        CHECK_RC(tapi_job_start(listener));
    }
    usleep(400000);          /* let the listener attach */

    TEST_STEP("Send event test.event and wait for delivery");
    gettimeofday(&t0, NULL);
    {
        const char *tail[] = { "send", "test.event", "{\"seq\":42}", NULL };

        CHECK_RC(ubus_ts_cli(&ctx, variant, sock, tail, 10000, &code, &out));
    }
    if (code != 0)
        TEST_VERDICT("ubus send failed (%s build, exit=%d)", variant, code);

    /*
     * The listener emits every output line (re=".*").  `ubus listen` prints
     * the event name and its payload; scan the lines for the payload value
     * until it arrives or the poll window elapses.
     */
    for (i = 0; i < 50 && !delivered; i++)
    {
        te_errno rc = tapi_job_receive(TAPI_JOB_CHANNEL_SET(evfilter), 200,
                                       &buf);
        if (rc == 0)
        {
            if (buf.data.ptr != NULL && strstr(buf.data.ptr, "42") != NULL)
            {
                gettimeofday(&t1, NULL);
                delivered = true;
            }
            te_string_reset(&buf.data);
        }
    }
    te_string_free(&buf.data);

    if (!delivered)
        TEST_VERDICT("event test.event was not delivered to the listener "
                     "(%s build)", variant);

    ms = (t1.tv_sec - t0.tv_sec) * 1000.0 + (t1.tv_usec - t0.tv_usec) / 1000.0;
    RING("event delivered in %.3f ms", ms);

    TEST_STEP("Chart the event delivery latency");
    ubus_ts_chart_point("ubus-core", TE_MI_MEAS_LATENCY, "event_latency_ms",
                        "ubus event delivery latency", ms,
                        TE_MI_MEAS_MULTIPLIER_MILLI);

    TEST_SUCCESS;

cleanup:

    ubus_ts_job_kill(listener);
    ubus_ts_job_kill(ubusd);
    te_string_free(&out);
    ubus_ts_ctx_fini(&ctx);

    TEST_END;
}
