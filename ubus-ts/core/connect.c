/** @file
 * @brief Core Group
 *
 * Connect to a real ubusd of the selected build and list objects.  Exercises
 * ubusd startup and a libubus client connect on the request path.  Passes on
 * both the vulnerable and the fixed build (the fixes must not change
 * functional behaviour).
 *
 * Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 *
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */

#define TE_TEST_NAME    "core/connect"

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
    const char     *variant;
    ubus_ts_ctx     ctx = {.factory = NULL};
    tapi_job_t     *ubusd = NULL;
    te_string       out = TE_STRING_INIT;
    char            sock[64];
    int             code = -1;
    struct timeval  t0, t1;
    double          ms;
    int             objects = 0;

    TEST_START;

    TEST_STEP("Parse parameters");
    TEST_GET_STRING_PARAM(variant);

    TEST_STEP("Initialise the ubus context");
    CHECK_RC(ubus_ts_ctx_init(&ctx));

    TEST_STEP("Start ubusd (%s build)", variant);
    TE_SPRINTF(sock, "/tmp/ubus-ts-%d.sock", (int)getpid());
    CHECK_RC(ubus_ts_ubusd_start(&ctx, variant, sock, &ubusd));

    TEST_STEP("Connect and list objects");
    {
        const char *tail[] = { "list", NULL };

        gettimeofday(&t0, NULL);
        CHECK_RC(ubus_ts_cli(&ctx, variant, sock, tail, 10000, &code, &out));
        gettimeofday(&t1, NULL);
    }
    if (code != 0)
        TEST_VERDICT("ubus list failed (%s build, exit=%d)", variant, code);

    if (out.ptr != NULL)
    {
        const char *p;

        for (p = out.ptr; *p != '\0'; p++)
            if (*p == '\n')
                objects++;
    }
    ms = (t1.tv_sec - t0.tv_sec) * 1000.0 + (t1.tv_usec - t0.tv_usec) / 1000.0;
    RING("connect wall time %.3f ms, %d objects", ms, objects);

    TEST_STEP("Chart connect+list wall time");
    ubus_ts_chart_point("ubus-core", TE_MI_MEAS_TIME, "connect_ms",
                        "ubus connect+list wall time", ms,
                        TE_MI_MEAS_MULTIPLIER_MILLI);

    TEST_SUCCESS;

cleanup:

    ubus_ts_job_kill(ubusd);
    te_string_free(&out);
    ubus_ts_ctx_fini(&ctx);

    TEST_END;
}
