/** @file
 * @brief Core Group
 *
 * Invoke a method on a Lua service through a real ubusd and check the reply.
 * Exercises the full request/response path (daemon + libubus + the Lua
 * binding parsing the request and formatting the reply).  Passes on both
 * builds.
 *
 * Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 *
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */

#define TE_TEST_NAME    "core/invoke"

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
    tapi_job_t     *svc = NULL;
    te_string       out = TE_STRING_INIT;
    char            sock[64];
    char            cpath[512];
    char            lua[2048];
    int             code = -1;
    struct timeval  t0, t1;
    double          ms;

    TEST_START;

    TEST_STEP("Parse parameters");
    TEST_GET_STRING_PARAM(variant);

    TEST_STEP("Initialise the ubus context and start ubusd (%s)", variant);
    CHECK_RC(ubus_ts_ctx_init(&ctx));
    TE_SPRINTF(sock, "/tmp/ubus-ts-%d.sock", (int)getpid());
    CHECK_RC(ubus_ts_ubusd_start(&ctx, variant, sock, &ubusd));

    TEST_STEP("Start a Lua service exporting test.greet.echo");
    ubus_ts_lua_cpath(&ctx, variant, cpath, sizeof(cpath));
    TE_SPRINTF(lua,
        "package.cpath = \"%s;\" .. package.cpath\n"
        "local ubus = require \"ubus\"\n"
        "local uloop = require \"uloop\"\n"
        "uloop.init()\n"
        "local conn = ubus.connect(\"%s\")\n"
        "if not conn then print(\"CONNECT_FAIL\"); os.exit(1) end\n"
        "conn:add({ [\"test.greet\"] = { echo = {\n"
        "  function(req, msg)\n"
        "    conn:reply(req, { id = msg.id or 0,\n"
        "                      reply = \"hello \" .. (msg.msg or \"\") })\n"
        "  end, { id = ubus.INT32, msg = ubus.STRING } } } })\n"
        "print(\"UBUS_TS_READY\"); io.flush()\n"
        "uloop.run()\n", cpath, sock);
    CHECK_RC(ubus_ts_lua_service(&ctx, variant, lua, &svc));

    TEST_STEP("Invoke test.greet.echo and verify the reply");
    {
        const char *tail[] = { "call", "test.greet", "echo",
                               "{\"id\":7,\"msg\":\"ubus\"}", NULL };

        gettimeofday(&t0, NULL);
        CHECK_RC(ubus_ts_cli(&ctx, variant, sock, tail, 10000, &code, &out));
        gettimeofday(&t1, NULL);
    }
    if (code != 0)
        TEST_VERDICT("ubus call failed (%s build, exit=%d)", variant, code);
    if (out.ptr == NULL ||
        strstr(out.ptr, "\"reply\": \"hello ubus\"") == NULL ||
        strstr(out.ptr, "\"id\": 7") == NULL)
    {
        TEST_VERDICT("unexpected reply from test.greet.echo (%s build)",
                     variant);
    }

    ms = (t1.tv_sec - t0.tv_sec) * 1000.0 + (t1.tv_usec - t0.tv_usec) / 1000.0;
    RING("invoke wall time %.3f ms", ms);

    TEST_STEP("Chart the invoke wall time");
    ubus_ts_chart_point("ubus-core", TE_MI_MEAS_RTT, "invoke_rtt_ms",
                        "ubus method invoke wall time", ms,
                        TE_MI_MEAS_MULTIPLIER_MILLI);

    TEST_SUCCESS;

cleanup:

    ubus_ts_job_kill(svc);
    ubus_ts_job_kill(ubusd);
    te_string_free(&out);
    ubus_ts_ctx_fini(&ctx);

    TEST_END;
}
