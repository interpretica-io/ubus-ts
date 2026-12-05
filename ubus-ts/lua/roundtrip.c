/** @file
 * @brief Lua Group
 *
 * A Lua client calls a Lua service through a real ubusd; the reply round-trips
 * through ubus_lua_parse_blob / ubus_lua_format_blob on both sides.  This is
 * the benign counterpart of the security regressions.  Passes on both builds.
 *
 * Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 *
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */

#define TE_TEST_NAME    "lua/roundtrip"

#include <stdlib.h>
#include <string.h>
#include <unistd.h>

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
    double          parse_ms = 0.0;
    char           *p;

    TEST_START;

    TEST_STEP("Parse parameters");
    TEST_GET_STRING_PARAM(variant);

    TEST_STEP("Initialise the ubus context and start ubusd (%s)", variant);
    CHECK_RC(ubus_ts_ctx_init(&ctx));
    TE_SPRINTF(sock, "/tmp/ubus-ts-%d.sock", (int)getpid());
    CHECK_RC(ubus_ts_ubusd_start(&ctx, variant, sock, &ubusd));

    ubus_ts_lua_cpath(&ctx, variant, cpath, sizeof(cpath));

    TEST_STEP("Start a Lua echo service");
    TE_SPRINTF(lua,
        "package.cpath = \"%s;\" .. package.cpath\n"
        "local ubus = require \"ubus\"\n"
        "local uloop = require \"uloop\"\n"
        "uloop.init()\n"
        "local conn = ubus.connect(\"%s\")\n"
        "if not conn then print(\"CONNECT_FAIL\"); os.exit(1) end\n"
        "conn:add({ [\"test.types\"] = { echo = {\n"
        "  function(req, msg) conn:reply(req, msg) end,\n"
        "  { i = ubus.INT32, s = ubus.STRING } } } })\n"
        "print(\"UBUS_TS_READY\"); io.flush()\n"
        "uloop.run()\n", cpath, sock);
    CHECK_RC(ubus_ts_lua_service(&ctx, variant, lua, &svc));

    TEST_STEP("Run a Lua client: synchronous call, verify the echoed reply");
    TE_SPRINTF(lua,
        "package.cpath = \"%s;\" .. package.cpath\n"
        "local ubus = require \"ubus\"\n"
        "local c = ubus.connect(\"%s\")\n"
        "if not c then print(\"CONNECT_FAIL\"); os.exit(3) end\n"
        "local t0 = os.clock()\n"
        "local r = c:call(\"test.types\", \"echo\", { s = \"ubus\", i = 7 })\n"
        "local dt = (os.clock() - t0) * 1000.0\n"
        "if not r then print(\"NOREPLY\"); os.exit(4) end\n"
        "if not (r.s == \"ubus\" and r.i == 7) then\n"
        "  print(\"MISMATCH\"); os.exit(5) end\n"
        "print(string.format(\"PARSE_MS %%.3f\", dt))\n"
        "c:close(); print(\"LUA_OK\")\n", cpath, sock);
    CHECK_RC(ubus_ts_lua_run(&ctx, variant, lua, 15000, &code, &out));

    if (code != 0 || out.ptr == NULL || strstr(out.ptr, "LUA_OK") == NULL)
        TEST_VERDICT("Lua round-trip failed (%s build, exit=%d)", variant,
                     code);

    p = strstr(out.ptr, "PARSE_MS ");
    if (p != NULL)
        parse_ms = atof(p + strlen("PARSE_MS "));
    RING("Lua round-trip parse time %.3f ms", parse_ms);

    TEST_STEP("Chart the round-trip time");
    ubus_ts_chart_point("ubus-lua", TE_MI_MEAS_TIME, "parse_ms",
                        "Lua blob round-trip time", parse_ms,
                        TE_MI_MEAS_MULTIPLIER_MILLI);

    TEST_SUCCESS;

cleanup:

    ubus_ts_job_kill(svc);
    ubus_ts_job_kill(ubusd);
    te_string_free(&out);
    ubus_ts_ctx_fini(&ctx);

    TEST_END;
}
