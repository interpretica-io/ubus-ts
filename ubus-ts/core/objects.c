/** @file
 * @brief Core Group
 *
 * A Lua service registers an object on a real ubusd; a libubus client (the
 * ubus CLI) must then see it in `ubus list`.  Passes on both builds.
 *
 * Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 *
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */

#define TE_TEST_NAME    "core/objects"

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
    int             objects = 0;

    TEST_START;

    TEST_STEP("Parse parameters");
    TEST_GET_STRING_PARAM(variant);

    TEST_STEP("Initialise the ubus context and start ubusd (%s)", variant);
    CHECK_RC(ubus_ts_ctx_init(&ctx));
    TE_SPRINTF(sock, "/tmp/ubus-ts-%d.sock", (int)getpid());
    CHECK_RC(ubus_ts_ubusd_start(&ctx, variant, sock, &ubusd));

    TEST_STEP("Start a Lua service registering object test.greet");
    ubus_ts_lua_cpath(&ctx, variant, cpath, sizeof(cpath));
    TE_SPRINTF(lua,
        "package.cpath = \"%s;\" .. package.cpath\n"
        "local ubus = require \"ubus\"\n"
        "local uloop = require \"uloop\"\n"
        "uloop.init()\n"
        "local conn = ubus.connect(\"%s\")\n"
        "if not conn then print(\"CONNECT_FAIL\"); os.exit(1) end\n"
        "conn:add({ [\"test.greet\"] = { echo = {\n"
        "  function(req, msg) conn:reply(req, { ok = 1 }) end,\n"
        "  { id = ubus.INT32, msg = ubus.STRING } } } })\n"
        "print(\"UBUS_TS_READY\"); io.flush()\n"
        "uloop.run()\n", cpath, sock);
    CHECK_RC(ubus_ts_lua_service(&ctx, variant, lua, &svc));

    TEST_STEP("List objects and check test.greet is present");
    {
        const char *tail[] = { "list", NULL };

        CHECK_RC(ubus_ts_cli(&ctx, variant, sock, tail, 10000, &code, &out));
    }
    if (code != 0)
        TEST_VERDICT("ubus list failed (%s build, exit=%d)", variant, code);
    if (out.ptr == NULL || strstr(out.ptr, "test.greet") == NULL)
        TEST_VERDICT("registered object test.greet is not listed (%s build)",
                     variant);

    {
        const char *p;
        for (p = out.ptr; *p != '\0'; p++)
            if (*p == '\n')
                objects++;
    }
    RING("%d objects listed", objects);

    TEST_STEP("Chart the number of visible objects");
    ubus_ts_chart_point("ubus-core", TE_MI_MEAS_UNITLESS_VALUE, "objects",
                        "Registered ubus objects visible", objects,
                        TE_MI_MEAS_MULTIPLIER_PLAIN);

    TEST_SUCCESS;

cleanup:

    ubus_ts_job_kill(svc);
    ubus_ts_job_kill(ubusd);
    te_string_free(&out);
    ubus_ts_ctx_fini(&ctx);

    TEST_END;
}
