/** @file
 * @brief Security Group
 *
 * Regression for the ubus Lua-binding out-of-bounds read (lua/ubus.c,
 * ubus_lua_parse_blob): blobmsg_check_attr(attr, false) lets a NON-extended
 * attribute pass, then blobmsg_name(attr) is cast to struct blobmsg_hdr and
 * fed to lua_pushstring(), whose strlen() runs off the end of the heap
 * allocation.  Unfixed sibling of GHSA-r59q-rcp6-w5j2, reachable by any
 * client invoking any Lua ubus method.
 *
 * The test runs the ASan parse harness of the selected build as a job on the
 * Test Agent.  On the vulnerable build ASan must abort with a
 * heap-buffer-overflow READ (the bug is detectable -- the known-bad control);
 * on the fixed build the same input is parsed cleanly.
 *
 * Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 *
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */

#define TE_TEST_NAME    "security/bug1_oob"

#include <stdlib.h>
#include <string.h>

#include "te_config.h"
#include "tapi_test.h"
#include "te_mi_log.h"
#include "ubus_ts.h"

int
main(int argc, char **argv)
{
    const char     *build;
    ubus_ts_ctx     ctx = {.factory = NULL};
    te_string       out = TE_STRING_INIT;
    char            harness[320];
    int             code = -1;
    te_bool         detected;
    double          bytes = 0.0;
    char           *p;

    TEST_START;

    TEST_STEP("Parse parameters");
    TEST_GET_STRING_PARAM(build);          /* vuln | fixed */

    TEST_STEP("Initialise the ubus context (agent, RPC, job factory)");
    CHECK_RC(ubus_ts_ctx_init(&ctx));

    TEST_STEP("Run the OOB parse harness (%s build) as a job", build);
    TE_SPRINTF(harness, "%s/sec_%s", ctx.build, build);
    {
        const char *hargv[] = { harness, "bug1-oob", NULL };

        CHECK_RC(ubus_ts_run_wait(&ctx, hargv, NULL, 30000, &code, &out));
    }

    /* ASan aborts (exit != 0) on the vulnerable build; the fixed build exits 0. */
    detected = (code != 0);
    p = (out.ptr != NULL) ? strstr(out.ptr, "READ of size ") : NULL;
    if (p != NULL)
        bytes = atof(p + strlen("READ of size "));
    RING("build=%s exit=%d detected=%d oob_read_bytes=%g", build, code,
         (int)detected, bytes);

    TEST_STEP("Chart the out-of-bounds read size");
    ubus_ts_chart_point("ubus-lua-oob", TE_MI_MEAS_MEMORY, "oob_read_bytes",
                        "Lua-binding OOB read size (bytes)", bytes,
                        TE_MI_MEAS_MULTIPLIER_PLAIN);

    TEST_STEP("Assert the regression verdict");
    if (strcmp(build, "vuln") == 0)
    {
        if (!detected)
            TEST_VERDICT("vulnerable build did not trip ASan on the OOB "
                         "read (bug no longer detectable)");
    }
    else
    {
        if (detected)
            TEST_VERDICT("fixed build still performs the OOB read "
                         "(fix regressed)");
    }

    TEST_SUCCESS;

cleanup:

    te_string_free(&out);
    ubus_ts_ctx_fini(&ctx);

    TEST_END;
}
