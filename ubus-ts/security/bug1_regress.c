/** @file
 * @brief Security Group
 *
 * No-regression check for the bug1 fix (blob_is_extended() guard in
 * ubus_lua_parse_blob).  The guard must only suppress the bogus name read on a
 * NON-extended attribute; it must not drop a legitimate, named value.  The
 * harness parses a well-formed extended table {name="hello", n=42, s="str"} on
 * a real lua_State and reads the keys back.  Both builds must preserve every
 * key -- proving the guard changes nothing for valid input.
 *
 * Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 *
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */

#define TE_TEST_NAME    "security/bug1_regress"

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

    TEST_START;

    TEST_STEP("Parse parameters");
    TEST_GET_STRING_PARAM(build);          /* vuln | fixed */

    TEST_STEP("Initialise the ubus context");
    CHECK_RC(ubus_ts_ctx_init(&ctx));
    TE_SPRINTF(harness, "%s/sec_%s", ctx.build, build);

    TEST_STEP("Parse a well-formed named table (%s build)", build);
    {
        const char *hargv[] = { harness, "bug1-regress", NULL };

        CHECK_RC(ubus_ts_run_wait(&ctx, hargv, NULL, 60000, &code, &out));
    }
    RING("build=%s exit=%d", build, code);

    TEST_STEP("Chart the regression result (1=keys preserved)");
    ubus_ts_chart_point("ubus-lua-regress", TE_MI_MEAS_UNITLESS_VALUE,
                        "keys_preserved",
                        "bug1 fix: legitimate table keys preserved (1=yes)",
                        code == 0 ? 1.0 : 0.0, TE_MI_MEAS_MULTIPLIER_PLAIN);

    TEST_STEP("Assert no regression");
    if (code != 0)
        TEST_VERDICT("%s build did not round-trip a well-formed named table "
                     "(exit=%d) -- the fix dropped a legitimate key", build,
                     code);
    if (out.ptr == NULL || strstr(out.ptr, "preserved") == NULL)
        TEST_VERDICT("%s build did not report the keys as preserved", build);

    TEST_SUCCESS;

cleanup:

    te_string_free(&out);
    ubus_ts_ctx_fini(&ctx);

    TEST_END;
}
