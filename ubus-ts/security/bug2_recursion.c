/** @file
 * @brief Security Group
 *
 * Regression for the ubus Lua-binding unbounded recursion (lua/ubus.c,
 * ubus_lua_parse_blob / ubus_lua_parse_blob_array): nested TABLE/ARRAY
 * attributes recurse with no depth cap (UBUS_ATTR_DATA is not type-checked),
 * so a client can overflow the C stack of the (often root) Lua service.
 *
 * The test runs the ASan parse harness of the selected build on a bounded
 * stack.  On the vulnerable build ASan must report a stack-overflow (the
 * known-bad control); on the fixed build the depth cap stops the descent and
 * the parse returns cleanly (and reports depth_exceeded=1).
 *
 * Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 *
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */

#define TE_TEST_NAME    "security/bug2_recursion"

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
    int             depth;
    char            depth_str[32];
    ubus_ts_ctx     ctx = {.factory = NULL};
    te_string       out = TE_STRING_INIT;
    char            harness[320];
    int             code = -1;
    te_bool         detected;

    TEST_START;

    TEST_STEP("Parse parameters");
    TEST_GET_STRING_PARAM(build);          /* vuln | fixed */
    TEST_GET_INT_PARAM(depth);

    TEST_STEP("Initialise the ubus context");
    CHECK_RC(ubus_ts_ctx_init(&ctx));

    TEST_STEP("Run the deep-nesting harness (depth=%d, %s build)", depth,
              build);
    TE_SPRINTF(harness, "%s/sec_%s", ctx.build, build);
    TE_SPRINTF(depth_str, "%d", depth);
    {
        const char *hargv[] = { harness, "bug2-recursion", depth_str, NULL };

        CHECK_RC(ubus_ts_run_wait(&ctx, hargv, NULL, 60000, &code, &out));
    }

    detected = (code != 0);          /* ASan stack-overflow aborts the vuln run */
    RING("build=%s exit=%d stack_overflow_detected=%d", build, code,
         (int)detected);

    TEST_STEP("Chart the stack-overflow detection flag");
    ubus_ts_chart_point("ubus-lua-recursion", TE_MI_MEAS_UNITLESS_VALUE,
                        "stack_overflow_detected",
                        "Lua-binding stack-overflow detected (1=yes)",
                        detected ? 1.0 : 0.0, TE_MI_MEAS_MULTIPLIER_PLAIN);

    TEST_STEP("Assert the regression verdict");
    if (strcmp(build, "vuln") == 0)
    {
        if (!detected)
            TEST_VERDICT("vulnerable build survived deep nesting "
                         "(stack overflow no longer detectable)");
    }
    else
    {
        if (detected)
            TEST_VERDICT("fixed build overflowed the stack on deep nesting "
                         "(fix regressed)");
        if (out.ptr == NULL || strstr(out.ptr, "depth_exceeded=1") == NULL)
            TEST_VERDICT("fixed build did not reach the recursion depth cap");
    }

    TEST_SUCCESS;

cleanup:

    te_string_free(&out);
    ubus_ts_ctx_fini(&ctx);

    TEST_END;
}
