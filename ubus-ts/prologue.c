/** @file
 * @brief Test Suite
 *
 * Test Suite prologue: build the ubus tool tree once for all groups, via
 * tapi_job on the Test Agent.
 *
 * Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 *
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */

#define TE_TEST_NAME    "prologue"

#include "te_config.h"
#include "tapi_test.h"
#include "ubus_ts.h"

int
main(int argc, char **argv)
{
    ubus_ts_ctx ctx = {.factory = NULL};

    TEST_START;

    TEST_STEP("Initialise the ubus context (agent, RPC, job factory)");
    CHECK_RC(ubus_ts_ctx_init(&ctx));

    TEST_STEP("Build the ubus tool tree (libubox, ubus vuln+fixed, harnesses)");
    CHECK_RC(ubus_ts_build_tools(&ctx));

    TEST_SUCCESS;

cleanup:

    ubus_ts_ctx_fini(&ctx);

    TEST_END;
}
