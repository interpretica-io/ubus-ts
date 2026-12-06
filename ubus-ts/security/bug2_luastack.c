/** @file
 * @brief Security Group
 *
 * Lua value-stack regression for the ubus Lua binding.  The recursion in
 * ubus_lua_parse_blob_array() keeps one table per nesting level on the Lua
 * stack plus a key/value pair, but a C callback is only guaranteed
 * LUA_MINSTACK (20) free slots and the binding never calls lua_checkstack().
 * A deeply nested message therefore drives the slot demand past the budget.
 *
 * The harness parses nested tables of increasing depth on a REAL lua_State
 * (with a generous stack reserved up front so the measurement itself cannot
 * corrupt) and reports the peak lua_gettop() reached.  This test sweeps the
 * depth and charts the peak-slot demand.
 *
 *   build=vuln : demand grows as depth+1, past LUA_MINSTACK (the defect).
 *   build=fixed: lua_checkstack() + the depth cap hold the demand within the
 *                budget at every depth (the plateau).
 *
 * Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 *
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */

#define TE_TEST_NAME    "security/bug2_luastack"

#include <stdlib.h>
#include <string.h>

#include "te_config.h"
#include "tapi_test.h"
#include "te_mi_log.h"
#include "ubus_ts.h"

/* LUA_MINSTACK: slots guaranteed to a C function by the Lua C API. */
#define UBUS_TS_LUA_BUDGET  20

int
main(int argc, char **argv)
{
    const char     *build;
    ubus_ts_ctx     ctx = {.factory = NULL};
    char            harness[320];
    static const int depths[] = { 4, 8, 12, 16, 17, 20, 32, 64 };
    const int       n = (int)(sizeof(depths) / sizeof(depths[0]));
    double          depth_x[8];
    double          slots_y[8];
    int             peak = 0;
    int             last_exceeded = 0;
    te_mi_logger   *logger = NULL;
    int             i;

    TEST_START;

    TEST_STEP("Parse parameters");
    TEST_GET_STRING_PARAM(build);          /* vuln | fixed */

    TEST_STEP("Initialise the ubus context");
    CHECK_RC(ubus_ts_ctx_init(&ctx));
    TE_SPRINTF(harness, "%s/sec_%s", ctx.build, build);

    TEST_STEP("Sweep nesting depth and measure peak Lua-slot demand (%s)",
              build);
    for (i = 0; i < n; i++)
    {
        te_string   out = TE_STRING_INIT;
        char        depth_str[32];
        int         code = -1;
        int         slots = -1;
        int         exceeded = 0;
        char       *p;

        TE_SPRINTF(depth_str, "%d", depths[i]);
        {
            const char *hargv[] = { harness, "bug2-luastack", depth_str, NULL };

            CHECK_RC(ubus_ts_run_wait(&ctx, hargv, NULL, 60000, &code, &out));
        }
        if (code != 0)
            TEST_VERDICT("harness aborted at depth=%d (%s build, exit=%d)",
                         depths[i], build, code);

        if (out.ptr != NULL && (p = strstr(out.ptr, "max_lua_slots=")) != NULL)
            slots = atoi(p + strlen("max_lua_slots="));
        if (out.ptr != NULL && (p = strstr(out.ptr, "depth_exceeded=")) != NULL)
            exceeded = atoi(p + strlen("depth_exceeded="));
        if (slots < 0)
            TEST_VERDICT("could not read max_lua_slots at depth=%d", depths[i]);

        RING("build=%s depth=%d max_lua_slots=%d depth_exceeded=%d",
             build, depths[i], slots, exceeded);

        depth_x[i] = (double)depths[i];
        slots_y[i] = (double)slots;
        if (slots > peak)
            peak = slots;
        last_exceeded = exceeded;

        te_string_free(&out);
    }

    TEST_STEP("Chart peak Lua-slot demand versus nesting depth");
    if (te_mi_logger_meas_create("ubus-lua-luastack", &logger) == 0 &&
        logger != NULL)
    {
        for (i = 0; i < n; i++)
        {
            te_mi_logger_add_meas(logger, NULL, TE_MI_MEAS_UNITLESS_VALUE,
                                  "nesting_depth", TE_MI_MEAS_AGGR_SINGLE,
                                  depth_x[i], TE_MI_MEAS_MULTIPLIER_PLAIN);
            te_mi_logger_add_meas(logger, NULL, TE_MI_MEAS_UNITLESS_VALUE,
                                  "max_lua_slots", TE_MI_MEAS_AGGR_SINGLE,
                                  slots_y[i], TE_MI_MEAS_MULTIPLIER_PLAIN);
        }
        te_mi_logger_add_meas_view(logger, NULL, TE_MI_MEAS_VIEW_LINE_GRAPH,
                                   "slot_demand",
                                   "Peak Lua-stack slot demand vs nesting depth");
        te_mi_logger_meas_graph_axis_add(logger, NULL,
                                   TE_MI_MEAS_VIEW_LINE_GRAPH, "slot_demand",
                                   TE_MI_GRAPH_AXIS_X, TE_MI_MEAS_UNITLESS_VALUE,
                                   "nesting_depth");
        te_mi_logger_meas_graph_axis_add(logger, NULL,
                                   TE_MI_MEAS_VIEW_LINE_GRAPH, "slot_demand",
                                   TE_MI_GRAPH_AXIS_Y, TE_MI_MEAS_UNITLESS_VALUE,
                                   "max_lua_slots");
        te_mi_logger_destroy(logger);
    }

    TEST_STEP("Assert the regression verdict (peak=%d, budget=%d)", peak,
              UBUS_TS_LUA_BUDGET);
    if (strcmp(build, "vuln") == 0)
    {
        /* Known-bad control: unbounded demand must exceed the budget. */
        if (peak <= UBUS_TS_LUA_BUDGET)
            TEST_VERDICT("vulnerable build kept Lua-slot demand within budget "
                         "(peak=%d) -- the unbounded-demand control is broken",
                         peak);
    }
    else
    {
        if (peak > UBUS_TS_LUA_BUDGET)
            TEST_VERDICT("fixed build exceeded the LUA_MINSTACK budget "
                         "(peak=%d > %d) -- the Lua stack is not bounded",
                         peak, UBUS_TS_LUA_BUDGET);
        if (!last_exceeded)
            TEST_VERDICT("fixed build did not reach the depth cap on the "
                         "deepest input (depth cap not effective)");
    }

    TEST_SUCCESS;

cleanup:

    ubus_ts_ctx_fini(&ctx);

    TEST_END;
}
