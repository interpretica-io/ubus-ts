/** @file
 * @brief Lua Group
 *
 * Lua group epilogue.
 *
 * Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 *
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */

#define TE_TEST_NAME    "lua/epilogue"

#include "te_config.h"
#include "tapi_test.h"

int
main(int argc, char **argv)
{
    TEST_START;
    TEST_STEP("Clean up lua group");
    /* Scenario runners clean up their own ubusd/services per invocation. */
    TEST_SUCCESS;
cleanup:
    TEST_END;
}
