/** @file
 * @brief Core Group
 *
 * Core group epilogue.
 *
 * Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 *
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */

#define TE_TEST_NAME    "core/epilogue"

#include "te_config.h"
#include "tapi_test.h"

int
main(int argc, char **argv)
{
    TEST_START;
    TEST_STEP("Clean up core group");
    /* Scenario runners clean up their own ubusd/services per invocation. */
    TEST_SUCCESS;
cleanup:
    TEST_END;
}
