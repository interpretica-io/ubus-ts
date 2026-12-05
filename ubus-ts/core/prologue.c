/** @file
 * @brief Core Group
 *
 * Core group prologue.
 *
 * Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 *
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */

#define TE_TEST_NAME    "core/prologue"

#include "te_config.h"
#include "tapi_test.h"

int
main(int argc, char **argv)
{
    TEST_START;
    TEST_STEP("Prepare core group");
    /* Tools are built once in the suite prologue; nothing group-specific. */
    TEST_SUCCESS;
cleanup:
    TEST_END;
}
