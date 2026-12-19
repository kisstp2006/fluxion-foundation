/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#ifndef FLUXION_TEST_H
#define FLUXION_TEST_H

/* The C tests' checks, one set for every Fluxion C core.
 *
 *     int main(void) {
 *         FX_REQUIRE(fx_thing_create(&thing) == FX_THING_OK);  // nothing after it works without it
 *         FX_CHECK(fx_thing_count(thing) == 0);                // counted, and the test goes on
 *         return fx_test_result("fluxion_thing.h");
 *     }
 *
 * FX_CHECK counts a failure and carries on, so one run reports every broken
 * check; FX_REQUIRE stops the program there, for a check the rest of the test
 * cannot run without. fx_test_result says how it went and is what main
 * returns: 0 when nothing failed. */

#include <stdio.h>
#include <stdlib.h>
#include "fluxion_basics.h"

FX_MAYBE_UNUSED static int fx_test_failures;

#define FX_CHECK(cond)                                                              \
    do {                                                                            \
        if (!(cond)) {                                                              \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #cond); \
            fx_test_failures++;                                                     \
        }                                                                           \
    } while (0)

#define FX_REQUIRE(cond)                                                            \
    do {                                                                            \
        if (!(cond)) {                                                              \
            fprintf(stderr, "%s:%d: required: %s\n", __FILE__, __LINE__, #cond);     \
            exit(1);                                                                \
        }                                                                           \
    } while (0)

static inline int fx_test_result(const char *suite) {
    if (fx_test_failures) fprintf(stderr, "%s: %d check(s) failed\n", suite, fx_test_failures);
    else printf("%s: all checks passed\n", suite);
    return fx_test_failures != 0;
}

#endif
