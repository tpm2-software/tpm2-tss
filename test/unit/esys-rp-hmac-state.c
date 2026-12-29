/* SPDX-FileCopyrightText: 2026, Abdul Gofur */
/* SPDX-License-Identifier: BSD-2-Clause */

#ifdef HAVE_CONFIG_H
#include "config.h" // IWYU pragma: keep
#endif

#include <string.h>

#include "../helper/cmocka_all.h"
#include "esys_int.h"
#include "esys_types.h"
#include "tss2-esys/esys_iutil.h"
#include "tss2_common.h"
#include "tss2_tpm2_types.h"

#define LOGMODULE tests
#include "util/log.h"

/* A response that fails authentication must not mutate session state:
 * nonceTPM and sessionAttributes are committed only after every
 * response HMAC has verified. The policy-password branch is used here
 * because it needs no crypto setup: a non-zero HMAC is invalid there. */
static void
check_forged_response_does_not_commit_state(void **state) {
    ESYS_CONTEXT            ctx = { 0 };
    RSRC_NODE_T             session = { 0 };
    TSS2L_SYS_AUTH_RESPONSE rsp = { 0 };
    TSS2_RC                 r;

    (void)state;
    session.rsrc.misc.rsrc_session.type_policy_session = POLICY_PASSWORD;
    session.rsrc.misc.rsrc_session.nonceTPM.size = 4;
    memset(session.rsrc.misc.rsrc_session.nonceTPM.buffer, 0xAA, 4);
    session.rsrc.misc.rsrc_session.sessionAttributes = TPMA_SESSION_ENCRYPT;
    ctx.session_tab[0] = &session;

    rsp.count = 1;
    rsp.auths[0].nonce.size = 4;
    memset(rsp.auths[0].nonce.buffer, 0xBB, 4);
    rsp.auths[0].sessionAttributes = 0; /* encrypt bit cleared */
    rsp.auths[0].hmac.size = 1;         /* invalid for policy session */
    rsp.auths[0].hmac.buffer[0] = 0xFF;

    r = iesys_check_rp_hmacs(&ctx, &rsp);
    assert_int_equal(r, TSS2_ESYS_RC_RSP_AUTH_FAILED);
    assert_int_equal(session.rsrc.misc.rsrc_session.sessionAttributes, TPMA_SESSION_ENCRYPT);
    assert_memory_equal(session.rsrc.misc.rsrc_session.nonceTPM.buffer, "\xAA\xAA\xAA\xAA", 4);

    /* A valid (zero-HMAC) response still commits the new state. */
    rsp.auths[0].hmac.size = 0;
    r = iesys_check_rp_hmacs(&ctx, &rsp);
    assert_int_equal(r, TSS2_RC_SUCCESS);
    assert_int_equal(session.rsrc.misc.rsrc_session.sessionAttributes, 0);
    assert_memory_equal(session.rsrc.misc.rsrc_session.nonceTPM.buffer, "\xBB\xBB\xBB\xBB", 4);
}

int
main(int argc, char *argv[]) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(check_forged_response_does_not_commit_state),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
