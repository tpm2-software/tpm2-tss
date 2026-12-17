/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026, Manohar Paturi
 * All rights reserved.
 */

#ifdef HAVE_CONFIG_H
#include "config.h" // IWYU pragma: keep
#endif

#include <inttypes.h> // for PRIx32, uint8_t, uint16_t, uint32_t
#include <stdlib.h>   // for NULL, calloc, free
#include <string.h>   // for memcpy, memset

#include "../helper/cmocka_all.h" // for assert_int_equal, assert_non_null, assert_nu...
#include "esys_crypto.h"          // for ESYS_CRYPTO_CALLBACKS, iesys_crypto_authHmac, ...
#include "esys_int.h"             // for RSRC_NODE_T, ESYS_CONTEXT
#include "esys_types.h"           // for IESYS_SESSION, IESYSC_NV_RSRC, IESYSC_SESSION_...
#include "tss2-esys/esys_iutil.h" // for esys_CreateResourceObject, iesys_compute_boun...
#include "tss2_common.h"          // for TSS2_RC, TSS2_RC_SUCCESS, TSS2_BASE_RC_TRY_AGAIN
#include "tss2_esys.h"            // for ESYS_TR, ESYS_TR_NONE, ESYS_TR_PASSWORD, ESYS_T...
#include "tss2_mu.h"              // for Tss2_MU_TPM2B_AUTH_Marshal, Tss2_MU_TPM2B_NONCE...
#include "tss2_tcti.h"            // for TSS2_TCTI_CONTEXT, TSS2_TCTI_TRANSMIT, TSS2_TCTI...
#include "tss2_tpm2_types.h"      // for TPM2B_AUTH, TPM2B_DIGEST, TPM2B_NAME, TPM2B_NON...

#define LOGMODULE tests
#include "esys-dummy-defs.h" // for DUMMY_TR_HANDLE_HMAC_SESSION, DUMMY_TR_HANDLE_NV_INDEX
#include "util/aux_util.h"   // for UNUSED
#include "util/log.h"        // for LOG_ERROR, base_rc

/*
 * The response HMAC of TPM2_NV_UndefineSpaceSpecial is computed with the
 * session key alone, the auth value of the undefined index is not part of
 * the key anymore. ESYS has to derive the HMAC key length from the session
 * key alone as well, whatever the session is bound to. The mock TPM below
 * answers the command with such a response and checks that ESYS accepts it.
 */

#define TCTI_MOCK_MAGIC      0x4d4f434b50540000ULL /* 'MOCKPT\0' */
#define TCTI_MOCK_VERSION    0x1

#define TPM2_CMD_HEADER_SIZE 10 /* tag, size and command code */
#define SESSION_KEY_SIZE     32
#define SESSION_HANDLE       TPM2_HMAC_SESSION_FIRST
#define NV_HANDLE            TPM2_NV_INDEX_FIRST

typedef TSS2_TCTI_CONTEXT_COMMON_V1 TSS2_TCTI_CONTEXT_MOCK_BASE;

typedef struct {
    uint64_t               magic;
    uint32_t               version;
    TSS2_TCTI_TRANSMIT_FCN transmit;
    TSS2_TCTI_RECEIVE_FCN  receive;
    TSS2_RC (*finalize)(TSS2_TCTI_CONTEXT *tctiContext);
    TSS2_RC (*cancel)(TSS2_TCTI_CONTEXT *tctiContext);
    TSS2_RC(*getPollHandles)
    (TSS2_TCTI_CONTEXT *tctiContext, TSS2_TCTI_POLL_HANDLE *handles, size_t *num_handles);
    TSS2_RC (*setLocality)(TSS2_TCTI_CONTEXT *tctiContext, uint8_t locality);
    uint8_t response[512];
    size_t  response_size;
} TSS2_TCTI_CONTEXT_MOCK;

/* Secret state shared between the test, ESYS and the mock TPM. */
static struct {
    ESYS_CRYPTO_CALLBACKS crypto;
    TPM2B_DIGEST          session_key;
    TPM2B_NONCE           nonce_tpm;
    TPM2B_NONCE           nonce_caller; /* caller nonce taken from the command */
} mock;

static TSS2_TCTI_CONTEXT_MOCK *
tcti_mock_cast(TSS2_TCTI_CONTEXT *ctx) {
    TSS2_TCTI_CONTEXT_MOCK *ctxi = (TSS2_TCTI_CONTEXT_MOCK *)ctx;
    if (ctxi == NULL || ctxi->magic != TCTI_MOCK_MAGIC) {
        LOG_ERROR("Bad tcti passed.");
        exit(1);
    }
    return ctxi;
}

static UINT16
be16(const uint8_t *b) {
    return (UINT16)((b[0] << 8) | b[1]);
}

static UINT32
be32(const uint8_t *b) {
    return ((UINT32)b[0] << 24) | ((UINT32)b[1] << 16) | ((UINT32)b[2] << 8) | b[3];
}

/* Compute the response HMAC the way the TPM does for this command: the key is
 * the session key alone, the inputs are the response hash, nonceTPM,
 * nonceCaller and the session attributes of the response. */
static TSS2_RC
compute_response_hmac(TPM2B_AUTH *hmac) {
    uint8_t rc_buffer[4] = { 0 }; /* the response code counts as success */
    uint8_t cc_buffer[4] = { 0 };
    uint8_t rp_hash[sizeof(TPMU_HA)];
    size_t  rp_hash_size = sizeof(rp_hash);
    uint8_t no_params = 0; /* the response has no parameters */
    size_t  offset = 0;
    TSS2_RC r;

    r = Tss2_MU_UINT32_Marshal(TPM2_CC_NV_UndefineSpaceSpecial, &cc_buffer[0], sizeof(cc_buffer),
                               &offset);
    return_if_error(r, "cc");

    r = iesys_crypto_rpHash(&mock.crypto, TPM2_ALG_SHA256, &rc_buffer[0], &cc_buffer[0], &no_params,
                            0, &rp_hash[0], &rp_hash_size);
    return_if_error(r, "rpHash");

    hmac->size = sizeof(hmac->buffer);
    r = iesys_crypto_authHmac(&mock.crypto, TPM2_ALG_SHA256, &mock.session_key.buffer[0],
                              mock.session_key.size, &rp_hash[0], rp_hash_size, &mock.nonce_tpm,
                              &mock.nonce_caller, NULL, NULL, TPMA_SESSION_CONTINUESESSION, hmac);
    return_if_error(r, "authHmac");
    return TSS2_RC_SUCCESS;
}

/* Build the response for TPM2_NV_UndefineSpaceSpecial with one auth block per
 * session of the command. The caller nonce of the first HMAC session is taken
 * from the command, since ESYS generates it randomly. */
static TSS2_RC
tcti_mock_transmit(TSS2_TCTI_CONTEXT *tctiContext, size_t size, const uint8_t *cmd) {
    TSS2_TCTI_CONTEXT_MOCK *tcti = tcti_mock_cast(tctiContext);
    TSS2_RC                 r;
    size_t                  offset = TPM2_CMD_HEADER_SIZE + 2 * sizeof(TPM2_HANDLE);
    size_t                  auth_end;
    size_t                  out = 0;
    bool                    hmac_done = false;

    UNUSED(size);
    if (be16(&cmd[0]) != TPM2_ST_SESSIONS || offset + sizeof(UINT32) > size) {
        LOG_ERROR("Unexpected command.");
        return TSS2_TCTI_RC_GENERAL_FAILURE;
    }
    auth_end = offset + sizeof(UINT32) + be32(&cmd[offset]);
    offset += sizeof(UINT32);

    r = Tss2_MU_TPM2_ST_Marshal(TPM2_ST_SESSIONS, &tcti->response[0], sizeof(tcti->response), &out);
    return_if_error(r, "tag");
    r = Tss2_MU_UINT32_Marshal(0, &tcti->response[0], sizeof(tcti->response), &out); /* size */
    return_if_error(r, "size");
    r = Tss2_MU_UINT32_Marshal(TPM2_RC_SUCCESS, &tcti->response[0], sizeof(tcti->response), &out);
    return_if_error(r, "rc");
    r = Tss2_MU_UINT32_Marshal(0, &tcti->response[0], sizeof(tcti->response), &out); /* params */
    return_if_error(r, "params");

    while (offset < auth_end) {
        TPM2_HANDLE session_handle = be32(&cmd[offset]);
        UINT16      nonce_size, hmac_size;
        uint8_t     attributes;
        TPM2B_AUTH  hmac;

        offset += sizeof(TPM2_HANDLE);
        nonce_size = be16(&cmd[offset]);
        offset += sizeof(UINT16);
        if (!hmac_done && session_handle != TPM2_RH_PW) {
            mock.nonce_caller.size = nonce_size;
            if (nonce_size > sizeof(mock.nonce_caller.buffer)) {
                return TSS2_TCTI_RC_GENERAL_FAILURE;
            }
            memcpy(&mock.nonce_caller.buffer[0], &cmd[offset], nonce_size);
        }
        offset += nonce_size;
        attributes = cmd[offset];
        offset += sizeof(UINT8);
        hmac_size = be16(&cmd[offset]);
        offset += sizeof(UINT16) + hmac_size;

        if (session_handle == TPM2_RH_PW) {
            TPM2B_NONCE nonce = { 0 };
            TPM2B_AUTH  empty = { 0 };
            r = Tss2_MU_TPM2B_NONCE_Marshal(&nonce, &tcti->response[0], sizeof(tcti->response),
                                            &out);
            return_if_error(r, "nonce");
            r = Tss2_MU_UINT8_Marshal(0, &tcti->response[0], sizeof(tcti->response), &out);
            return_if_error(r, "attributes");
            r = Tss2_MU_TPM2B_AUTH_Marshal(&empty, &tcti->response[0], sizeof(tcti->response),
                                           &out);
            return_if_error(r, "hmac");
        } else {
            r = compute_response_hmac(&hmac);
            return_if_error(r, "compute hmac");
            r = Tss2_MU_TPM2B_NONCE_Marshal(&mock.nonce_tpm, &tcti->response[0],
                                            sizeof(tcti->response), &out);
            return_if_error(r, "nonce");
            r = Tss2_MU_UINT8_Marshal(TPMA_SESSION_CONTINUESESSION, &tcti->response[0],
                                      sizeof(tcti->response), &out);
            return_if_error(r, "attributes");
            r = Tss2_MU_TPM2B_AUTH_Marshal(&hmac, &tcti->response[0], sizeof(tcti->response), &out);
            return_if_error(r, "hmac");
            hmac_done = true;
        }
        UNUSED(attributes);
    }

    tcti->response[2] = (uint8_t)(out >> 24);
    tcti->response[3] = (uint8_t)(out >> 16);
    tcti->response[4] = (uint8_t)(out >> 8);
    tcti->response[5] = (uint8_t)out;
    tcti->response_size = out;
    return TSS2_RC_SUCCESS;
}

static TSS2_RC
tcti_mock_receive(TSS2_TCTI_CONTEXT *tctiContext,
                  size_t            *response_size,
                  uint8_t           *response_buffer,
                  int32_t            timeout) {
    TSS2_TCTI_CONTEXT_MOCK *tcti = tcti_mock_cast(tctiContext);
    UNUSED(timeout);

    if (response_buffer == NULL) {
        *response_size = tcti->response_size;
        return TSS2_RC_SUCCESS;
    }
    if (*response_size < tcti->response_size) {
        return TSS2_TCTI_RC_GENERAL_FAILURE;
    }
    memcpy(response_buffer, &tcti->response[0], tcti->response_size);
    *response_size = tcti->response_size;
    return TSS2_RC_SUCCESS;
}

static void
tcti_mock_finalize(TSS2_TCTI_CONTEXT *tctiContext) {
    UNUSED(tctiContext);
}

static TSS2_RC
tcti_mock_initialize(TSS2_TCTI_CONTEXT *tctiContext, size_t *contextSize) {
    if (tctiContext == NULL && contextSize == NULL) {
        return TSS2_TCTI_RC_BAD_VALUE;
    } else if (tctiContext == NULL) {
        *contextSize = sizeof(TSS2_TCTI_CONTEXT_MOCK);
        return TSS2_RC_SUCCESS;
    }

    memset(tctiContext, 0, sizeof(TSS2_TCTI_CONTEXT_MOCK));
    TSS2_TCTI_MAGIC(tctiContext) = TCTI_MOCK_MAGIC;
    TSS2_TCTI_VERSION(tctiContext) = TCTI_MOCK_VERSION;
    TSS2_TCTI_TRANSMIT(tctiContext) = tcti_mock_transmit;
    TSS2_TCTI_RECEIVE(tctiContext) = tcti_mock_receive;
    TSS2_TCTI_FINALIZE(tctiContext) = tcti_mock_finalize;
    TSS2_TCTI_CANCEL(tctiContext) = NULL;
    TSS2_TCTI_GET_POLL_HANDLES(tctiContext) = NULL;
    TSS2_TCTI_SET_LOCALITY(tctiContext) = NULL;
    return TSS2_RC_SUCCESS;
}

typedef struct {
    ESYS_CONTEXT      *ectx;
    TSS2_TCTI_CONTEXT *tcti;
} test_ctx_t;

static int
setup(void **state) {
    test_ctx_t *ctx = calloc(1, sizeof(*ctx));
    TSS2_RC     r;
    size_t      size = sizeof(TSS2_TCTI_CONTEXT_MOCK);

    assert_non_null(ctx);
    ctx->tcti = calloc(1, size);
    assert_non_null(ctx->tcti);

    memset(&mock, 0, sizeof(mock));
    r = iesys_initialize_crypto_backend(&mock.crypto, NULL);
    if (r != TSS2_RC_SUCCESS) {
        free(ctx->tcti);
        free(ctx);
        return (int)r;
    }
    mock.session_key.size = SESSION_KEY_SIZE;
    memset(&mock.session_key.buffer[0], 0x5a, SESSION_KEY_SIZE);
    mock.nonce_tpm.size = SESSION_KEY_SIZE;
    memset(&mock.nonce_tpm.buffer[0], 0xa6, SESSION_KEY_SIZE);

    r = tcti_mock_initialize(ctx->tcti, &size);
    if (r != TSS2_RC_SUCCESS) {
        free(ctx->tcti);
        free(ctx);
        return (int)r;
    }

    r = Esys_Initialize(&ctx->ectx, ctx->tcti, NULL);
    if (r != TSS2_RC_SUCCESS) {
        free(ctx->tcti);
        free(ctx);
        return (int)r;
    }

    *state = ctx;
    return 0;
}

static int
teardown(void **state) {
    test_ctx_t *ctx = (test_ctx_t *)*state;

    Esys_Finalize(&ctx->ectx);
    free(ctx->tcti);
    free(ctx);
    return 0;
}

/* Register an NV index with the given auth value. */
static RSRC_NODE_T *
add_nv_index(ESYS_CONTEXT *ectx, ESYS_TR tr, UINT16 auth_size) {
    RSRC_NODE_T *node = NULL;
    size_t       offset = 0;

    assert_int_equal(esys_CreateResourceObject(ectx, tr, &node), TSS2_RC_SUCCESS);
    node->rsrc.rsrcType = IESYSC_NV_RSRC;
    node->rsrc.handle = NV_HANDLE;
    assert_int_equal(Tss2_MU_TPM2_HANDLE_Marshal(NV_HANDLE, &node->rsrc.name.name[0],
                                                 sizeof(node->rsrc.name.name), &offset),
                     TSS2_RC_SUCCESS);
    node->rsrc.name.size = offset;
    node->auth.size = auth_size;
    memset(&node->auth.buffer[0], 0x33, auth_size);
    return node;
}

/* Register an HMAC session sharing the session key with the mock TPM, bound
 * to the NV index when one is passed. */
static void
add_hmac_session(ESYS_CONTEXT *ectx, ESYS_TR tr, const RSRC_NODE_T *nv) {
    RSRC_NODE_T   *node = NULL;
    IESYS_SESSION *session;

    assert_int_equal(esys_CreateResourceObject(ectx, tr, &node), TSS2_RC_SUCCESS);
    node->rsrc.rsrcType = IESYSC_SESSION_RSRC;
    node->rsrc.handle = SESSION_HANDLE;

    session = &node->rsrc.misc.rsrc_session;
    session->authHash = TPM2_ALG_SHA256;
    session->sessionType = TPM2_SE_HMAC;
    session->sessionAttributes = TPMA_SESSION_CONTINUESESSION;
    session->type_policy_session = NO_POLICY_AUTH;
    session->sessionKey = mock.session_key;
    session->nonceCaller.size = SESSION_KEY_SIZE;
    session->nonceTPM = mock.nonce_tpm;
    session->sizeSessionValue = SESSION_KEY_SIZE;
    memcpy(&session->sessionValue[0], &session->sessionKey.buffer[0], SESSION_KEY_SIZE);
    session->sizeHmacValue = SESSION_KEY_SIZE;

    if (nv != NULL) {
        iesys_compute_bound_entity(&nv->rsrc.name, &nv->auth, &session->bound_entity);
    }
}

static TSS2_RC
undefine(ESYS_CONTEXT *ectx, ESYS_TR session) {
    return Esys_NV_UndefineSpaceSpecial(ectx, DUMMY_TR_HANDLE_NV_INDEX, ESYS_TR_RH_PLATFORM,
                                        session, ESYS_TR_PASSWORD, ESYS_TR_NONE);
}

/* Session bound to the NV index, auth value shorter than the session key: the
 * response HMAC key is the session key alone, not a truncated session key. */
static void
test_bound_session_shorter_auth(void **state) {
    test_ctx_t  *ctx = (test_ctx_t *)*state;
    RSRC_NODE_T *nv = add_nv_index(ctx->ectx, DUMMY_TR_HANDLE_NV_INDEX, 20);

    add_hmac_session(ctx->ectx, DUMMY_TR_HANDLE_HMAC_SESSION, nv);
    assert_int_equal(undefine(ctx->ectx, DUMMY_TR_HANDLE_HMAC_SESSION), TSS2_RC_SUCCESS);
}

/* Session bound to the NV index, auth value longer than the session key: the
 * size of the HMAC key must not underflow. */
static void
test_bound_session_longer_auth(void **state) {
    test_ctx_t  *ctx = (test_ctx_t *)*state;
    RSRC_NODE_T *nv = add_nv_index(ctx->ectx, DUMMY_TR_HANDLE_NV_INDEX,
                                   sizeof(((TPM2B_AUTH *)0)->buffer) /* 64 */);

    add_hmac_session(ctx->ectx, DUMMY_TR_HANDLE_HMAC_SESSION, nv);
    assert_int_equal(undefine(ctx->ectx, DUMMY_TR_HANDLE_HMAC_SESSION), TSS2_RC_SUCCESS);
}

/* Unbound session with the auth value appended to the session key: the auth
 * value is dropped for the response HMAC, which must still verify. */
static void
test_unbound_session(void **state) {
    test_ctx_t *ctx = (test_ctx_t *)*state;

    add_nv_index(ctx->ectx, DUMMY_TR_HANDLE_NV_INDEX, 20);
    add_hmac_session(ctx->ectx, DUMMY_TR_HANDLE_HMAC_SESSION, NULL);
    assert_int_equal(undefine(ctx->ectx, DUMMY_TR_HANDLE_HMAC_SESSION), TSS2_RC_SUCCESS);
}

/* Password sessions have no resource object and no response HMAC. */
static void
test_password_sessions(void **state) {
    test_ctx_t *ctx = (test_ctx_t *)*state;

    add_nv_index(ctx->ectx, DUMMY_TR_HANDLE_NV_INDEX, 0);
    assert_int_equal(undefine(ctx->ectx, ESYS_TR_PASSWORD), TSS2_RC_SUCCESS);
}

int
main(int argc, char *argv[]) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_bound_session_shorter_auth, setup, teardown),
        cmocka_unit_test_setup_teardown(test_bound_session_longer_auth, setup, teardown),
        cmocka_unit_test_setup_teardown(test_unbound_session, setup, teardown),
        cmocka_unit_test_setup_teardown(test_password_sessions, setup, teardown),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
