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
#include <string.h>   // for memcmp, memcpy, memset

#include "../helper/cmocka_all.h" // for assert_int_equal, assert_memory_equal, assert_non...
#include "esys_crypto.h"          // for ESYS_CRYPTO_CALLBACKS, iesys_crypto_authHmac, ...
#include "esys_int.h"             // for RSRC_NODE_T, ESYS_CONTEXT
#include "esys_types.h"           // for IESYS_SESSION, IESYSC_SESSION_RSRC, NO_POLICY_AUTH
#include "tss2-esys/esys_iutil.h" // for esys_CreateResourceObject
#include "tss2_common.h"          // for TSS2_RC, TSS2_RC_SUCCESS
#include "tss2_esys.h"            // for Esys_Create, Esys_Finalize, Esys_Initialize, ESYS_T...
#include "tss2_mu.h"              // for Tss2_MU_TPM2B_AUTH_Marshal, Tss2_MU_TPM2B_NONCE...
#include "tss2_tcti.h"            // for TSS2_TCTI_CONTEXT, TSS2_TCTI_TRANSMIT, TSS2_TCTI...
#include "tss2_tpm2_types.h"      // for TPM2B_AUTH, TPM2B_CREATION_DATA, TPM2B_DIGEST, ...

#define LOGMODULE tests
#include "esys-dummy-defs.h" // for DUMMY_IN_PUBLIC_DATA, DUMMY_TR_HANDLE_HMAC_SESSION
#include "util/aux_util.h"   // for UNUSED
#include "util/log.h"        // for LOG_ERROR

/*
 * Parameter encryption in both directions, driven through the public API
 * against a mock TPM. The command parameter is obfuscated by ESYS before the
 * transmit, the mock TPM returns TPM2_Create with an obfuscated outPrivate
 * and a response HMAC over the wire image, and ESYS has to verify the HMAC
 * first and decrypt the parameter afterwards. Both paths derive a key from
 * the session value and hold the plaintext on the stack for a moment, this
 * test makes sure the refactored paths still produce the right result.
 */

#define TCTI_MOCK_MAGIC      0x4d4f434b50540000ULL /* 'MOCKPT\0' */
#define TCTI_MOCK_VERSION    0x1

#define TPM2_CMD_HEADER_SIZE 10 /* tag, size and command code */
#define SESSION_KEY_SIZE     32
#define SESSION_HANDLE       TPM2_HMAC_SESSION_FIRST
#define PRIVATE_SIZE         40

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
    uint8_t response[1024];
    size_t  response_size;
} TSS2_TCTI_CONTEXT_MOCK;

/* Secret state shared between the test, ESYS and the mock TPM. */
static struct {
    ESYS_CRYPTO_CALLBACKS crypto;
    TPM2B_DIGEST          session_key;
    TPM2B_NONCE           nonce_tpm;
    TPM2B_NONCE           nonce_caller; /* caller nonce taken from the command */
    uint8_t               private_plaintext[PRIVATE_SIZE];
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

static TSS2_RC
tcti_mock_transmit(TSS2_TCTI_CONTEXT *tctiContext, size_t size, const uint8_t *cmd) {
    TSS2_TCTI_CONTEXT_MOCK *tcti = tcti_mock_cast(tctiContext);
    size_t                  offset = TPM2_CMD_HEADER_SIZE + sizeof(TPM2_HANDLE); /* one handle */
    size_t                  auth_end;
    UINT16                  nonce_size;

    /* TPM2_Create carries one handle, followed by the authorization area whose
       first session starts with the handle, the caller nonce and so on. */
    if (be16(&cmd[0]) != TPM2_ST_SESSIONS || offset + sizeof(UINT32) > size) {
        LOG_ERROR("Unexpected command.");
        return TSS2_TCTI_RC_GENERAL_FAILURE;
    }
    auth_end = offset + sizeof(UINT32) + be32(&cmd[offset]);
    offset += sizeof(UINT32) + sizeof(TPM2_HANDLE);
    if (offset + sizeof(UINT16) > auth_end) {
        return TSS2_TCTI_RC_GENERAL_FAILURE;
    }
    nonce_size = be16(&cmd[offset]);
    offset += sizeof(UINT16);
    if (nonce_size > sizeof(mock.nonce_caller.buffer) || offset + nonce_size > auth_end) {
        return TSS2_TCTI_RC_GENERAL_FAILURE;
    }
    mock.nonce_caller.size = nonce_size;
    memcpy(&mock.nonce_caller.buffer[0], &cmd[offset], nonce_size);

    tcti->response_size = 0; /* built on receive */
    return TSS2_RC_SUCCESS;
}

/* Obfuscate the private area the way the TPM does for a response parameter:
 * KDFa over nonceTPM and nonceCaller, XORed into the data. */
static TSS2_RC
obfuscate_private(uint8_t *data, size_t size) {
    return iesys_xor_parameter_obfuscation(&mock.crypto, TPM2_ALG_SHA256,
                                           &mock.session_key.buffer[0], mock.session_key.size,
                                           &mock.nonce_tpm, &mock.nonce_caller, data, size);
}

static TSS2_RC
build_create_response(TSS2_TCTI_CONTEXT_MOCK *tcti) {
    TSS2_RC             r;
    size_t              out = 0, params_start, params_size, rp_hash_size, cc_offset;
    uint8_t             rp_hash[sizeof(TPMU_HA)];
    uint8_t             rc_buffer[4] = { 0 }; /* the response code counts as success */
    uint8_t             cc_buffer[4] = { 0 };
    TPM2B_PRIVATE       out_private = { .size = PRIVATE_SIZE };
    TPM2B_PUBLIC        out_public = DUMMY_IN_PUBLIC_DATA;
    TPM2B_CREATION_DATA creation_data = { 0 };
    TPM2B_DIGEST        creation_hash = { 0 };
    TPMT_TK_CREATION    creation_ticket = { .tag = TPM2_ST_CREATION, .hierarchy = TPM2_RH_NULL };
    TPM2B_AUTH          hmac;
    uint8_t             attributes = TPMA_SESSION_CONTINUESESSION | TPMA_SESSION_ENCRYPT;
    uint8_t            *resp = &tcti->response[0];
    size_t              resp_size = sizeof(tcti->response);

    memcpy(&out_private.buffer[0], &mock.private_plaintext[0], PRIVATE_SIZE);
    r = obfuscate_private(&out_private.buffer[0], out_private.size);
    return_if_error(r, "obfuscate");

    r = Tss2_MU_TPM2_ST_Marshal(TPM2_ST_SESSIONS, resp, resp_size, &out);
    return_if_error(r, "tag");
    r = Tss2_MU_UINT32_Marshal(0, resp, resp_size, &out); /* size, patched below */
    return_if_error(r, "size");
    r = Tss2_MU_UINT32_Marshal(TPM2_RC_SUCCESS, resp, resp_size, &out);
    return_if_error(r, "rc");
    r = Tss2_MU_UINT32_Marshal(0, resp, resp_size, &out); /* parameter size, patched below */
    return_if_error(r, "params size");

    params_start = out;
    r = Tss2_MU_TPM2B_PRIVATE_Marshal(&out_private, resp, resp_size, &out);
    return_if_error(r, "outPrivate");
    r = Tss2_MU_TPM2B_PUBLIC_Marshal(&out_public, resp, resp_size, &out);
    return_if_error(r, "outPublic");
    r = Tss2_MU_TPM2B_CREATION_DATA_Marshal(&creation_data, resp, resp_size, &out);
    return_if_error(r, "creationData");
    r = Tss2_MU_TPM2B_DIGEST_Marshal(&creation_hash, resp, resp_size, &out);
    return_if_error(r, "creationHash");
    r = Tss2_MU_TPMT_TK_CREATION_Marshal(&creation_ticket, resp, resp_size, &out);
    return_if_error(r, "creationTicket");
    params_size = out - params_start;
    /* The parameter size field follows the header, TPM2_Create has no
       response handles. */
    resp[10] = (uint8_t)(params_size >> 24);
    resp[11] = (uint8_t)(params_size >> 16);
    resp[12] = (uint8_t)(params_size >> 8);
    resp[13] = (uint8_t)params_size;

    /* The response HMAC covers the response as transmitted, so over the
       still obfuscated parameter area. */
    cc_offset = 0;
    r = Tss2_MU_UINT32_Marshal(TPM2_CC_Create, &cc_buffer[0], sizeof(cc_buffer), &cc_offset);
    return_if_error(r, "cc");
    rp_hash_size = sizeof(rp_hash);
    r = iesys_crypto_rpHash(&mock.crypto, TPM2_ALG_SHA256, &rc_buffer[0], &cc_buffer[0],
                            &resp[params_start], params_size, &rp_hash[0], &rp_hash_size);
    return_if_error(r, "rpHash");
    hmac.size = sizeof(hmac.buffer);
    r = iesys_crypto_authHmac(&mock.crypto, TPM2_ALG_SHA256, &mock.session_key.buffer[0],
                              mock.session_key.size, &rp_hash[0], rp_hash_size, &mock.nonce_tpm,
                              &mock.nonce_caller, NULL, NULL, attributes, &hmac);
    return_if_error(r, "authHmac");

    r = Tss2_MU_TPM2B_NONCE_Marshal(&mock.nonce_tpm, resp, resp_size, &out);
    return_if_error(r, "nonce");
    r = Tss2_MU_UINT8_Marshal(attributes, resp, resp_size, &out);
    return_if_error(r, "attributes");
    r = Tss2_MU_TPM2B_AUTH_Marshal(&hmac, resp, resp_size, &out);
    return_if_error(r, "hmac");

    resp[2] = (uint8_t)(out >> 24);
    resp[3] = (uint8_t)(out >> 16);
    resp[4] = (uint8_t)(out >> 8);
    resp[5] = (uint8_t)out;
    tcti->response_size = out;
    return TSS2_RC_SUCCESS;
}

static TSS2_RC
tcti_mock_receive(TSS2_TCTI_CONTEXT *tctiContext,
                  size_t            *response_size,
                  uint8_t           *response_buffer,
                  int32_t            timeout) {
    TSS2_TCTI_CONTEXT_MOCK *tcti = tcti_mock_cast(tctiContext);
    TSS2_RC                 r;
    UNUSED(timeout);

    if (tcti->response_size == 0) {
        r = build_create_response(tcti);
        if (r != TSS2_RC_SUCCESS) {
            return TSS2_TCTI_RC_GENERAL_FAILURE;
        }
    }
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
    for (size_t i = 0; i < PRIVATE_SIZE; i++)
        mock.private_plaintext[i] = (uint8_t)(0x10 + i);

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

/* Register an unbound HMAC session with XOR parameter encryption in both
 * directions that shares its key with the mock TPM. */
static void
add_xor_session(ESYS_CONTEXT *ectx, ESYS_TR tr) {
    RSRC_NODE_T   *node = NULL;
    IESYS_SESSION *session;

    assert_int_equal(esys_CreateResourceObject(ectx, tr, &node), TSS2_RC_SUCCESS);
    node->rsrc.rsrcType = IESYSC_SESSION_RSRC;
    node->rsrc.handle = SESSION_HANDLE;

    session = &node->rsrc.misc.rsrc_session;
    session->symmetric.algorithm = TPM2_ALG_XOR;
    session->symmetric.keyBits.exclusiveOr = TPM2_ALG_SHA256;
    session->authHash = TPM2_ALG_SHA256;
    session->sessionType = TPM2_SE_HMAC;
    session->sessionAttributes
        = TPMA_SESSION_CONTINUESESSION | TPMA_SESSION_DECRYPT | TPMA_SESSION_ENCRYPT;
    session->type_policy_session = NO_POLICY_AUTH;
    session->sessionKey = mock.session_key;
    session->nonceCaller.size = SESSION_KEY_SIZE;
    session->nonceTPM = mock.nonce_tpm;
    session->sizeSessionValue = SESSION_KEY_SIZE;
    memcpy(&session->sessionValue[0], &session->sessionKey.buffer[0], SESSION_KEY_SIZE);
    session->sizeHmacValue = SESSION_KEY_SIZE;
}

static void
test_create_with_encrypted_parameters(void **state) {
    test_ctx_t            *ctx = (test_ctx_t *)*state;
    TPM2B_SENSITIVE_CREATE inSensitive = { 0 };
    TPM2B_PUBLIC           inPublic = DUMMY_IN_PUBLIC_DATA;
    TPM2B_DATA             outsideInfo = { 0 };
    TPML_PCR_SELECTION     creationPCR = { 0 };
    TPM2B_PRIVATE         *outPrivate = NULL;
    TPM2B_PUBLIC          *outPublic = NULL;
    TPM2B_CREATION_DATA   *creationData = NULL;
    TPM2B_DIGEST          *creationHash = NULL;
    TPMT_TK_CREATION      *creationTicket = NULL;
    TSS2_RC                r;

    add_xor_session(ctx->ectx, DUMMY_TR_HANDLE_HMAC_SESSION);

    r = Esys_Create(ctx->ectx, ESYS_TR_RH_OWNER, DUMMY_TR_HANDLE_HMAC_SESSION, ESYS_TR_NONE,
                    ESYS_TR_NONE, &inSensitive, &inPublic, &outsideInfo, &creationPCR, &outPrivate,
                    &outPublic, &creationData, &creationHash, &creationTicket);
    assert_int_equal(r, TSS2_RC_SUCCESS);

    /* The response HMAC was verified over the obfuscated parameter and the
       parameter was decrypted afterwards. */
    assert_non_null(outPrivate);
    assert_int_equal(outPrivate->size, PRIVATE_SIZE);
    assert_memory_equal(&outPrivate->buffer[0], &mock.private_plaintext[0], PRIVATE_SIZE);
    assert_non_null(outPublic);
    assert_int_equal(outPublic->publicArea.type, TPM2_ALG_ECC);

    free(outPrivate);
    free(outPublic);
    free(creationData);
    free(creationHash);
    free(creationTicket);
}

int
main(int argc, char *argv[]) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_create_with_encrypted_parameters, setup, teardown),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
