/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026, Manohar Paturi
 * All rights reserved.
 */

#ifdef HAVE_CONFIG_H
#include "config.h" // IWYU pragma: keep
#endif

#include <inttypes.h> // for PRIu32, uint8_t, uint16_t, uint32_t
#include <stdlib.h>   // for NULL, calloc, free
#include <string.h>   // for memcpy, memset

#include "../helper/cmocka_all.h" // for assert_int_equal, assert_non_null, assert_nu...
#include "esys_int.h"             // for RSRC_NODE_T, ESYS_CONTEXT
#include "esys_mu.h"              // for iesys_MU_IESYS_RESOURCE_Unmarshal
#include "esys_types.h"           // for IESYS_SESSION, IESYSC_SESSION_RSRC, NO_DECRYP...
#include "tss2-esys/esys_iutil.h" // for esys_CreateResourceObject
#include "tss2_common.h"          // for TSS2_RC, TSS2_RC_SUCCESS, TSS2_ESYS_RC_BAD_VALUE
#include "tss2_esys.h"            // for Esys_Create_Async, Esys_Finalize, Esys_Initializ...
#include "tss2_mu.h"              // for Tss2_MU_TPM2B_DATA_Marshal, Tss2_MU_TPM2B_DIGES...
#include "tss2_tcti.h"            // for TSS2_TCTI_CONTEXT, TSS2_TCTI_TRANSMIT, TSS2_TCTI...
#include "tss2_tpm2_types.h"      // for TPM2B_DATA, TPM2B_DIGEST, TPM2B_ENCRYPTED_SECR...

#define LOGMODULE tests
#include "esys-dummy-defs.h" // for DUMMY_IN_PUBLIC_DATA, DUMMY_TR_HANDLE_HMAC_SESSION
#include "util/aux_util.h"   // for UNUSED
#include "util/log.h"        // for LOG_ERROR

/*
 * A serialized ESYS_TR is produced by Esys_TR_Serialize and consumed by
 * Esys_TR_Deserialize. For a session it carries the symmetric definition that
 * later sizes the stack buffer used for the parameter encryption key in
 * iesys_encrypt_param and iesys_decrypt_param. The buffer is sized for
 * TPM2_MAX_SYM_KEY_BYTES plus one block, so a key size above the TPM maximum
 * would make KDFa write past it. These tests feed such a session through the
 * public API and make sure it is rejected before any key is derived.
 */

#define TCTI_SILENT_MAGIC   0x53494c454e540000ULL /* 'SILENT\0' */
#define TCTI_SILENT_VERSION 0x1

#define SESSION_KEY_SIZE    32
#define SESSION_HANDLE      TPM2_HMAC_SESSION_FIRST
/* Key sizes above the TPM maximum of 256 bits would overflow the parameter key
 * buffer, 256 bits is the largest valid AES key size. */
#define OVERSIZED_KEY_BITS 0xffff
#define VALID_KEY_BITS     256

typedef TSS2_TCTI_CONTEXT_COMMON_V1 TSS2_TCTI_CONTEXT_SILENT;

typedef struct {
    ESYS_CONTEXT      *ectx;
    TSS2_TCTI_CONTEXT *tcti;
} test_ctx_t;

static TSS2_RC
tcti_silent_transmit(TSS2_TCTI_CONTEXT *tctiContext, size_t size, const uint8_t *buffer) {
    UNUSED(tctiContext);
    UNUSED(size);
    UNUSED(buffer);
    /* Every command is accepted; no test here reads a response. */
    return TSS2_RC_SUCCESS;
}

static TSS2_RC
tcti_silent_receive(TSS2_TCTI_CONTEXT *tctiContext,
                    size_t            *response_size,
                    uint8_t           *response_buffer,
                    int32_t            timeout) {
    UNUSED(tctiContext);
    UNUSED(response_size);
    UNUSED(response_buffer);
    UNUSED(timeout);
    return TSS2_TCTI_RC_TRY_AGAIN;
}

static void
tcti_silent_finalize(TSS2_TCTI_CONTEXT *tctiContext) {
    UNUSED(tctiContext);
}

static TSS2_RC
tcti_silent_initialize(TSS2_TCTI_CONTEXT *tctiContext, size_t *contextSize) {
    if (tctiContext == NULL && contextSize == NULL) {
        return TSS2_TCTI_RC_BAD_VALUE;
    } else if (tctiContext == NULL) {
        *contextSize = sizeof(TSS2_TCTI_CONTEXT_SILENT);
        return TSS2_RC_SUCCESS;
    }

    memset(tctiContext, 0, sizeof(TSS2_TCTI_CONTEXT_SILENT));
    TSS2_TCTI_MAGIC(tctiContext) = TCTI_SILENT_MAGIC;
    TSS2_TCTI_VERSION(tctiContext) = TCTI_SILENT_VERSION;
    TSS2_TCTI_TRANSMIT(tctiContext) = tcti_silent_transmit;
    TSS2_TCTI_RECEIVE(tctiContext) = tcti_silent_receive;
    TSS2_TCTI_FINALIZE(tctiContext) = tcti_silent_finalize;
    TSS2_TCTI_CANCEL(tctiContext) = NULL;
    TSS2_TCTI_GET_POLL_HANDLES(tctiContext) = NULL;
    TSS2_TCTI_SET_LOCALITY(tctiContext) = NULL;
    return TSS2_RC_SUCCESS;
}

static int
setup(void **state) {
    test_ctx_t *ctx = calloc(1, sizeof(*ctx));
    TSS2_RC     r;
    size_t      size = sizeof(TSS2_TCTI_CONTEXT_SILENT);

    assert_non_null(ctx);
    ctx->tcti = calloc(1, size);
    assert_non_null(ctx->tcti);

    r = tcti_silent_initialize(ctx->tcti, &size);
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

/* Fill a session the way Esys_StartAuthSession would, with a caller-chosen
 * symmetric key size and the decrypt attribute set so that the session is
 * picked up by iesys_encrypt_param. */
static void
init_session(IESYS_SESSION *session, UINT16 key_bits) {
    memset(session, 0, sizeof(*session));
    session->symmetric.algorithm = TPM2_ALG_AES;
    session->symmetric.keyBits.aes = key_bits;
    session->symmetric.mode.aes = TPM2_ALG_CFB;
    session->authHash = TPM2_ALG_SHA256;
    session->sessionType = TPM2_SE_HMAC;
    session->sessionAttributes = TPMA_SESSION_CONTINUESESSION | TPMA_SESSION_DECRYPT;
    session->type_policy_session = NO_POLICY_AUTH;
    session->sessionKey.size = SESSION_KEY_SIZE;
    memset(&session->sessionKey.buffer[0], 0x5a, SESSION_KEY_SIZE);
    session->nonceCaller.size = SESSION_KEY_SIZE;
    session->nonceTPM.size = SESSION_KEY_SIZE;
    session->sizeSessionValue = SESSION_KEY_SIZE;
    memcpy(&session->sessionValue[0], &session->sessionKey.buffer[0], SESSION_KEY_SIZE);
    session->sizeHmacValue = SESSION_KEY_SIZE;
}

/* Serialize a session resource with the public marshalling functions in the
 * same field order as iesys_MU_IESYS_RESOURCE_Marshal, so the result is a
 * valid input for Esys_TR_Deserialize. */
static TSS2_RC
marshal_session_resource(const IESYS_SESSION *session,
                         TPM2_HANDLE          handle,
                         uint8_t             *buffer,
                         size_t               buffer_size,
                         size_t              *blob_size) {
    TSS2_RC    rc;
    size_t     offset = 0;
    size_t     name_offset = 0;
    TPM2B_NAME name = { 0 };

    rc = Tss2_MU_TPM2_HANDLE_Marshal(handle, buffer, buffer_size, &offset);
    return_if_error(rc, "handle");

    /* The name of a session is the marshalled handle. */
    rc = Tss2_MU_TPM2_HANDLE_Marshal(handle, &name.name[0], sizeof(name.name), &name_offset);
    return_if_error(rc, "name");
    name.size = name_offset;
    rc = Tss2_MU_TPM2B_NAME_Marshal(&name, buffer, buffer_size, &offset);
    return_if_error(rc, "name");

    rc = Tss2_MU_UINT32_Marshal(IESYSC_SESSION_RSRC, buffer, buffer_size, &offset);
    return_if_error(rc, "rsrcType");

    rc = Tss2_MU_TPM2B_NAME_Marshal(&session->bound_entity, buffer, buffer_size, &offset);
    return_if_error(rc, "bound_entity");
    rc = Tss2_MU_TPM2B_ENCRYPTED_SECRET_Marshal(&session->encryptedSalt, buffer, buffer_size,
                                                &offset);
    return_if_error(rc, "encryptedSalt");
    rc = Tss2_MU_TPM2B_DATA_Marshal(&session->salt, buffer, buffer_size, &offset);
    return_if_error(rc, "salt");
    rc = Tss2_MU_TPMT_SYM_DEF_Marshal(&session->symmetric, buffer, buffer_size, &offset);
    return_if_error(rc, "symmetric");
    rc = Tss2_MU_TPMI_ALG_HASH_Marshal(session->authHash, buffer, buffer_size, &offset);
    return_if_error(rc, "authHash");
    rc = Tss2_MU_TPM2B_DIGEST_Marshal(&session->sessionKey, buffer, buffer_size, &offset);
    return_if_error(rc, "sessionKey");
    rc = Tss2_MU_TPM2_SE_Marshal(session->sessionType, buffer, buffer_size, &offset);
    return_if_error(rc, "sessionType");
    rc = Tss2_MU_TPMA_SESSION_Marshal(session->sessionAttributes, buffer, buffer_size, &offset);
    return_if_error(rc, "sessionAttributes");
    rc = Tss2_MU_TPM2B_NONCE_Marshal(&session->nonceCaller, buffer, buffer_size, &offset);
    return_if_error(rc, "nonceCaller");
    rc = Tss2_MU_TPM2B_NONCE_Marshal(&session->nonceTPM, buffer, buffer_size, &offset);
    return_if_error(rc, "nonceTPM");
    rc = Tss2_MU_UINT32_Marshal(session->encrypt, buffer, buffer_size, &offset);
    return_if_error(rc, "encrypt");
    rc = Tss2_MU_UINT32_Marshal(session->decrypt, buffer, buffer_size, &offset);
    return_if_error(rc, "decrypt");
    rc = Tss2_MU_UINT32_Marshal(session->type_policy_session, buffer, buffer_size, &offset);
    return_if_error(rc, "type_policy_session");
    rc = Tss2_MU_UINT16_Marshal(session->sizeSessionValue, buffer, buffer_size, &offset);
    return_if_error(rc, "sizeSessionValue");

    if (buffer_size - offset < session->sizeSessionValue) {
        return TSS2_ESYS_RC_BAD_SIZE;
    }
    memcpy(&buffer[offset], &session->sessionValue[0], session->sizeSessionValue);
    offset += session->sizeSessionValue;

    rc = Tss2_MU_UINT16_Marshal(session->sizeHmacValue, buffer, buffer_size, &offset);
    return_if_error(rc, "sizeHmacValue");

    *blob_size = offset;
    return TSS2_RC_SUCCESS;
}

/* Issue TPM2_Create with the session as the first authorization session. The
 * command has a decrypt parameter, so iesys_encrypt_param derives the
 * parameter key from the session's symmetric definition before transmit. */
static TSS2_RC
create_with_session(ESYS_CONTEXT *ectx, ESYS_TR session) {
    TPM2B_SENSITIVE_CREATE inSensitive = { 0 };
    TPM2B_PUBLIC           inPublic = DUMMY_IN_PUBLIC_DATA;
    TPM2B_DATA             outsideInfo = { 0 };
    TPML_PCR_SELECTION     creationPCR = { 0 };

    return Esys_Create_Async(ectx, ESYS_TR_RH_OWNER, session, ESYS_TR_NONE, ESYS_TR_NONE,
                             &inSensitive, &inPublic, &outsideInfo, &creationPCR);
}

/* A serialized session with a key size above the TPM maximum must be rejected
 * and must not leave a half-initialized resource in the context. */
static void
test_deserialize_rejects_oversized_key_bits(void **state) {
    test_ctx_t   *ctx = (test_ctx_t *)*state;
    IESYS_SESSION session;
    uint8_t       blob[512];
    size_t        blob_size = 0;
    ESYS_TR       esys_handle = ESYS_TR_NONE;
    TSS2_RC       r;

    init_session(&session, OVERSIZED_KEY_BITS);

    r = marshal_session_resource(&session, SESSION_HANDLE, blob, sizeof(blob), &blob_size);
    assert_int_equal(r, TSS2_RC_SUCCESS);

    r = Esys_TR_Deserialize(ctx->ectx, blob, blob_size, &esys_handle);
    assert_int_equal(r, TSS2_ESYS_RC_BAD_VALUE);
    assert_int_equal(esys_handle, ESYS_TR_NONE);
    assert_null(ctx->ectx->rsrc_list);
}

/* A session with a valid AES-256 definition deserializes and parameter
 * encryption works with it. */
static void
test_deserialize_accepts_valid_key_bits(void **state) {
    test_ctx_t   *ctx = (test_ctx_t *)*state;
    IESYS_SESSION session;
    uint8_t       blob[512];
    size_t        blob_size = 0;
    ESYS_TR       esys_handle = ESYS_TR_NONE;
    TSS2_RC       r;

    init_session(&session, VALID_KEY_BITS);

    r = marshal_session_resource(&session, SESSION_HANDLE, blob, sizeof(blob), &blob_size);
    assert_int_equal(r, TSS2_RC_SUCCESS);

    r = Esys_TR_Deserialize(ctx->ectx, blob, blob_size, &esys_handle);
    assert_int_equal(r, TSS2_RC_SUCCESS);
    assert_int_not_equal(esys_handle, ESYS_TR_NONE);
    assert_non_null(ctx->ectx->rsrc_list);

    r = create_with_session(ctx->ectx, esys_handle);
    assert_int_equal(r, TSS2_RC_SUCCESS);
}

/* The size probe pass of the unmarshaller (dst == NULL) rejects the oversized
 * key size as well, so a malformed blob never gets a size to allocate for. */
static void
test_size_probe_rejects_oversized_key_bits(void **state) {
    test_ctx_t   *ctx = (test_ctx_t *)*state;
    IESYS_SESSION session;
    uint8_t       blob[512];
    size_t        blob_size = 0;
    size_t        offset = 0;
    TSS2_RC       r;

    UNUSED(ctx);
    init_session(&session, OVERSIZED_KEY_BITS);
    r = marshal_session_resource(&session, SESSION_HANDLE, blob, sizeof(blob), &blob_size);
    assert_int_equal(r, TSS2_RC_SUCCESS);
    r = iesys_MU_IESYS_RESOURCE_Unmarshal(blob, blob_size, &offset, NULL);
    assert_int_equal(r, TSS2_ESYS_RC_BAD_VALUE);

    /* A valid session passes the size probe. */
    init_session(&session, VALID_KEY_BITS);
    r = marshal_session_resource(&session, SESSION_HANDLE, blob, sizeof(blob), &blob_size);
    assert_int_equal(r, TSS2_RC_SUCCESS);
    offset = 0;
    r = iesys_MU_IESYS_RESOURCE_Unmarshal(blob, blob_size, &offset, NULL);
    assert_int_equal(r, TSS2_RC_SUCCESS);
}

/* Whatever put a session with an oversized key size into the context, the
 * parameter encryption must refuse to derive a key for it. */
static void
test_encrypt_param_rejects_oversized_key_bits(void **state) {
    test_ctx_t  *ctx = (test_ctx_t *)*state;
    RSRC_NODE_T *node = NULL;
    TSS2_RC      r;

    r = esys_CreateResourceObject(ctx->ectx, DUMMY_TR_HANDLE_HMAC_SESSION, &node);
    assert_int_equal(r, TSS2_RC_SUCCESS);
    assert_non_null(node);

    node->rsrc.rsrcType = IESYSC_SESSION_RSRC;
    node->rsrc.handle = SESSION_HANDLE;
    init_session(&node->rsrc.misc.rsrc_session, OVERSIZED_KEY_BITS);

    r = create_with_session(ctx->ectx, DUMMY_TR_HANDLE_HMAC_SESSION);
    assert_int_equal(r, TSS2_ESYS_RC_BAD_VALUE);
}

int
main(int argc, char *argv[]) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_deserialize_rejects_oversized_key_bits, setup,
                                        teardown),
        cmocka_unit_test_setup_teardown(test_deserialize_accepts_valid_key_bits, setup, teardown),
        cmocka_unit_test_setup_teardown(test_encrypt_param_rejects_oversized_key_bits, setup,
                                        teardown),
        cmocka_unit_test_setup_teardown(test_size_probe_rejects_oversized_key_bits, setup,
                                        teardown),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
