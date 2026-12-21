/* SPDX-License-Identifier: BSD-2-Clause */
/*******************************************************************************
 * Copyright 2017-2018, Fraunhofer SIT sponsored by Infineon Technologies AG
 * All rights reserved.
 *******************************************************************************/

#include "fapi_int.h"
#include "util/aux_util.h"
#ifdef HAVE_CONFIG_H
#include "config.h" // IWYU pragma: keep
#endif

#include <json.h> // for json_object_object_add, json_object_put
#include <openssl/evp.h>
#include <stdint.h> // for uint8_t
#include <stdio.h>  // for NULL, size_t, sprintf
#include <stdlib.h> // for EXIT_FAILURE, EXIT_SUCCESS
#include <string.h> // for strlen, strncmp

#include "ifapi_macros.h"    // for goto_if_null2
#include "test-fapi.h"       // for ASSERT, FAPI_PROFILE, cmp_strtokens
#include "tss2_common.h"     // for BYTE, TSS2_FAPI_RC_MEMORY, TSS2_FAPI_RC...
#include "tss2_fapi.h"       // for Fapi_Delete, Fapi_GetDescription, Fapi_...
#include "tss2_tpm2_types.h" // for TPM2B_DIGEST

#define LOGMODULE test
#include "util/log.h" // for SAFE_FREE, goto_if_error, LOG_INFO, ret...

#define PASSWORD      "abc"
#define SIGN_TEMPLATE "sign,noDa"

json_object *
get_json_hex_string(const uint8_t *buffer, size_t size) {

    char hex_string[size * 2 + 1];

    for (size_t i = 0, off = 0; i < size; i++, off += 2) {
        sprintf(&hex_string[off], "%02x", buffer[i]);
    }
    hex_string[(size) * 2] = '\0';
    json_object *jso = json_object_new_string(hex_string);
    return jso;
}

static TSS2_RC
auth_callback(char const *objectPath, char const *description, const char **auth, void *userData) {
    UNUSED(description);
    UNUSED(userData);

    if (!objectPath) {
        return_error(TSS2_FAPI_RC_BAD_VALUE, "No path.");
    }

    *auth = PASSWORD;
    return TSS2_RC_SUCCESS;
}

/* Map the digest size in bytes to an OpenSSL hash algorithm.
 * Returns NULL for unsupported sizes. */
static const EVP_MD *
md_from_digest_size(size_t digest_size) {
    switch (digest_size) {
    case TPM2_SHA1_DIGEST_SIZE:
        return EVP_sha1(); /* 20 */
    case TPM2_SHA256_DIGEST_SIZE:
        return EVP_sha256(); /* 32 */
    case TPM2_SHA384_DIGEST_SIZE:
        return EVP_sha384(); /* 48 */
    case TPM2_SHA512_DIGEST_SIZE:
        return EVP_sha512(); /* 64 */
    default:
        return NULL;
    }
}

/* Computes the digest of data[0..len) and stores it in *out.
 * digest_size selects the algorithm (20, 32, 48 or 64 bytes).
 * On success out->size == digest_size, on error out->size == 0.
 * Returns 0 on success, -1 on error. */
static TSS2_RC
compute_digest(const uint8_t *data, size_t len, size_t digest_size, TPM2B_DIGEST *out) {
    const EVP_MD *md;
    unsigned int  written = 0;

    if (!out) {
        return -1;
    }
    out->size = 0;

    if (!data && len > 0) {
        return TSS2_FAPI_RC_BAD_VALUE;
    }
    md = md_from_digest_size(digest_size);
    if (!md) {
        return TSS2_FAPI_RC_GENERAL_FAILURE;
    }
    if (digest_size > sizeof(out->buffer)) {
        return TSS2_FAPI_RC_BAD_VALUE;
    }
    /* Make sure the table agrees with what OpenSSL really produces. */
    if ((size_t)EVP_MD_size(md) != digest_size) {
        return TSS2_FAPI_RC_GENERAL_FAILURE;
    }
    if (EVP_Digest(data, len, out->buffer, &written, md, NULL) != 1 || written != digest_size) {
        return TSS2_FAPI_RC_GENERAL_FAILURE;
    }
    out->size = (UINT16)digest_size;
    return 0;
}

/** Test the FAPI functions for TpmBlobs and certificates.
 *
 * Tested FAPI commands:
 *  - Fapi_Provision()
 *  - Fapi_SetAuthCB()
 *  - Fapi_CreateKey()
 *  - Fapi_GetTpmBlobs()
 *  - Fapi_Sign()
 *  - Fapi_VerifySignature()
 *  - Fapi_SetCertificate()
 *  - Fapi_List()
 *  - Fapi_ChangeAuth()
 *  - Fapi_Delete()
 *
 * @param[in,out] context The FAPI_CONTEXT.
 * @retval EXIT_FAILURE
 * @retval EXIT_SUCCESS
 */
int
test_fapi_key_create_sign(FAPI_CONTEXT *context) {
    TSS2_RC r;
    char   *sigscheme = NULL;

    const char *cert = "-----BEGIN CERTIFICATE-----\n"
                       "MIIDBjCCAe4CCQDcvXBOEVM0UTANBgkqhkiG9w0BAQsFADBFMQswCQYDVQQGEwJE\n"
                       "RTETMBEGA1UECAwKU29tZS1TdGF0ZTEhMB8GA1UECgwYSW50ZXJuZXQgV2lkZ2l0\n"
                       "cyBQdHkgTHRkMB4XDTE5MDIyODEwNDkyM1oXDTM1MDgyNzEwNDkyM1owRTELMAkG\n"
                       "A1UEBhMCREUxEzARBgNVBAgMClNvbWUtU3RhdGUxITAfBgNVBAoMGEludGVybmV0\n"
                       "IFdpZGdpdHMgUHR5IEx0ZDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEB\n"
                       "AKBi+iKwkgM55iCMwXrLCJlu7TzlMu/LlkyGrm99ip2B5+/Cl6a62d8pKelg6zkH\n"
                       "jI7+AAPteJiW4O+2qVWF8hJ5BXTjGtYbM0iZ6enCb8eyC54C7xVMc21ZIv3ob4Et\n"
                       "50ZOuzY2pfpzE3vIaXt1CkHlfyI/hdK+mM/dVvuCz5p3AIlHrEWS3rSNgWbCsB2E\n"
                       "TM55qSGKaLmtTbUvEKRF0TJrFLntfXkv10QD5pgn52+QV9k59OogqZOsDvkXzKPX\n"
                       "rXF+XC0gLiGBEGAr1dv9F03xMOtO77bQTdGOeC61Tip6Nb0V3ebMckZXwdFi+Nhe\n"
                       "FRuU33CaObtV6u5PZvSue/MCAwEAATANBgkqhkiG9w0BAQsFAAOCAQEAcamUPe8I\n"
                       "nMOHcv9x5lVN1joihVRmKc0QqNLFc6XpJY8+U5rGkZvOcDe9Da8L97wDNXpKmU/q\n"
                       "pprj3rT8l3v0Z5xs8Vdr8lxS6T5NhqQV0UCsn1x14gZJcE48y9/LazYi6Zcar+BX\n"
                       "Am4vewAV3HmQ8X2EctsRhXe4wlAq4slIfEWaaofa8ai7BzO9KwpMLsGPWoNetkB9\n"
                       "19+SFt0lFFOj/6vDw5pCpSd1nQlo1ug69mJYSX/wcGkV4t4LfGhV8jRPDsGs6I5n\n"
                       "ETHSN5KV1XCPYJmRCjFY7sIt1x4zN7JJRO9DVw+YheIlduVfkBiF+GlQgLlFTjrJ\n"
                       "VrpSGMIFSu301A==\n"
                       "-----END CERTIFICATE-----\n";

    uint8_t     *signature = NULL;
    char        *publicKey = NULL;
    char        *certificate = NULL;
    uint8_t     *publicblob = NULL;
    uint8_t     *privateblob = NULL;
    char        *policy = NULL;
    char        *path_list = NULL;
    size_t       publicsize;
    size_t       privatesize;
    json_object *jso = NULL;
    char        *description = NULL;
    size_t       digest_size = 0;

    if (strncmp("P_ECC", fapi_profile, 5) != 0)
        sigscheme = "RSA_PSS";

    if ((strncmp("P_ECC384", fapi_profile, 8) == 0)
        || (strncmp("P_RSA3072", fapi_profile, 9) == 0)) {
        digest_size = 48;
    } else {
        digest_size = 32;
    }

    /* We need to reset the passwords again, in order to not brick physical TPMs */
    r = Fapi_Provision(context, NULL, PASSWORD, NULL);
    goto_if_error(r, "Error Fapi_Provision", error);

    r = Fapi_SetAuthCB(context, auth_callback, NULL);
    goto_if_error(r, "Error SetPolicyAuthCallback", error);

#ifdef PERSISTENT
    r = Fapi_CreateKey(context, "HS/SRK/mySignKey", SIGN_TEMPLATE ",0x81000004", "", PASSWORD);
#else
    r = Fapi_CreateKey(context, "HS/SRK/mySignKey", SIGN_TEMPLATE "", "", PASSWORD);
#endif
    goto_if_error(r, "Error Fapi_CreateKey_Async", error);

    goto_if_error(r, "Error Fapi_CreateKey_Finish", error);
    size_t signatureSize = 0;

    TPM2B_DIGEST digest
        = { .size = 32,
            .buffer = { 0x67, 0x68, 0x03, 0x3e, 0x21, 0x64, 0x68, 0x24, 0x7b, 0xd0, 0x31,
                        0xa0, 0xa2, 0xd9, 0x87, 0x6d, 0x79, 0x81, 0x8f, 0x8f, 0x31, 0xa0,
                        0xa2, 0xd9, 0x87, 0x6d, 0x79, 0x81, 0x8f, 0x8f, 0x67, 0x68 } };

    r = Fapi_GetTpmBlobs(context, "HS/SRK/mySignKey", &publicblob, &publicsize, &privateblob,
                         &privatesize, &policy);
    goto_if_error(r, "Error Fapi_GetTpmBlobs", error);
    ASSERT(publicblob != NULL);
    ASSERT(privateblob != NULL);
    ASSERT(policy != NULL);
    ASSERT(strlen(policy) == 0);

    r = Fapi_SetCertificate(context, "HS/SRK/mySignKey", cert);
    goto_if_error(r, "Error Fapi_SetCertificate", error);

    r = Fapi_Sign(context, "HS/SRK/mySignKey", sigscheme, &digest.buffer[0], digest.size,
                  &signature, &signatureSize, &publicKey, &certificate);
    goto_if_error(r, "Error Fapi_Sign", error);
    ASSERT(signature != NULL);
    ASSERT(publicKey != NULL);
    ASSERT(certificate != NULL);
    ASSERT(strlen(publicKey) > ASSERT_SIZE);
    ASSERT(strlen(certificate) > ASSERT_SIZE);

    r = Fapi_VerifySignature(context, "HS/SRK/mySignKey", &digest.buffer[0], digest.size, signature,
                             signatureSize);
    goto_if_error(r, "Error Fapi_VerifySignature", error);

    /* Create json date to import binary public and private blobs under the same
       parent key. */
    json_object *publicblobHex_jso = get_json_hex_string(publicblob, publicsize);
    goto_if_null2(publicblobHex_jso, "Out of memory", r, TSS2_FAPI_RC_MEMORY, error);

    json_object *privateblobHex_jso = get_json_hex_string(privateblob, privatesize);
    goto_if_null2(privateblobHex_jso, "Out of memory", r, TSS2_FAPI_RC_MEMORY, error);

    jso = json_object_new_object();
    goto_if_null2(jso, "Out of memory", r, TSS2_FAPI_RC_MEMORY, error);

    if (json_object_object_add(jso, "public", publicblobHex_jso)) {
        return_error(TSS2_FAPI_RC_GENERAL_FAILURE, "Could not add json object.");
    }
    if (json_object_object_add(jso, "private", privateblobHex_jso)) {
        return_error(TSS2_FAPI_RC_GENERAL_FAILURE, "Could not add json object.");
    }

    const char *jso_string = json_object_to_json_string_ext(jso, JSON_C_TO_STRING_PRETTY);

    r = Fapi_Import(context, "HS/SRK/mySignKey2", jso_string);
    goto_if_error(r, "Error Fapi_Import", error);

    r = Fapi_VerifySignature(context, "HS/SRK/mySignKey2", &digest.buffer[0], digest.size,
                             signature, signatureSize);
    goto_if_error(r, "Error Fapi_VerifySignature", error);

    r = Fapi_List(context, "/", &path_list);
    goto_if_error(r, "Error Fapi_Delete", error);
    ASSERT(path_list != NULL);
    LOG_INFO("Path list: %s", path_list);
    char *check_path_list = "/" FAPI_PROFILE "/HS/SRK:/" FAPI_PROFILE "/HS:/" FAPI_PROFILE
                            "/LOCKOUT:/" FAPI_PROFILE "/HE/EK:/" FAPI_PROFILE "/HE:"
                            "/" FAPI_PROFILE "/HN:/" FAPI_PROFILE
                            "/HS/SRK/mySignKey2:/" FAPI_PROFILE "/HS/SRK/mySignKey";

    /* We need to reset the passwords again, in order to not brick physical TPMs */
    r = Fapi_ChangeAuth(context, "/HS", NULL);
    goto_if_error(r, "Error Fapi_ChangeAuth", error);

    ASSERT(cmp_strtokens(path_list, check_path_list, ":"));

    r = Fapi_GetDescription(context, "/HS/SRK", &description);
    goto_if_error(r, "Error GetDescription", error);
    if (description) {
        LOG_INFO("SRK description: %s", description);
        SAFE_FREE(description);
    }

    r = Fapi_GetDescription(context, "/HE/EK", &description);
    goto_if_error(r, "Error GetDescription", error);

    if (description) {
        LOG_INFO("EK description: %s", description);
        SAFE_FREE(description);
    }

    r = Fapi_CreateKey(context, "HS/SRK/mySignKeyRestricted", SIGN_TEMPLATE ",restricted", "",
                       PASSWORD);
    goto_if_error(r, "Error Fapi_CreateKey_Async", error);

    SAFE_FREE(signature);

    /*
     * Test with a restricted signing key, which will sign the digest of
     * the date passed to Fapi_Sign.
     */

#define DATA_SIZE  1050
#define FILL_VALUE 0xFF

    uint8_t      test_data[DATA_SIZE];
    TPM2B_DIGEST test_digest;

    /* Create an array of size > 1024 filled with 0xff */
    memset(test_data, FILL_VALUE, DATA_SIZE * sizeof(uint8_t));

    r = compute_digest(&test_data[0], DATA_SIZE, digest_size, &test_digest);
    goto_if_error(r, "compute digest", error)

        r
        = Fapi_DigestAndSign(context, "HS/SRK/mySignKeyRestricted", sigscheme, &test_data[0],
                             DATA_SIZE, &signature, &signatureSize, NULL, NULL);
    goto_if_error(r, "Error Fapi_Sign", error);

    r = Fapi_VerifySignature(context, "HS/SRK/mySignKeyRestricted", &test_digest.buffer[0],
                             test_digest.size, signature, signatureSize);
    goto_if_error(r, "Error Fapi_VerifySignature", error);

    r = Fapi_Delete(context, "/");
    goto_if_error(r, "Error Fapi_Delete", error);

    json_object_put(jso);
    SAFE_FREE(path_list);
    SAFE_FREE(publicblob);
    SAFE_FREE(privateblob);
    SAFE_FREE(policy);
    SAFE_FREE(publicKey);
    SAFE_FREE(signature);
    SAFE_FREE(certificate);
    return EXIT_SUCCESS;

error:
    if (jso)
        json_object_put(jso);
    Fapi_Delete(context, "/");
    SAFE_FREE(path_list);
    SAFE_FREE(publicblob);
    SAFE_FREE(privateblob);
    SAFE_FREE(policy);
    SAFE_FREE(publicKey);
    SAFE_FREE(signature);
    SAFE_FREE(certificate);
    return EXIT_FAILURE;
}

int
test_invoke_fapi(FAPI_CONTEXT *fapi_context) {
    return test_fapi_key_create_sign(fapi_context);
}
