/* SPDX-FileCopyrightText: 2026, Hansaem Wi */
/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Fuzz the JSON policy deserialization behind Tss2_PolicyInit(), which is
 * shared with Fapi_Import(), including the cleanup of policies that fail to
 * deserialize part way through.
 */

#ifdef HAVE_CONFIG_H
#include "config.h" // IWYU pragma: keep
#endif

#include <stdint.h> // for uint8_t
#include <stdlib.h> // for free, malloc
#include <string.h> // for memcpy

#include "tss2_common.h"     // for TSS2_RC, TSS2_RC_SUCCESS
#include "tss2_policy.h"     // for Tss2_PolicyInit, Tss2_PolicyFinalize
#include "tss2_tpm2_types.h" // for TPM2_ALG_SHA256

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Tss2_PolicyInit() takes a NUL terminated string. */
    char *json = malloc(size + 1);
    if (!json) {
        return 0;
    }
    memcpy(json, data, size);
    json[size] = '\0';

    TSS2_POLICY_CTX *ctx = NULL;
    TSS2_RC          rc = Tss2_PolicyInit(json, TPM2_ALG_SHA256, &ctx);
    if (rc == TSS2_RC_SUCCESS) {
        Tss2_PolicyFinalize(&ctx);
    }

    free(json);
    return 0;
}
