/*
 * Copyright (c) 2019,2020 Linaro Limited
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PSA_ATTESTATION_H_
#define PSA_ATTESTATION_H_

#include <stdarg.h>
#include <stdint.h>

#include "psa/error.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ATT_MAX_TOKEN_SIZE (0x340)

#if defined(CONFIG_TFM_PARTITION_PROOF_OF_EXECUTION) || \
    defined(CONFIG_TFM_PARTITION_ATTESTATION_POX)

/* Bytes of output the token attests (not the buffer size). */
#ifdef POX_CASE_STUDY
#define POX_ATTESTED_OUTPUT_LEN 32u /* SHA-256 digest */
#elif defined(POX_BEEBS)
#define POX_ATTESTED_OUTPUT_LEN 8u  /* BEEBS result + verify flag */
#elif defined(POX_APP)
#define POX_ATTESTED_OUTPUT_LEN 8u  /* two int32 application results */
#else
#define POX_ATTESTED_OUTPUT_LEN 1u  /* sample_function1: one byte */
#endif

/* The attested NS function (body depends on POX_CASE_STUDY,
 * POX_BEEBS, POX_APP). */
int sample_function1(uint8_t *input, uint32_t input_len,
                     uint8_t *output, uint32_t *output_len);

#endif /* PoX (either path) */

#ifdef CONFIG_TFM_PARTITION_ATTESTATION_POX

/* PoX token from the attestation partition. */
psa_status_t att_get_pox(const uint8_t *request, uint32_t request_len,
                         const uint8_t *input_buffer, uint32_t input_sz,
                         uint8_t *output_buffer, uint32_t output_sz,
                         uint8_t *token_buffer, uint32_t *token_sz);

#endif /* CONFIG_TFM_PARTITION_ATTESTATION_POX */

#ifdef CONFIG_TFM_PARTITION_PROOF_OF_EXECUTION

/* PoX token from the standalone partition. The request is relayed
 * unchanged; input at most 64 bytes. */
psa_status_t att_get_pox_standalone(const uint8_t *request,
                                    uint32_t request_len,
                                    const uint8_t *input_buffer,
                                    uint32_t input_sz,
                                    uint8_t *output_buffer,
                                    uint32_t output_sz,
                                    uint8_t *token_buffer,
                                    uint32_t *token_sz);

#endif /* CONFIG_TFM_PARTITION_PROOF_OF_EXECUTION */

#ifdef __cplusplus
}
#endif

#endif /* PSA_ATTESTATION_H_ */
