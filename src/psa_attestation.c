/*
 * Copyright (c) 2019,2020 Linaro Limited
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <zephyr/kernel.h>
#include <stdio.h>
#include <zephyr/logging/log.h>

#include "psa/initial_attestation.h"
#include "psa_attestation.h"
#ifdef CONFIG_TFM_PARTITION_PROOF_OF_EXECUTION
#include "psa/proof_of_execution.h"
#endif
#include "util_app_log.h"
#include "irq_probe.h"
#include "dma_probe.h"

LOG_MODULE_DECLARE(app, CONFIG_LOG_DEFAULT_LEVEL);

#ifdef CONFIG_TFM_PARTITION_ATTESTATION_POX

psa_status_t att_get_pox(const uint8_t *request, uint32_t request_len,
                         const uint8_t *input_buffer, uint32_t input_sz,
                         uint8_t *output_buffer, uint32_t output_sz,
                         uint8_t *token_buffer, uint32_t *token_sz)
{
    size_t token_size_out = 0;
    psa_status_t err;

    LOG_INF("att: Requesting POX (%u-byte request).", request_len);
    err = psa_proof_of_execution_get_token(request, request_len,
                                           input_buffer, input_sz,
                                           output_buffer, output_sz,
                                           token_buffer, ATT_MAX_TOKEN_SIZE,
                                           &token_size_out);
    if (err == PSA_SUCCESS) {
        *token_sz = (uint32_t)token_size_out;
        LOG_INF("att: POX data received: %u bytes.", *token_sz);
    }

    return err ? al_psa_status(err, __func__) : err;
}

#endif /* CONFIG_TFM_PARTITION_ATTESTATION_POX */

#ifdef CONFIG_TFM_PARTITION_PROOF_OF_EXECUTION

psa_status_t att_get_pox_standalone(const uint8_t *request,
                                    uint32_t request_len,
                                    const uint8_t *input_buffer,
                                    uint32_t input_sz,
                                    uint8_t *output_buffer,
                                    uint32_t output_sz,
                                    uint8_t *token_buffer,
                                    uint32_t *token_sz)
{
    size_t token_size_out = 0;
    psa_status_t err;

    LOG_INF("pox-standalone: Requesting token (%u-byte request).",
            request_len);

    err = psa_pox_get_token(request, request_len,
                            input_buffer, input_sz,
                            output_buffer, output_sz,
                            token_buffer, ATT_MAX_TOKEN_SIZE,
                            &token_size_out);
    if (err == PSA_SUCCESS) {
        *token_sz = (uint32_t)token_size_out;
        LOG_INF("pox-standalone: Token received: %u bytes.", *token_sz);
    }

    return err ? al_psa_status(err, __func__) : err;
}

#endif /* CONFIG_TFM_PARTITION_PROOF_OF_EXECUTION */

#if defined(CONFIG_TFM_PARTITION_PROOF_OF_EXECUTION) || \
    defined(CONFIG_TFM_PARTITION_ATTESTATION_POX)

/* The attested NS function: output = input + 1. output_len is
 * Secure memory: never dereference. */
#if !defined(POX_CASE_STUDY) && !defined(POX_BEEBS) && !defined(POX_APP)
int sample_function1(uint8_t *input, uint32_t input_len,
                     uint8_t *output, uint32_t *output_len)
{
    if (input == NULL || input_len < 1 || output == NULL) {
        return -1;
    }

    int var = *input;
    /* Silent in benchmark builds (inside the timed region). */
#if !defined(POX_RUN_BENCHMARK) && !defined(POX_IRQ_PROBE)
    printf("sample_function1: input %d, length %u\n", *input, input_len);
#endif
#ifdef POX_IRQ_PROBE
    /* IRQ probe: count NS ticks serviced while F runs. */
    irq_probe_spin();
#endif
    *output = var + 1;
#ifdef POX_DMA_PROBE
    /* DMA probe: let an armed DMA strike, then record the output. */
    dma_probe_spin();
    dma_probe_seen = *output;
#endif
    (void)output_len;
    return 0;
}
#endif /* !POX_CASE_STUDY && !POX_BEEBS && !POX_APP */

#endif /* PoX (either path) */
