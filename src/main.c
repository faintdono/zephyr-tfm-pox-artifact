/*
 * Copyright (c) 2019,2020 Linaro Limited
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <zephyr/kernel.h>

#include "pox_test.h"
#include "benchmark.h"
#include "irq_probe.h"
#include "dma_probe.h"
#include "psa_attestation.h"

int main(void)
{
    psa_status_t status;

#ifdef POX_DMA_PROBE
    return dma_probe_run();
#endif

#ifdef POX_IRQ_PROBE
    /* IRQ probe control: F called directly. */
    {
        uint8_t  in = 1, out = 0;
        uint32_t out_len = sizeof(out);

        irq_probe_init();
        (void)sample_function1(&in, sizeof(in), &out, &out_len);
        irq_probe_report("direct (control)");
    }
#endif

#if (defined(CONFIG_TFM_PARTITION_PROOF_OF_EXECUTION) || \
     defined(CONFIG_TFM_PARTITION_ATTESTATION_POX)) && !defined(POX_IRQ_PROBE)
    /* The security test rebooted for S6: finish it, then continue
     * where the first boot would have. */
    if (pox_security_test_resume_pending()) {
        status = pox_security_test_after_reboot();
        if (status != PSA_SUCCESS) {
            return (int)status;
        }
        goto after_security;
    }
#endif

#if defined(CONFIG_TFM_PARTITION_PROOF_OF_EXECUTION) || \
    defined(CONFIG_TFM_PARTITION_ATTESTATION_POX)
    /* 1. Function run through every enabled PoX path. */
#ifdef POX_IRQ_PROBE
    /* IRQ probe: bracket whole secure calls (read max_ns_irq_gap per
     * call). */
    irq_probe_call_begin();
#endif
    status = pox_function_run();
#ifdef POX_IRQ_PROBE
    irq_probe_call_end();
#endif
    if (status != PSA_SUCCESS) {
        return (int)status;
    }

#ifdef POX_IRQ_PROBE
    irq_probe_report("via PoX (ns_execute)");
    irq_probe_report_call("whole functional run");
    return 0;   /* probe build stops here: the security suite would
                 * invoke the function again and overwrite the result */
#endif

    /* 2. Security scenarios; must follow the function run. */
    status = pox_security_test();
    if (status != PSA_SUCCESS) {
        return (int)status;
    }
#endif

#if (defined(CONFIG_TFM_PARTITION_PROOF_OF_EXECUTION) || \
     defined(CONFIG_TFM_PARTITION_ATTESTATION_POX)) && !defined(POX_IRQ_PROBE)
after_security:
#endif
#ifdef POX_RUN_BENCHMARK
    /* 3. Benchmark (POX_RUN_BENCHMARK). */
    benchmark_run();
#endif

    return 0;
}
