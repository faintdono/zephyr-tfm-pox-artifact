/*
 * NS-side latency of the attestation/PoX services (DWT cycles).
 * Each authenticated iteration uses its own signed request
 * (pox_bench_creds.h). QEMU cycle counts are relative only.
 */

#include <zephyr/kernel.h>
#include <zephyr/timing/timing.h>
#include <stdint.h>
#include <string.h>

#include "psa/initial_attestation.h"
#include "psa_attestation.h"   /* ATT_MAX_TOKEN_SIZE */
#include "benchmark.h"

#if defined(CONFIG_TFM_PARTITION_PROOF_OF_EXECUTION) || \
    defined(CONFIG_TFM_PARTITION_ATTESTATION_POX)
#define POX_BENCH_ANY 1
#include "pox_bench_creds.h"
#ifndef POX_BENCH_CRED_LEN
#define POX_BENCH_CRED_LEN 64u   /* headers from before HMAC request auth */
#endif
#include "tfm_pox_request.h"  /* pox_ns_buffers_t */
#include "pox_request_prot.h"
#endif
#ifdef CONFIG_TFM_PARTITION_PROOF_OF_EXECUTION
#include "psa/proof_of_execution.h"
#endif

#ifndef POX_BENCH_ITERS
#define POX_BENCH_ITERS 50   /* IAT-only build (main branch) */
#endif

/* Warmup iterations: run, not recorded. */
#ifndef POX_BENCH_WARMUP
#define POX_BENCH_WARMUP 0
#endif

/* Iteration i uses seq POX_BENCH_SEQ_BASE + i (0: no seq). */
#ifdef POX_BENCH_HAS_SEQ
#define POX_BENCH_SEQ(i) (POX_BENCH_SEQ_BASE + (uint32_t)(i))
#else
#define POX_BENCH_SEQ(i) (0u)
#endif

static uint64_t samples[POX_BENCH_ITERS];

static uint64_t isqrt64(uint64_t v)
{
    uint64_t r = 0, bit = 1ull << 62;

    while (bit > v) {
        bit >>= 2;
    }
    while (bit != 0) {
        if (v >= r + bit) {
            v -= r + bit;
            r = (r >> 1) + bit;
        } else {
            r >>= 1;
        }
        bit >>= 2;
    }
    return r;
}

/* Progress line after the timed region, to locate device hangs.
 * POX_BENCH_PROGRESS_EVERY=0 compiles it out. */
#ifndef POX_BENCH_PROGRESS_EVERY
#define POX_BENCH_PROGRESS_EVERY 50
#endif

static void bench_progress(const char *name, size_t done, size_t total)
{
#if POX_BENCH_PROGRESS_EVERY > 0
    if ((done % POX_BENCH_PROGRESS_EVERY) == 0u) {
        printk("PROG %s %u/%u\n", name,
               (unsigned int)done, (unsigned int)total);
    }
#else
    (void)name; (void)done; (void)total;
#endif
}

static void report(const char *name, size_t n)
{
    uint64_t mn = UINT64_MAX, mx = 0, sum = 0, var = 0;
    uint32_t mhz = (uint32_t)(timing_freq_get() / 1000000u);

    if (n == 0) {
        printk("BENCH %s: no samples\n", name);
        return;
    }

    for (size_t i = 0; i < n; i++) {
        if (samples[i] < mn) mn = samples[i];
        if (samples[i] > mx) mx = samples[i];
        sum += samples[i];
    }
    uint64_t avg = sum / n;
    for (size_t i = 0; i < n; i++) {
        int64_t d = (int64_t)samples[i] - (int64_t)avg;
        var += (uint64_t)(d * d);
    }
    var /= n;

    printk("BENCH %s: n=%u min=%llu avg=%llu max=%llu std=%llu cycles "
           "(avg ~%llu us at %u MHz)\n",
           name, (unsigned int)n,
           (unsigned long long)mn, (unsigned long long)avg,
           (unsigned long long)mx, (unsigned long long)isqrt64(var),
           (unsigned long long)(mhz ? avg / mhz : 0), mhz);

    for (size_t i = 0; i < n; i++) {
        printk("CSV,%s,%u,%llu\n", name, (unsigned int)i,
               (unsigned long long)samples[i]);
#ifdef POX_BENCH_EMIT_PACE_MS
        k_msleep(POX_BENCH_EMIT_PACE_MS);
#endif
    }
}

/* 1. IAT */
static void bench_iat(void)
{
    static uint8_t challenge[32];
    static uint8_t token[ATT_MAX_TOKEN_SIZE];
    size_t token_size = 0;
    timing_t t0, t1;
    psa_status_t st;

    memset(challenge, 0x55, sizeof(challenge));

    for (int w = 0; w < 3; w++) {
        (void)psa_initial_attest_get_token(challenge, sizeof(challenge),
                                           token, sizeof(token),
                                           &token_size);
    }

    for (size_t i = 0; i < POX_BENCH_ITERS; i++) {
        t0 = timing_counter_get();
        st = psa_initial_attest_get_token(challenge, sizeof(challenge),
                                          token, sizeof(token),
                                          &token_size);
        t1 = timing_counter_get();
        if (st != PSA_SUCCESS) {
            printk("BENCH iat: FAILED at iter %u (%d)\n",
                   (unsigned int)i, (int)st);
            return;
        }
        samples[i] = timing_cycles_get(&t0, &t1);
        bench_progress("iat", i + 1u, POX_BENCH_ITERS);
    }
    report("iat", POX_BENCH_ITERS);
    printk("BENCH iat: req_bytes=%u token_bytes=%u\n",
           (unsigned int)sizeof(challenge), (unsigned int)token_size);
}

#ifdef POX_BENCH_ANY

/* Request for iteration i. Encoded inside the timed region. */
static const uint8_t bench_input[4] = { 10, 0, 0, 0 };

static size_t bench_request(uint8_t *buf, size_t cap,
                            const uint8_t *nonce, const uint8_t *sig,
                            uint32_t seq)
{
    tfm_pox_request_fields_t f = {
        .nonce = nonce, .nonce_len = 32,
        .faddr = (uint32_t)(uintptr_t)sample_function1,
        .input = bench_input, .input_len = sizeof(bench_input),
        .session_id = pox_bench_sess_id,
        .session_id_len = sizeof(pox_bench_sess_id),
        .seq = seq,
    };
    return tfm_pox_request_encode(buf, cap, &f, POX_REQ_PROTECTION,
                                  sig, POX_BENCH_CRED_LEN);
}

/* Bytes up: request plus buffer descriptor; down: token. */
static void report_wire(const char *name, size_t req_len, size_t token_size)
{
    printk("BENCH %s: req_bytes=%u token_bytes=%u\n", name,
           (unsigned int)(req_len + sizeof(pox_ns_buffers_t)),
           (unsigned int)token_size);
}

/* 1b. sample_function1 called directly: the workload cost. */
static void bench_func_direct(void)
{
    static uint8_t output_bytes[64];
    uint32_t out_len;
    int input_val = 10;
    timing_t t0, t1;

    for (int w = 0; w < 3; w++) {
        out_len = sizeof(output_bytes);
        (void)sample_function1((uint8_t *)&input_val, sizeof(input_val),
                               output_bytes, &out_len);
    }

    for (size_t i = 0; i < POX_BENCH_ITERS; i++) {
        out_len = sizeof(output_bytes);
        t0 = timing_counter_get();
        (void)sample_function1((uint8_t *)&input_val, sizeof(input_val),
                               output_bytes, &out_len);
        t1 = timing_counter_get();
        samples[i] = timing_cycles_get(&t0, &t1);
    }
    report("func_direct", POX_BENCH_ITERS);
}

#endif /* POX_BENCH_ANY */

#ifdef CONFIG_TFM_PARTITION_ATTESTATION_POX

/* 2. PoX via the attestation partition */
static void bench_att_pox(void)
{
    static uint8_t token[ATT_MAX_TOKEN_SIZE];
    static uint8_t output_bytes[64];
    int input_val = 10;
    size_t token_size = 0;
    timing_t t0, t1;
    psa_status_t st;

    static uint8_t req[POX_REQUEST_MAX];
    size_t req_len = 0;

    for (size_t i = 0; i < POX_BENCH_ITERS + POX_BENCH_WARMUP; i++) {
        req_len = bench_request(req, sizeof(req), pox_bench_att_nonce[i],
                                pox_bench_att_sig[i], POX_BENCH_SEQ(i));
        t0 = timing_counter_get();
        st = psa_proof_of_execution_get_token(
                 req, req_len,
                 (const uint8_t *)&input_val, sizeof(input_val),
                 output_bytes, POX_ATTESTED_OUTPUT_LEN,
                 token, sizeof(token), &token_size);
        t1 = timing_counter_get();
        if (st != PSA_SUCCESS) {
            printk("BENCH att_pox: FAILED at iter %u (%d)\n",
                   (unsigned int)i, (int)st);
            return;
        }
        if (i >= POX_BENCH_WARMUP) {
            samples[i - POX_BENCH_WARMUP] = timing_cycles_get(&t0, &t1);
        }
        bench_progress("att_pox", i + 1u,
                       POX_BENCH_ITERS + POX_BENCH_WARMUP);
    }
    report("att_pox", POX_BENCH_ITERS);
    printk("BENCH att_pox: token_size=%u\n", (unsigned int)token_size);
    report_wire("att_pox", req_len, token_size);
}

#endif /* CONFIG_TFM_PARTITION_ATTESTATION_POX */

#ifdef CONFIG_TFM_PARTITION_PROOF_OF_EXECUTION

/* 3. PoX via the standalone partition */
static void bench_pox_standalone(void)
{
    static uint8_t token[ATT_MAX_TOKEN_SIZE];
    static uint8_t output_bytes[64];
    int input_val = 10;
    size_t token_size = 0;
    timing_t t0, t1;
    psa_status_t st;

    static uint8_t req[POX_REQUEST_MAX];
    size_t req_len = 0;

    for (size_t i = 0; i < POX_BENCH_ITERS + POX_BENCH_WARMUP; i++) {
        req_len = bench_request(req, sizeof(req), pox_bench_sa_nonce[i],
                                pox_bench_sa_sig[i], POX_BENCH_SEQ(i));
        t0 = timing_counter_get();
        st = psa_pox_get_token(
                 req, req_len,
                 (const uint8_t *)&input_val, sizeof(input_val),
                 output_bytes, POX_ATTESTED_OUTPUT_LEN,
                 token, sizeof(token), &token_size);
        t1 = timing_counter_get();
        if (st != PSA_SUCCESS) {
            printk("BENCH pox_standalone: FAILED at iter %u (%d)\n",
                   (unsigned int)i, (int)st);
            return;
        }
        if (i >= POX_BENCH_WARMUP) {
            samples[i - POX_BENCH_WARMUP] = timing_cycles_get(&t0, &t1);
        }
        bench_progress("pox_standalone", i + 1u,
                       POX_BENCH_ITERS + POX_BENCH_WARMUP);
    }
    report("pox_standalone", POX_BENCH_ITERS);
    printk("BENCH pox_standalone: token_size=%u\n",
           (unsigned int)token_size);
    report_wire("pox_standalone", req_len, token_size);
}

#endif /* CONFIG_TFM_PARTITION_PROOF_OF_EXECUTION */

void benchmark_run(void)
{
    timing_t t0, t1;

    timing_init();
    timing_start();

    t0 = timing_counter_get();
    t1 = timing_counter_get();
    printk("=== PoX benchmark (n=%u per scenario) ===\n",
           (unsigned int)POX_BENCH_ITERS);
    printk("BENCH overhead: %llu cycles per timer read pair\n",
           (unsigned long long)timing_cycles_get(&t0, &t1));

#ifdef POX_BENCH_ANY
    if ((uint32_t)(uintptr_t)sample_function1 != POX_BENCH_CREDS_FADDR) {
        printk("WARNING: bench credentials signed for faddr 0x%08x but "
               "sample_function1 is at 0x%08x - regenerate with "
               "tools/pox sign --faddr 0x%08x --bench %u\n",
               (unsigned int)POX_BENCH_CREDS_FADDR,
               (unsigned int)(uintptr_t)sample_function1,
               (unsigned int)(uintptr_t)sample_function1,
               (unsigned int)POX_BENCH_ITERS);
        timing_stop();
        return;
    }
#endif

    bench_iat();
#ifdef POX_BENCH_ANY
    bench_func_direct();
#endif
#ifdef CONFIG_TFM_PARTITION_ATTESTATION_POX
    bench_att_pox();
#endif
#ifdef CONFIG_TFM_PARTITION_PROOF_OF_EXECUTION
    bench_pox_standalone();
#endif

    timing_stop();

#if defined(CONFIG_INIT_STACKS) && defined(CONFIG_THREAD_STACK_INFO)
    /* NS peak stack (needs INIT_STACKS and THREAD_STACK_INFO). */
    {
        size_t unused = 0;

        if (k_thread_stack_space_get(k_current_get(), &unused) == 0) {
            size_t total = CONFIG_MAIN_STACK_SIZE;

            printk("BENCH ns_stack: used=%u of %u bytes\n",
                   (unsigned int)(total - unused), (unsigned int)total);
        }
    }
#endif

    printk("=== PoX benchmark done ===\n");

#ifdef POX_BENCH_RAM_KEEPALIVE
    /* Peak-RAM builds: keep entering the Secure world for tools/pox ram.
     * Never returns. */
    printk("BENCH keepalive: secure-call loop for peak_ram.py\n");
    for (;;) {
        static uint8_t challenge[32];
        static uint8_t token[ATT_MAX_TOKEN_SIZE];
        size_t token_size = 0;

        (void)psa_initial_attest_get_token(challenge, sizeof(challenge),
                                           token, sizeof(token),
                                           &token_size);
        k_msleep(100);
    }
#endif
}
