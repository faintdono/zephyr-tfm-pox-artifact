/*
 * NS-side PoX test suite, run identically against both PoX paths.
 * Credentials: pox_test_creds.h (tools/pox sign).
 */

#include <zephyr/kernel.h>
#include <zephyr/sys/reboot.h>
#include <zephyr/timing/timing.h>   /* S18: DWT cycles, as the benchmark */
#include <string.h>
#include <cmsis_core.h>     /* __get_PSPLIM(): S10 */

#include "psa_attestation.h"
#include "pox_test.h"
#include "pox_test_creds.h"
#include "util_sformat.h"
#include "util_app_log.h"

/* Raw requests (S8) go to psa_call directly. */
#include "psa/client.h"
#include "tfm_pox_request.h"
#include "pox_request_prot.h"
#ifdef CONFIG_TFM_PARTITION_PROOF_OF_EXECUTION
#include "tfm_pox_defs.h"          /* TFM_POX_SERVICE_SID / _GET_TOKEN */
#endif
#ifdef CONFIG_TFM_PARTITION_ATTESTATION_POX
#include "tfm_attest_defs.h"       /* TFM_ATTEST_GET_POX */
#endif
#include "psa_manifest/sid.h"      /* TFM_ATTESTATION_SERVICE_HANDLE */
#ifdef CONFIG_TFM_PARTITION_PLATFORM
#include "tfm_pox_dma.h"           /* X3: platform ioctls for the DMA block */
#define POX_DMA_BLOCK_IOCTL_TEST 1
#endif

#if !defined(POX_TEST_CREDS_POST_REBOOT) || !defined(POX_TEST_CREDS_HAS_QUERY)
#error "pox_test_creds.h predates the counter query; run tools/pox sign"
#endif

#if defined(POX_REQUEST_AUTH) && !defined(POX_TEST_CREDS_HAS_SEQ)
#error "request-auth build, but pox_test_creds.h is not seq-bound"
#endif

#ifndef POX_TEST_CREDS_HAS_SEQ
#  define POX_TEST_SEQ_1 0u
#  define POX_TEST_SEQ_2 0u
#  define POX_TEST_SEQ_3 0u
#  define POX_TEST_SEQ_4 0u
#  define POX_TEST_SEQ_5 0u
#  define POX_TEST_SEQ_6 0u
#endif

/* Buffer-layout scenarios (S10-S13, S15-S17) need seven more authorized
 * requests per path; a no-auth build uses the nonces only. */
#if !defined(POX_TEST_CREDS_LAYOUT_SETS) || POX_TEST_CREDS_LAYOUT_SETS < 14
#error "pox_test_creds.h lacks the 14 buffer-layout sets; run tools/pox sign"
#endif
#ifndef POX_TEST_CREDS_HAS_SEQ
#  define POX_TEST_SEQ_LAYOUT0 0u
#endif

/* The counter query, under this build's protection; tag may be forged
 * by the caller. Returns the encoded length, or 0. */
static size_t encode_query(uint8_t *buf, size_t cap, const uint8_t *tag)
{
    tfm_pox_request_fields_t f = {
        .nonce = pox_sess_query_nonce,
        .nonce_len = sizeof(pox_sess_query_nonce),
        .seq_sync = POX_SEQ_SYNC_QUERY,
    };

    return tfm_pox_request_encode(buf, cap, &f, POX_REQ_PROTECTION, tag,
                                  POX_TEST_CREDS_CRED_LEN);
}

static void print_reply(const char *tag, const uint8_t *r, size_t n)
{
    printk("  counter reply (%s): ", tag);
    for (size_t i = 0; i < n; i++) {
        printk("%02x", r[i]);
    }
    printk("\n");
}

/* Tally of the first boot, carried across the S6 reboot. __noinit RAM
 * keeps its contents over a warm reset; the magic marks it valid. */
#define POX_REBOOT_MAGIC 0x52425436u   /* "RBT6" */
static __noinit struct {
    uint32_t     magic;
    uint32_t     check;
    unsigned int passed;
    unsigned int total;
    bool         failed;
} reboot_state;

/* Forged requests in the flood scenario (S18). */
#define POX_FLOOD_N 16u

typedef psa_status_t (*pox_call_t)(uintptr_t faddr,
                                   const uint8_t *input, uint32_t input_len,
                                   uint8_t *output, uint32_t output_len,
                                   uint8_t *nonce, uint32_t nonce_len,
                                   const uint8_t *sid, uint32_t sid_len,
                                   const uint8_t *sig, uint32_t sig_len,
                                   uint32_t seq,
                                   uint8_t *token, uint32_t *token_sz);

typedef psa_status_t (*pox_relay_t)(const uint8_t *req, uint32_t req_len,
                                    const uint8_t *input, uint32_t input_len,
                                    uint8_t *output, uint32_t output_len,
                                    uint8_t *token, uint32_t *token_sz);

struct pox_path {
    const char *name;
    pox_call_t  call;
    /* Raw request bytes, no NS buffers. */
    psa_status_t (*raw_call)(const uint8_t *req, size_t req_len);
    /* Counter query (S19); *reply_len in: capacity, out: reply size. */
    psa_status_t (*query_call)(const uint8_t *q, size_t q_len,
                               uint8_t *reply, size_t *reply_len);
    const char    *tag;          /* "A" / "B": names the reply line */
    /* set A: run + replay. set B: forge, then control. set R: the first
     * request after the reboot (S6). */
    uint8_t       *nonce_a;
    const uint8_t *sig_a;
    uint32_t       seq_a;
    uint8_t       *nonce_b;
    const uint8_t *sig_b;
    uint32_t       seq_b;
    uint8_t       *nonce_r;
    const uint8_t *sig_r;
    uint32_t       seq_r;
    /* first of this path's seven layout sets (S10-S13, S15-S17) */
    unsigned       layout;
};

/* Encode the request for these fields and relay it. */
static psa_status_t build_and_relay(pox_relay_t relay, uintptr_t faddr,
                                    const uint8_t *input, uint32_t input_len,
                                    uint8_t *output, uint32_t output_len,
                                    const uint8_t *nonce, uint32_t nonce_len,
                                    const uint8_t *sid, uint32_t sid_len,
                                    const uint8_t *sig, uint32_t sig_len,
                                    uint32_t seq,
                                    uint8_t *token, uint32_t *token_sz)
{
    static uint8_t req[POX_REQUEST_MAX];
    tfm_pox_request_fields_t f = {
        .nonce = nonce, .nonce_len = nonce_len,
        .faddr = (uint32_t)faddr,
        .input = pox_sess_input, .input_len = sizeof(pox_sess_input),
        .session_id = sid, .session_id_len = sid_len,
        .seq = seq,
    };
    size_t n = tfm_pox_request_encode(req, sizeof(req), &f,
                                      POX_REQ_PROTECTION, sig, sig_len);

    if (n == 0) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }
    return relay(req, (uint32_t)n, input, input_len, output, output_len,
                 token, token_sz);
}

#ifdef CONFIG_TFM_PARTITION_PROOF_OF_EXECUTION
static psa_status_t raw_call_standalone(const uint8_t *req, size_t req_len)
{
    uint8_t token[ATT_MAX_TOKEN_SIZE];
    pox_ns_buffers_t bufs = { 0 };
    psa_invec  in_vec[]  = { { req, req_len }, { &bufs, sizeof(bufs) } };
    psa_outvec out_vec[] = { { token, sizeof(token)  } };

    return psa_call(TFM_POX_SERVICE_HANDLE, TFM_POX_GET_TOKEN,
                    in_vec, 2, out_vec, 1);
}

static psa_status_t query_standalone(const uint8_t *q, size_t q_len,
                                     uint8_t *reply, size_t *reply_len)
{
    psa_invec  in_vec[]  = { { q, q_len } };
    psa_outvec out_vec[] = { { reply, *reply_len } };
    psa_status_t st = psa_call(TFM_POX_SERVICE_HANDLE, TFM_POX_GET_SEQ,
                               in_vec, 1, out_vec, 1);

    *reply_len = (st == PSA_SUCCESS) ? out_vec[0].len : 0u;
    return st;
}

static psa_status_t call_standalone(uintptr_t faddr,
                                    const uint8_t *input, uint32_t input_len,
                                    uint8_t *output, uint32_t output_len,
                                    uint8_t *nonce, uint32_t nonce_len,
                                    const uint8_t *sid, uint32_t sid_len,
                                    const uint8_t *sig, uint32_t sig_len,
                                    uint32_t seq,
                                    uint8_t *token, uint32_t *token_sz)
{
    return build_and_relay(att_get_pox_standalone, faddr, input, input_len,
                           output, output_len, nonce, nonce_len,
                           sid, sid_len, sig, sig_len, seq,
                           token, token_sz);
}
#endif

#ifdef CONFIG_TFM_PARTITION_ATTESTATION_POX
static psa_status_t raw_call_att(const uint8_t *req, size_t req_len)
{
    uint8_t token[ATT_MAX_TOKEN_SIZE];
    pox_ns_buffers_t bufs = { 0 };
    psa_invec  in_vec[]  = { { req, req_len }, { &bufs, sizeof(bufs) } };
    psa_outvec out_vec[] = { { token, sizeof(token)  } };
    return psa_call(TFM_ATTESTATION_SERVICE_HANDLE, TFM_ATTEST_GET_POX,
                    in_vec, 2, out_vec, 1);
}

static psa_status_t query_att(const uint8_t *q, size_t q_len,
                              uint8_t *reply, size_t *reply_len)
{
    psa_invec  in_vec[]  = { { q, q_len } };
    psa_outvec out_vec[] = { { reply, *reply_len } };
    psa_status_t st = psa_call(TFM_ATTESTATION_SERVICE_HANDLE,
                               TFM_ATTEST_GET_POX_SEQ, in_vec, 1, out_vec, 1);

    *reply_len = (st == PSA_SUCCESS) ? out_vec[0].len : 0u;
    return st;
}

static psa_status_t call_att(uintptr_t faddr,
                             const uint8_t *input, uint32_t input_len,
                             uint8_t *output, uint32_t output_len,
                             uint8_t *nonce, uint32_t nonce_len,
                             const uint8_t *sid, uint32_t sid_len,
                             const uint8_t *sig, uint32_t sig_len,
                             uint32_t seq,
                             uint8_t *token, uint32_t *token_sz)
{
    return build_and_relay(att_get_pox, faddr, input, input_len,
                           output, output_len, nonce, nonce_len,
                           sid, sid_len, sig, sig_len, seq,
                           token, token_sz);
}
#endif

static const struct pox_path pox_paths[] = {
#ifdef CONFIG_TFM_PARTITION_PROOF_OF_EXECUTION
    {
        .name     = "standalone partition",
        .call     = call_standalone,
        .raw_call = raw_call_standalone,
        .query_call = query_standalone,
        .tag      = "A",
        .nonce_a  = pox_sess_nonce,
        .sig_a    = pox_sess_sig,
        .seq_a    = POX_TEST_SEQ_1,
        .nonce_b  = pox_sess_nonce2,
        .sig_b    = pox_sess_sig2,
        .seq_b    = POX_TEST_SEQ_2,
        .nonce_r  = pox_sess_nonce5,
        .sig_r    = pox_sess_sig_reboot,
        .seq_r    = POX_TEST_SEQ_5,
        .layout   = 0,
    },
#endif
#ifdef CONFIG_TFM_PARTITION_ATTESTATION_POX
    {
        .name     = "attestation partition",
        .call     = call_att,
        .raw_call = raw_call_att,
        .query_call = query_att,
        .tag      = "B",
        .nonce_a  = pox_sess_nonce3,
        .sig_a    = pox_sess_sig3,
        .seq_a    = POX_TEST_SEQ_3,
        .nonce_b  = pox_sess_nonce4,
        .sig_b    = pox_sess_sig4,
        .seq_b    = POX_TEST_SEQ_4,
        .nonce_r  = pox_sess_nonce6,
        .sig_r    = pox_sess_sig_reboot_att,
        .seq_r    = POX_TEST_SEQ_6,
        .layout   = 7,
    },
#endif
};

#define POX_NONCE_SZ 32u

static void check_creds_faddr(uintptr_t faddr)
{
    if ((uint32_t)faddr != POX_TEST_CREDS_FADDR) {
        printk("WARNING: credentials signed for faddr 0x%08x but "
               "sample_function1 is at 0x%08x - regenerate with "
               "tools/pox sign --faddr 0x%08x\n",
               (unsigned int)POX_TEST_CREDS_FADDR,
               (unsigned int)faddr,
               (unsigned int)faddr);
    }
}

/* 1. Function run */

psa_status_t pox_function_run(void)
{
    struct sf_hex_tbl_fmt fmt = {
        .ascii = false, .addr_label = false, .addr = 0,
    };
    uintptr_t faddr = (uintptr_t)sample_function1;
    int       input_val = 10;
    psa_status_t err = PSA_SUCCESS;

    printk("\n=== [1] PoX function run ===\n");
    printk("function: sample_function1 @ 0x%08x, input: %d\n",
           (unsigned int)faddr, input_val);
    check_creds_faddr(faddr);

    for (size_t p = 0; p < ARRAY_SIZE(pox_paths); p++) {
        const struct pox_path *path = &pox_paths[p];
        uint8_t  output_bytes[64] = {0};
        uint8_t  token[ATT_MAX_TOKEN_SIZE] = {0};
        uint32_t token_sz = ATT_MAX_TOKEN_SIZE;

        printk("\n--- path: %s ---\n", path->name);
        err = path->call(faddr,
                         (const uint8_t *)&input_val, sizeof(input_val),
                         output_bytes, POX_ATTESTED_OUTPUT_LEN,
                         path->nonce_a, POX_NONCE_SZ,
                         pox_sess_id, sizeof(pox_sess_id),
                         path->sig_a, POX_TEST_CREDS_CRED_LEN, path->seq_a,
                         token, &token_sz);
        al_dump_log();
        if (err != PSA_SUCCESS) {
            printk("FAIL: no token, error %d\n", (int)err);
            return err;
        }
        printk("function output: %u (input %d + 1)\n",
               (unsigned int)output_bytes[0], input_val);
        /* The output as the NSPE received it; the Verifier compares the
         * token's EXECUTION_VALUE with it, value and length. */
        printk("received output (%u bytes):", POX_ATTESTED_OUTPUT_LEN);
        for (uint32_t k = 0; k < POX_ATTESTED_OUTPUT_LEN; k++) {
            printk(" %02X", output_bytes[k]);
        }
        printk("\n");
        printk("token (%u bytes):\n", (unsigned int)token_sz);
        sf_hex_tabulate_16(&fmt, token, (size_t)token_sz);
    }

    printk("=== [1] PoX function run: done ===\n");
    return PSA_SUCCESS;
}

/* 2. Security scenarios */

struct scenario_result {
    const char *what;
    const char *expect;
    bool        pass;
    int         status;
    const char *id;     /* label in the paper's attack table (S1..S9), or X1/X2 */
};

/* Caller sets every length. */
static bool run_expect_reject_lens(const struct pox_path *path,
                                   uintptr_t faddr,
                                   uint8_t *nonce, uint32_t nonce_len,
                                   const uint8_t *sid, uint32_t sid_len,
                                   const uint8_t *sig, uint32_t sig_len,
                                   uint32_t seq, int *status_out)
{
    uint8_t  output_bytes[64] = {0};
    uint8_t  token[ATT_MAX_TOKEN_SIZE];
    uint32_t token_sz = ATT_MAX_TOKEN_SIZE;
    int      input_val = 10;
    psa_status_t err;

    err = path->call(faddr,
                     (const uint8_t *)&input_val, sizeof(input_val),
                     output_bytes, POX_ATTESTED_OUTPUT_LEN,
                     nonce, nonce_len,
                     sid, sid_len,
                     sig, sig_len, seq,
                     token, &token_sz);
    *status_out = (int)err;
    return err != PSA_SUCCESS;
}

/* Valid credential, caller-chosen NS input. */
static bool run_expect_reject_input(const struct pox_path *path,
                                    uintptr_t faddr, int input_val,
                                    uint8_t *nonce, const uint8_t *sid,
                                    const uint8_t *sig, uint32_t seq,
                                    int *status_out)
{
    uint8_t  output_bytes[64] = {0};
    uint8_t  token[ATT_MAX_TOKEN_SIZE];
    uint32_t token_sz = ATT_MAX_TOKEN_SIZE;
    psa_status_t err;

    err = path->call(faddr,
                     (const uint8_t *)&input_val, sizeof(input_val),
                     output_bytes, POX_ATTESTED_OUTPUT_LEN,
                     nonce, POX_NONCE_SZ,
                     sid, sizeof(pox_sess_id),
                     sig, POX_TEST_CREDS_CRED_LEN, seq,
                     token, &token_sz);
    *status_out = (int)err;
    return err != PSA_SUCCESS;
}

#ifndef POX_REQUEST_AUTH
/* No-auth S3/S4, end to end: run the adversary's request and print the
 * token and the output the device returns for it, so the Verifier can be
 * run on that token (results/2026-12-26/e2e-noauth). The markers differ
 * from the "token (N bytes):" / "received output" lines of the function
 * run, which tools/poxtools/tokens.py harvests. */
static bool run_adversary_dump(const struct pox_path *path, const char *id,
                               uintptr_t faddr, int input_val,
                               uint8_t *nonce, const uint8_t *sid,
                               const uint8_t *sig, uint32_t seq,
                               int *status_out)
{
    struct sf_hex_tbl_fmt fmt = {
        .ascii = false, .addr_label = false, .addr = 0,
    };
    uint8_t  output_bytes[64] = {0};
    uint8_t  token[ATT_MAX_TOKEN_SIZE] = {0};
    uint32_t token_sz = ATT_MAX_TOKEN_SIZE;
    psa_status_t err;

    err = path->call(faddr,
                     (const uint8_t *)&input_val, sizeof(input_val),
                     output_bytes, POX_ATTESTED_OUTPUT_LEN,
                     nonce, POX_NONCE_SZ,
                     sid, sizeof(pox_sess_id),
                     sig, POX_TEST_CREDS_CRED_LEN, seq,
                     token, &token_sz);
    *status_out = (int)err;
    if (err != PSA_SUCCESS) {
        return true;    /* rejected */
    }
    printk("e2e %s %s out (%u bytes):", id, path->tag,
           POX_ATTESTED_OUTPUT_LEN);
    for (uint32_t k = 0; k < POX_ATTESTED_OUTPUT_LEN; k++) {
        printk(" %02X", output_bytes[k]);
    }
    printk("\n");
    printk("e2e %s %s cbor (%u bytes):\n", id, path->tag,
           (unsigned int)token_sz);
    sf_hex_tabulate_16(&fmt, token, (size_t)token_sz);
    printk("e2e %s %s end\n", id, path->tag);
    return false;
}
#endif

static bool run_expect_reject(const struct pox_path *path,
                              uintptr_t faddr,
                              uint8_t *nonce, const uint8_t *sid,
                              const uint8_t *sig, uint32_t seq,
                              int *status_out)
{
    return run_expect_reject_lens(path, faddr,
                                  nonce, POX_NONCE_SZ,
                                  sid, sizeof(pox_sess_id),
                                  sig, POX_TEST_CREDS_CRED_LEN, seq, status_out);
}


static size_t raw_payload(uint8_t *buf, size_t cap, const struct pox_path *path,
                          uintptr_t faddr)
{
    tfm_pox_request_fields_t f = {
        .nonce = path->nonce_b, .nonce_len = POX_NONCE_SZ,
        .faddr = (uint32_t)faddr,
        .input = pox_sess_input, .input_len = sizeof(pox_sess_input),
        .session_id = pox_sess_id, .session_id_len = sizeof(pox_sess_id),
        .seq = path->seq_b,
    };
    return tfm_pox_request_payload(buf, cap, &f);
}

#ifdef POX_REQUEST_AUTH
/* The valid request for set B. */
static size_t raw_request(uint8_t *buf, size_t cap, const struct pox_path *path,
                          uintptr_t faddr)
{
    tfm_pox_request_fields_t f = {
        .nonce = path->nonce_b, .nonce_len = POX_NONCE_SZ,
        .faddr = (uint32_t)faddr,
        .input = pox_sess_input, .input_len = sizeof(pox_sess_input),
        .session_id = pox_sess_id, .session_id_len = sizeof(pox_sess_id),
        .seq = path->seq_b,
    };
    return tfm_pox_request_encode(buf, cap, &f, POX_REQ_PROTECTION,
                                  path->sig_b, POX_TEST_CREDS_CRED_LEN);
}

/* Cut the signature/tag to keep bytes; returns the new length. */
static size_t cut_tag(uint8_t *buf, size_t len, size_t keep)
{
    size_t at = len - POX_TEST_CREDS_CRED_LEN - 2u;   /* head: 0x58 nn */

    if (keep < 24u) {
        buf[at] = (uint8_t)(0x40u | keep);
        memmove(&buf[at + 1u], &buf[at + 2u], keep);
        return at + 1u + keep;
    }
    buf[at + 1u] = (uint8_t)keep;
    return at + 2u + keep;
}
#endif

#ifndef POX_REQUEST_AUTH
/* F in RAM: must be refused (no-auth only, where the caller picks
 * the address). */
__ramfunc __attribute__((noinline))
static int ram_function(uint8_t *input, uint32_t input_len,
                        uint8_t *output, uint32_t *output_len)
{
    (void)input_len;
    (void)output_len;
    *output = (uint8_t)(*input + 1);
    return 0;
}

/* Second flash function, target of no-auth S3. */
__attribute__((noinline))
static int sample_function2(uint8_t *input, uint32_t input_len,
                            uint8_t *output, uint32_t *output_len)
{
    (void)input_len;
    (void)output_len;
    *output = (uint8_t)(*input + 2);
    return 0;
}
#endif

psa_status_t pox_security_test(void)
{
    uintptr_t faddr = (uintptr_t)sample_function1;
    unsigned int total = 0, passed = 0;
    psa_status_t ret = PSA_SUCCESS;

    printk("\n=== [2] PoX security test ===\n");
#ifdef POX_REQUEST_AUTH
    printk("threat model: NS caller relays verifier-issued "
           "credentials; secure side must reject anything the "
           "verifier did not authorize for THIS request and THIS "
           "boot.\n");
#else
    printk("no-auth baseline: request authentication compiled OUT. The "
           "same attack relays are sent; each acceptance demonstrates "
           "the exposure the signed request closes.\n");
#endif
    check_creds_faddr(faddr);

    for (size_t p = 0; p < ARRAY_SIZE(pox_paths); p++) {
        const struct pox_path *path = &pox_paths[p];
        struct scenario_result res[24];
        size_t n = 0;
        int status;

        printk("\n--- path: %s ---\n", path->name);

#ifdef POX_REQUEST_AUTH
        /* S1: replay. */
        printk("[S1] replay captured request (nonce reuse), expect: reject\n");
        {
            bool ok = run_expect_reject(path, faddr, path->nonce_a,
                                        pox_sess_id, path->sig_a,
                                        path->seq_a, &status);
            res[n++] = (struct scenario_result){
                "replay captured request", "reject", ok, status, "S1" };
        }

        /* S2: forged signature. */
        printk("[S2] forged verifier signature, expect: reject\n");
        {
            uint8_t bad_sig[POX_TEST_CREDS_CRED_LEN];
            memcpy(bad_sig, path->sig_b, sizeof(bad_sig));
            bad_sig[0] ^= 0x01;
            bool ok = run_expect_reject(path, faddr, path->nonce_b,
                                        pox_sess_id, bad_sig,
                                        path->seq_b, &status);
            /* The same request under the other build's protection: a
             * COSE_Mac0 to an ECDSA build, a COSE_Sign1 to an HMAC one. */
            {
                static uint8_t raw[POX_REQUEST_MAX];
                uint8_t other[TFM_POX_REQUEST_ES256_SIG_LEN];
                tfm_pox_request_fields_t f = {
                    .nonce = path->nonce_b, .nonce_len = POX_NONCE_SZ,
                    .faddr = (uint32_t)faddr,
                    .input = pox_sess_input,
                    .input_len = sizeof(pox_sess_input),
                    .session_id = pox_sess_id,
                    .session_id_len = sizeof(pox_sess_id),
                    .seq = path->seq_b,
                };
                bool mac = (POX_REQ_PROTECTION == TFM_POX_REQUEST_SIGN1_ES256);
                size_t olen = mac ? TFM_POX_REQUEST_HMAC256_TAG_LEN
                                  : TFM_POX_REQUEST_ES256_SIG_LEN;
                for (size_t k = 0; k < olen; k++) {
                    other[k] = path->sig_b[k % POX_TEST_CREDS_CRED_LEN];
                }
                size_t rlen = tfm_pox_request_encode(raw, sizeof(raw), &f,
                        mac ? TFM_POX_REQUEST_MAC0_HMAC256
                            : TFM_POX_REQUEST_SIGN1_ES256, other, olen);
                psa_status_t xs = path->raw_call(raw, rlen);
                printk("  other build's protection: status %d\n", (int)xs);
                ok &= (rlen != 0u && xs != PSA_SUCCESS);
            }
            res[n++] = (struct scenario_result){
                "forged verifier signature", "reject", ok, status, "S2" };
        }

        /* S3: valid credential, different faddr. */
        printk("[S3] valid credential, different faddr (redirection), "
               "expect: reject\n");
        {
            bool ok = run_expect_reject(path, faddr + 4, path->nonce_b,
                                        pox_sess_id, path->sig_b,
                                        path->seq_b, &status);
            res[n++] = (struct scenario_result){
                "authorization redirection (faddr)", "reject", ok, status, "S3" };
        }

        /* S5: session id substitution. */
        printk("[S5] valid credential, altered session id, expect: reject\n");
        {
            uint8_t bad_sid[sizeof(pox_sess_id)];
            memcpy(bad_sid, pox_sess_id, sizeof(bad_sid));
            bad_sid[0] ^= 0x01;
            bool ok = run_expect_reject(path, faddr, path->nonce_b,
                                        bad_sid, path->sig_b,
                                        path->seq_b, &status);
            res[n++] = (struct scenario_result){
                "session-id substitution", "reject", ok, status, "S5" };
        }

        /* S7: bad lengths: tag one short, tag empty (sent raw), session id
         * of 4 bytes. */
        printk("[S7] malformed credentials (bad lengths), expect: reject\n");
        {
            static uint8_t raw[POX_REQUEST_MAX];
            size_t full = raw_request(raw, sizeof(raw), path, faddr);
            bool ok = (full != 0u);
            status = path->raw_call(raw, cut_tag(raw, full, POX_TEST_CREDS_CRED_LEN - 1u));
            ok &= (status != PSA_SUCCESS);
            full = raw_request(raw, sizeof(raw), path, faddr);
            status = path->raw_call(raw, cut_tag(raw, full, 0u));
            ok &= (status != PSA_SUCCESS);
            ok &= run_expect_reject_lens(path, faddr, path->nonce_b,
                                         POX_NONCE_SZ,
                                         pox_sess_id, 4,
                                         path->sig_b, POX_TEST_CREDS_CRED_LEN,
                                         path->seq_b, &status);
            res[n++] = (struct scenario_result){
                "malformed credentials (bad lengths)", "reject",
                ok, status, "S7" };
        }

        /* S4: input substitution. */
        printk("[S4] valid credential, substituted input, expect: reject\n");
        {
            bool ok = run_expect_reject_input(path, faddr, 11,
                                              path->nonce_b, pox_sess_id,
                                              path->sig_b, path->seq_b,
                                              &status);
            res[n++] = (struct scenario_result){
                "input substitution", "reject", ok, status, "S4" };
        }

#else /* !POX_REQUEST_AUTH — no-auth baseline */
        /* NOAUTH-S1: replay, accepted. */
        printk("[S1] replay captured request, expect: accept (no-auth has "
               "no anti-replay)\n");
        {
            bool ok = !run_expect_reject(path, faddr, path->nonce_a,
                                         pox_sess_id, path->sig_a,
                                         path->seq_a, &status);
            res[n++] = (struct scenario_result){
                "replay captured request (no-auth exposure)", "accept",
                ok, status, "S1" };
        }

        /* NOAUTH-S2: forged signature, accepted. */
        printk("[S2] forged verifier signature, expect: accept (no-auth "
               "ignores it)\n");
        {
            uint8_t bad_sig[POX_TEST_CREDS_CRED_LEN];
            memcpy(bad_sig, path->sig_b, sizeof(bad_sig));
            bad_sig[0] ^= 0x01;
            bool ok = !run_expect_reject(path, faddr, path->nonce_b,
                                         pox_sess_id, bad_sig,
                                         path->seq_b, &status);
            res[n++] = (struct scenario_result){
                "forged verifier signature (no-auth exposure)", "accept",
                ok, status, "S2" };
        }

        /* NOAUTH-S3: redirected to sample_function2, accepted. */
        printk("[S3] valid credential, different faddr (redirection), "
               "expect: accept (no-auth has no signed request)\n");
        {
            bool ok = !run_adversary_dump(path, "S3",
                                          (uintptr_t)sample_function2, 10,
                                          path->nonce_b, pox_sess_id,
                                          path->sig_b, path->seq_b, &status);
            res[n++] = (struct scenario_result){
                "authorization redirection (no-auth exposure)", "accept",
                ok, status, "S3" };
        }

        /* NOAUTH-S5: session id substitution, accepted. */
        printk("[S5] altered session id, expect: accept (no-auth has no "
               "signed request)\n");
        {
            uint8_t bad_sid[sizeof(pox_sess_id)];
            memcpy(bad_sid, pox_sess_id, sizeof(bad_sid));
            bad_sid[0] ^= 0x01;
            bool ok = !run_expect_reject(path, faddr, path->nonce_b,
                                         bad_sid, path->sig_b,
                                         path->seq_b, &status);
            res[n++] = (struct scenario_result){
                "session-id substitution (no-auth exposure)", "accept",
                ok, status, "S5" };
        }

        /* NOAUTH-S7: bad lengths the decoder must refuse. */
        printk("[S7] malformed request fields (bad lengths), expect: reject\n");
        {
            static uint8_t long_nonce[65];
            bool ok = true;
            ok &= run_expect_reject_lens(path, faddr, path->nonce_b,
                                         POX_NONCE_SZ,
                                         pox_sess_id, 4,
                                         path->sig_b, POX_TEST_CREDS_CRED_LEN,
                                         path->seq_b, &status);
            ok &= run_expect_reject_lens(path, faddr, path->nonce_b,
                                         POX_NONCE_SZ - 1,
                                         pox_sess_id, sizeof(pox_sess_id),
                                         path->sig_b, POX_TEST_CREDS_CRED_LEN,
                                         path->seq_b, &status);
            ok &= run_expect_reject_lens(path, faddr, long_nonce,
                                         sizeof(long_nonce),
                                         pox_sess_id, sizeof(pox_sess_id),
                                         path->sig_b, POX_TEST_CREDS_CRED_LEN,
                                         path->seq_b, &status);
            res[n++] = (struct scenario_result){
                "malformed request fields (bad lengths)", "reject",
                ok, status, "S7" };
        }

        /* NOAUTH-X1: F in RAM, refused. */
        printk("[X1] function address in RAM, expect: reject\n");
        {
            bool ok = run_expect_reject(path, (uintptr_t)ram_function,
                                        path->nonce_b, pox_sess_id,
                                        path->sig_b, path->seq_b, &status);
            res[n++] = (struct scenario_result){
                "function address in RAM", "reject", ok, status, "X1" };
        }

        /* NOAUTH-X2: input over 64 bytes, refused. */
        printk("[X2] input over 64 bytes, expect: reject\n");
        {
            static uint8_t big_input[65];
            uint8_t  output_bytes[64] = {0};
            uint8_t  token[ATT_MAX_TOKEN_SIZE];
            uint32_t token_sz = ATT_MAX_TOKEN_SIZE;
            psa_status_t err = path->call(faddr,
                                          big_input, sizeof(big_input),
                                          output_bytes, POX_ATTESTED_OUTPUT_LEN,
                                          path->nonce_b, POX_NONCE_SZ,
                                          pox_sess_id, sizeof(pox_sess_id),
                                          path->sig_b, POX_TEST_CREDS_CRED_LEN, path->seq_b,
                                          token, &token_sz);
            status = (int)err;
            res[n++] = (struct scenario_result){
                "input over 64 bytes", "reject",
                err != PSA_SUCCESS, status, "X2" };
        }

        /* NOAUTH-S4: input substitution, accepted (the token shows it). */
        printk("[S4] substituted input, expect: accept (no-auth has no "
               "signed request)\n");
        {
            bool ok = !run_adversary_dump(path, "S4", faddr, 11,
                                          path->nonce_b, pox_sess_id,
                                          path->sig_b, path->seq_b,
                                          &status);
            res[n++] = (struct scenario_result){
                "input substitution (no-auth exposure)", "accept",
                ok, status, "S4" };
        }
#endif /* POX_REQUEST_AUTH */

        /* S8: malformed raw requests. */
        printk("[S8] malformed raw request (secure-side decoder), "
               "expect: reject\n");
        {
            static uint8_t raw[POX_REQUEST_MAX + 8];
            size_t rlen;
            bool ok = true;
            psa_status_t err;

#ifdef POX_REQUEST_AUTH
            /* 1. bare payload, no COSE envelope */
            rlen = raw_payload(raw, sizeof(raw), path, faddr);
            err = path->raw_call(raw, rlen);
            ok &= (err != PSA_SUCCESS);

            /* 2. the retired TLV wire (version 2 header, 1 TLV) */
            {
                static const uint8_t tlv[] = {
                    0x02, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x02, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00,
                    0xAD, 0x06, 0x10, 0x00,
                };
                err = path->raw_call(tlv, sizeof(tlv));
                ok &= (err != PSA_SUCCESS);
            }

            /* 3-5 start from the real request for set B */
            rlen = raw_request(raw, sizeof(raw) - 1, path, faddr);
            /* 3. truncated */
            err = path->raw_call(raw, rlen - 10);
            ok &= (err != PSA_SUCCESS);
            /* 4. one trailing byte */
            raw[rlen] = 0x00;
            err = path->raw_call(raw, rlen + 1);
            ok &= (err != PSA_SUCCESS);
            /* 5. wrong tag: Sign1 (0xD2) and Mac0 (0xD1) swapped */
            raw[0] ^= 0x03;
            err = path->raw_call(raw, rlen);
            ok &= (err != PSA_SUCCESS);
            raw[0] ^= 0x03;
#else
            /* 1. faddr label repeated: payload map with one more entry */
            rlen = raw_payload(raw, sizeof(raw) - 8, path, faddr);
            raw[0] += 1;                                  /* map count + 1 */
            raw[rlen++] = 0x3A;                           /* -75012 */
            raw[rlen++] = 0x00; raw[rlen++] = 0x01;
            raw[rlen++] = 0x25; raw[rlen++] = 0x03;
            raw[rlen++] = 0x01;                           /* faddr 1 */
            err = path->raw_call(raw, rlen);
            ok &= (err != PSA_SUCCESS);

            /* 2. faddr as a byte string */
            {
                static const uint8_t nonce_hdr[] = { 0xA2, 0x0A, 0x58, 0x20 };
                size_t o = 0;
                memcpy(raw, nonce_hdr, sizeof(nonce_hdr)); o += sizeof(nonce_hdr);
                memcpy(raw + o, path->nonce_b, POX_NONCE_SZ); o += POX_NONCE_SZ;
                raw[o++] = 0x3A; raw[o++] = 0x00; raw[o++] = 0x01;
                raw[o++] = 0x25; raw[o++] = 0x03;          /* -75012 */
                raw[o++] = 0x44;                           /* bstr(4) */
                memcpy(raw + o, "\xAD\x06\x10\x00", 4); o += 4;
                err = path->raw_call(raw, o);
                ok &= (err != PSA_SUCCESS);
            }

            /* 3. array instead of a map (major type 4, same count) */
            rlen = raw_payload(raw, sizeof(raw), path, faddr);
            raw[0] = (uint8_t)(0x80 | (raw[0] & 0x1F));
            err = path->raw_call(raw, rlen);
            ok &= (err != PSA_SUCCESS);

            /* 4. truncated map */
            rlen = raw_payload(raw, sizeof(raw), path, faddr);
            err = path->raw_call(raw, rlen - 3);
            ok &= (err != PSA_SUCCESS);

            /* 5. trailing byte after the map */
            rlen = raw_payload(raw, sizeof(raw) - 1, path, faddr);
            raw[rlen] = 0x00;
            err = path->raw_call(raw, rlen + 1);
            ok &= (err != PSA_SUCCESS);
#endif

            status = (int)err;
            res[n++] = (struct scenario_result){
                "malformed raw request (device-side)", "reject",
                ok, status, "S8" };
        }

#ifdef POX_REQUEST_AUTH
        /* S18: a flood of forged requests. Each is rejected at the
         * signature or tag check, before the counter or ITS is touched,
         * so the S9 control that follows (same set) is still served. */
        printk("[S18] flood of %u forged requests, expect: all reject, "
               "then S9 served\n", (unsigned int)POX_FLOOD_N);
        {
            uint8_t bad_sig[POX_TEST_CREDS_CRED_LEN];
            unsigned int rejected = 0;
            timing_t t0, t1;

            /* DWT, not k_cycle_get_32(): SysTick ticks are lost while
             * the secure side runs, so the latter undercounts. */
            timing_init();
            timing_start();
            t0 = timing_counter_get();

            for (unsigned int k = 0; k < POX_FLOOD_N; k++) {
                memcpy(bad_sig, path->sig_b, sizeof(bad_sig));
                bad_sig[k % sizeof(bad_sig)] ^= (uint8_t)(1u << (k % 8u));
                if (run_expect_reject(path, faddr, path->nonce_b,
                                      pox_sess_id, bad_sig, path->seq_b,
                                      &status)) {
                    rejected++;
                }
            }
            t1 = timing_counter_get();
            {
                uint64_t per = timing_cycles_get(&t0, &t1) / POX_FLOOD_N;
                printk("  %u/%u rejected, %llu cycles (%llu us) per request\n",
                       rejected, (unsigned int)POX_FLOOD_N,
                       (unsigned long long)per,
                       (unsigned long long)timing_cycles_to_ns(per) / 1000u);
            }
            res[n++] = (struct scenario_result){
                "flood of forged requests", "reject",
                rejected == POX_FLOOD_N, status, "S18" };
        }
#endif

        /* S9: fresh credential, must be accepted. */
        printk("[S9] fresh valid credential (control), expect: token\n");
        {
            uint8_t  output_bytes[64] = {0};
            uint8_t  token[ATT_MAX_TOKEN_SIZE];
            uint32_t token_sz = ATT_MAX_TOKEN_SIZE;
            int      input_val = 10;
            psa_status_t err = path->call(faddr,
                             (const uint8_t *)&input_val, sizeof(input_val),
                             output_bytes, POX_ATTESTED_OUTPUT_LEN,
                             path->nonce_b, POX_NONCE_SZ,
                             pox_sess_id, sizeof(pox_sess_id),
                             path->sig_b, POX_TEST_CREDS_CRED_LEN, path->seq_b,
                             token, &token_sz);
            res[n++] = (struct scenario_result){
                "fresh valid credential (control)", "token",
                err == PSA_SUCCESS, (int)err, "S9" };
        }

        /* S10-S13: authorized requests whose buffers F could corrupt
         * or that lie outside NS SRAM. The service must refuse to run F. */
        {
            static uint8_t shared[64];
            int input_val = 10;
            /* Bottom of this thread's stack: below SP when F would run. */
            uint8_t *on_stack = (uint8_t *)(__get_PSPLIM() + 64u);
            struct {
                const char *id, *what;
                const uint8_t *in;
                uint8_t *out;
                uint32_t out_len;
            } lay[4] = {
                { "S10", "output on F's NS stack",
                  (const uint8_t *)&input_val, on_stack,
                  POX_ATTESTED_OUTPUT_LEN },
                { "S11", "output overlaps input",
                  shared, shared, POX_ATTESTED_OUTPUT_LEN },
                { "S13", "input on F's NS stack",
                  on_stack, shared, POX_ATTESTED_OUTPUT_LEN },
                /* last: without the check, F's write to flash faults */
                { "S12", "output outside NS SRAM",
                  (const uint8_t *)&input_val, (uint8_t *)pox_sess_id,
                  POX_ATTESTED_OUTPUT_LEN },
            };
            if (lay[1].in == shared) {
                memcpy(shared, &input_val, sizeof(input_val));
            }
            for (unsigned k = 0; k < 4; k++) {
                unsigned set = path->layout + k;
                uint8_t  token[ATT_MAX_TOKEN_SIZE];
                uint32_t token_sz = ATT_MAX_TOKEN_SIZE;

                printk("[%s] %s, expect: reject\n", lay[k].id, lay[k].what);
                /* S13: the authorized input value, placed on F's stack. */
                if (lay[k].in == on_stack) {
                    memcpy(on_stack, &input_val, sizeof(input_val));
                }
                psa_status_t err = path->call(faddr,
                                 lay[k].in, sizeof(input_val),
                                 lay[k].out, lay[k].out_len,
                                 pox_sess_nonce_layout[set], POX_NONCE_SZ,
                                 pox_sess_id, sizeof(pox_sess_id),
#ifdef POX_REQUEST_AUTH
                                 pox_sess_sig_layout[set],
#else
                                 path->sig_b,
#endif
                                 POX_TEST_CREDS_CRED_LEN,
                                 POX_TEST_SEQ_LAYOUT0 + set,
                                 token, &token_sz);
                res[n++] = (struct scenario_result){
                    lay[k].what, "reject", err != PSA_SUCCESS, (int)err,
                    lay[k].id };
            }

            /* S15/S16: no output buffer, so F runs without arguments and
             * its return code is attested. F still runs on this stack:
             * without a stack limit the service must refuse (S15); with
             * it, the request is served (S16, control). */
            for (unsigned k = 4; k < 6; k++) {
                unsigned set = path->layout + k;
                bool no_limit = (k == 4);
                uint8_t  token[ATT_MAX_TOKEN_SIZE];
                uint32_t token_sz = ATT_MAX_TOKEN_SIZE;
                uint32_t lim = __get_PSPLIM();

                printk("[%s] no output buffer, %s, expect: %s\n",
                       no_limit ? "S15" : "S16",
                       no_limit ? "no NS stack limit" : "NS stack limit set",
                       no_limit ? "reject" : "token");
                if (no_limit) {
                    __set_PSPLIM(0u);
                }
                psa_status_t err = path->call(faddr,
                                 (const uint8_t *)&input_val, sizeof(input_val),
                                 NULL, 0u,
                                 pox_sess_nonce_layout[set], POX_NONCE_SZ,
                                 pox_sess_id, sizeof(pox_sess_id),
#ifdef POX_REQUEST_AUTH
                                 pox_sess_sig_layout[set],
#else
                                 path->sig_b,
#endif
                                 POX_TEST_CREDS_CRED_LEN,
                                 POX_TEST_SEQ_LAYOUT0 + set,
                                 token, &token_sz);
                if (no_limit) {
                    __set_PSPLIM(lim);
                }
                res[n++] = no_limit
                    ? (struct scenario_result){
                        "no buffers, no NS stack limit", "reject",
                        err != PSA_SUCCESS, (int)err, "S15" }
                    : (struct scenario_result){
                        "no buffers, NS stack limit (control)", "token",
                        err == PSA_SUCCESS, (int)err, "S16" };
            }

            /* S17: valid buffers, but the stack limit points below NS
             * SRAM, so F's stack would not lie in NS SRAM: reject. A
             * lower limit only loosens the check for this thread. */
            {
                unsigned set = path->layout + 6;
                uint8_t  token[ATT_MAX_TOKEN_SIZE];
                uint32_t token_sz = ATT_MAX_TOKEN_SIZE;
                uint32_t lim = __get_PSPLIM();

                printk("[S17] NS stack limit outside NS SRAM, expect: reject\n");
                __set_PSPLIM(0x100u);
                psa_status_t err = path->call(faddr,
                                 (const uint8_t *)&input_val, sizeof(input_val),
                                 shared, POX_ATTESTED_OUTPUT_LEN,
                                 pox_sess_nonce_layout[set], POX_NONCE_SZ,
                                 pox_sess_id, sizeof(pox_sess_id),
#ifdef POX_REQUEST_AUTH
                                 pox_sess_sig_layout[set],
#else
                                 path->sig_b,
#endif
                                 POX_TEST_CREDS_CRED_LEN,
                                 POX_TEST_SEQ_LAYOUT0 + set,
                                 token, &token_sz);
                __set_PSPLIM(lim);
                res[n++] = (struct scenario_result){
                    "NS stack limit outside NS SRAM", "reject",
                    err != PSA_SUCCESS, (int)err, "S17" };
            }
        }

#if defined(CONFIG_TFM_PARTITION_PLATFORM) && defined(POX_DMA_BLOCK_IOCTL_TEST)
        /* X3: the NSPE must not reach the DMA block ioctls. */
        printk("[X3] NSPE lifts the DMA block, expect: reject\n");
        {
            enum tfm_platform_err_t perr =
                tfm_platform_ioctl(TFM_PLATFORM_IOCTL_POX_DMA_UNBLOCK,
                                   NULL, NULL);
            enum tfm_platform_err_t berr =
                tfm_platform_ioctl(TFM_PLATFORM_IOCTL_POX_DMA_BLOCK,
                                   NULL, NULL);
            bool ok = perr != TFM_PLATFORM_ERR_SUCCESS &&
                      berr != TFM_PLATFORM_ERR_SUCCESS;
            res[n++] = (struct scenario_result){
                "NSPE calls the DMA block ioctls", "reject",
                ok, (int)perr, "X3" };
        }
#endif

#if defined(CONFIG_SOC_LPC55S69_CPU0) && !defined(POX_REQUEST_AUTH)
        /* X4: another bus master (USB device controller) is clocked
         * when the request arrives. The platform cannot stop it, so the
         * request must fail closed with the block's own status, and the
         * next one, with the clock off, must be served. No-auth
         * builds only: an authenticated build would reject the reused
         * credential first. S9 shows the unclocked case. */
        printk("[X4] USB device controller clocked, expect: reject\n");
        {
#define X4_SYSCON_AHBCLKCTRLSET1 (*(volatile uint32_t *)0x40000224UL)
#define X4_SYSCON_AHBCLKCTRLCLR1 (*(volatile uint32_t *)0x40000244UL)
#define X4_USB0_DEV              (1UL << 25)
            uint8_t  output_bytes[64] = {0};
            uint8_t  token[ATT_MAX_TOKEN_SIZE];
            uint32_t token_sz = ATT_MAX_TOKEN_SIZE;
            int      input_val = 10;

            X4_SYSCON_AHBCLKCTRLSET1 = X4_USB0_DEV;
            psa_status_t err = path->call(faddr,
                             (const uint8_t *)&input_val, sizeof(input_val),
                             output_bytes, POX_ATTESTED_OUTPUT_LEN,
                             path->nonce_a, POX_NONCE_SZ,
                             pox_sess_id, sizeof(pox_sess_id),
                             path->sig_a, POX_TEST_CREDS_CRED_LEN, path->seq_a,
                             token, &token_sz);
            X4_SYSCON_AHBCLKCTRLCLR1 = X4_USB0_DEV;
            /* Clock off again: the next request must be served. */
            token_sz = ATT_MAX_TOKEN_SIZE;
            psa_status_t err2 = path->call(faddr,
                             (const uint8_t *)&input_val, sizeof(input_val),
                             output_bytes, POX_ATTESTED_OUTPUT_LEN,
                             path->nonce_a, POX_NONCE_SZ,
                             pox_sess_id, sizeof(pox_sess_id),
                             path->sig_a, POX_TEST_CREDS_CRED_LEN, path->seq_a,
                             token, &token_sz);
            res[n++] = (struct scenario_result){
                "USB clocked: reject; unclocked: token", "reject",
                err == PSA_ERROR_NOT_SUPPORTED && err2 == PSA_SUCCESS,
                (int)err, "X4" };
        }
#endif

        al_dump_log();
        printk("\nresults: %s\n", path->name);
        /* Print in S1..S9, X order. */
        size_t order[ARRAY_SIZE(res)];
        for (size_t i = 0; i < n; i++) {
            order[i] = i;
        }
        for (size_t i = 1; i < n; i++) {
            for (size_t j = i; j > 0 &&
                 strcmp(res[order[j]].id, res[order[j - 1]].id) < 0; j--) {
                size_t t = order[j];
                order[j] = order[j - 1];
                order[j - 1] = t;
            }
        }
        for (size_t k = 0; k < n; k++) {
            size_t i = order[k];
            printk("  [%s] %-42s expect: %-6s status: %4d  %s\n",
                   res[i].id, res[i].what, res[i].expect,
                   res[i].status, res[i].pass ? "PASS" : "FAIL");
            total++;
            if (res[i].pass) {
                passed++;
            } else {
                ret = PSA_ERROR_GENERIC_ERROR;
            }
        }
    }

    /* S6 needs a reboot: keep the tally in RAM that survives a warm
     * reset, reboot, and finish in pox_security_test_after_reboot(). */
    reboot_state.magic  = POX_REBOOT_MAGIC;
    reboot_state.check  = ~POX_REBOOT_MAGIC;
    reboot_state.passed = passed;
    reboot_state.total  = total;
    reboot_state.failed = (ret != PSA_SUCCESS);
    printk("\n=== [2] rebooting for S6 (replay after reboot), %u/%u so far "
           "===\n", passed, total);
    k_msleep(100);   /* let the console drain */
    sys_reboot(SYS_REBOOT_WARM);
    return PSA_ERROR_GENERIC_ERROR;   /* not reached */
}

bool pox_security_test_resume_pending(void)
{
    return reboot_state.magic == POX_REBOOT_MAGIC &&
           reboot_state.check == ~POX_REBOOT_MAGIC;
}

/* S6, after the reboot: the request accepted in the function run
 * (set A) is sent again. The device kept its counter in ITS, so it must
 * reject the request; without that, the counter would restart at 0 and
 * accept it. A fresh request (set R) must still be served. */
psa_status_t pox_security_test_after_reboot(void)
{
    uintptr_t    faddr  = (uintptr_t)sample_function1;
    unsigned int passed = reboot_state.passed;
    unsigned int total  = reboot_state.total;
    psa_status_t ret = reboot_state.failed ? PSA_ERROR_GENERIC_ERROR
                                           : PSA_SUCCESS;

    reboot_state.magic = 0;   /* one resume per run */
    printk("\n=== [2] PoX security test, after reboot ===\n");

    for (size_t p = 0; p < ARRAY_SIZE(pox_paths); p++) {
        const struct pox_path *path = &pox_paths[p];
        uint8_t  output_bytes[64] = {0};
        uint8_t  token[ATT_MAX_TOKEN_SIZE];
        uint32_t token_sz = ATT_MAX_TOKEN_SIZE;
        int      input_val = 10;
        int      status;
        bool     ok;

        printk("\n--- path: %s ---\n", path->name);
#ifdef POX_REQUEST_AUTH
        printk("[S6] replay after reboot, expect: reject, then a fresh "
               "request served\n");
        bool replay_rejected = run_expect_reject(path, faddr, path->nonce_a,
                                                 pox_sess_id, path->sig_a,
                                                 path->seq_a, &status);
        psa_status_t err = path->call(faddr,
                         (const uint8_t *)&input_val, sizeof(input_val),
                         output_bytes, POX_ATTESTED_OUTPUT_LEN,
                         path->nonce_r, POX_NONCE_SZ,
                         pox_sess_id, sizeof(pox_sess_id),
                         path->sig_r, POX_TEST_CREDS_CRED_LEN, path->seq_r,
                         token, &token_sz);
        printk("  replay: status %d; fresh request (seq %u): status %d\n",
               status, (unsigned int)path->seq_r, (int)err);
        ok = replay_rejected && err == PSA_SUCCESS;
        al_dump_log();
        printk("\nresults: %s (after reboot)\n", path->name);
        printk("  [S6] %-42s expect: %-6s status: %4d  %s\n",
               "replay after reboot", "reject", status,
               ok ? "PASS" : "FAIL");
#else
        printk("[S6] replay after reboot, expect: accept (no-auth has no "
               "counter)\n");
        ok = !run_expect_reject(path, faddr, path->nonce_a, pox_sess_id,
                                path->sig_a, path->seq_a, &status);
        (void)output_bytes; (void)token; (void)token_sz; (void)input_val;
        al_dump_log();
        printk("\nresults: %s (after reboot)\n", path->name);
        printk("  [S6] %-42s expect: %-6s status: %4d  %s\n",
               "replay after reboot (no-auth exposure)", "accept", status,
               ok ? "PASS" : "FAIL");
#endif
        total++;
        if (ok) {
            passed++;
        } else {
            ret = PSA_ERROR_GENERIC_ERROR;
        }

        /* S19: the counter query. The device answers with the stored
         * counter (seq_r, accepted just above) under its token key; the
         * host checks the reply (tools/poxtools/resync.py). A forged
         * query gets no reply, and query and request do not pass for
         * each other. */
        {
            static uint8_t q[POX_REQUEST_MAX];
            static uint8_t reply[POX_SEQ_REPLY_MAX];
            size_t  qlen = encode_query(q, sizeof(q), pox_sess_query_sig);
            size_t  rlen = sizeof(reply);
            psa_status_t st;

#if defined(POX_REQUEST_AUTH) && defined(POX_SEQ_QUERY)
            uint8_t bad[POX_TEST_CREDS_CRED_LEN];
            bool    q_ok = (qlen != 0u);

            printk("[S19] counter query, expect: reply with seq %u, forged "
                   "or crossed messages rejected\n",
                   (unsigned int)path->seq_r);
            /* forged query */
            memcpy(bad, pox_sess_query_sig, sizeof(bad));
            bad[0] ^= 0x01u;
            {
                static uint8_t fq[POX_REQUEST_MAX];
                size_t flen = encode_query(fq, sizeof(fq), bad);
                st = path->query_call(fq, flen, reply, &rlen);
                printk("  forged query: status %d\n", (int)st);
                q_ok &= (flen != 0u && st != PSA_SUCCESS && rlen == 0u);
            }
            /* a signed request sent as a query */
            {
                static uint8_t rq[POX_REQUEST_MAX];
                tfm_pox_request_fields_t f = {
                    .nonce = path->nonce_r, .nonce_len = POX_NONCE_SZ,
                    .faddr = (uint32_t)faddr,
                    .input = pox_sess_input,
                    .input_len = sizeof(pox_sess_input),
                    .session_id = pox_sess_id,
                    .session_id_len = sizeof(pox_sess_id),
                    .seq = path->seq_r,
                };
                size_t n = tfm_pox_request_encode(rq, sizeof(rq), &f,
                        POX_REQ_PROTECTION, path->sig_r,
                        POX_TEST_CREDS_CRED_LEN);
                rlen = sizeof(reply);
                st = path->query_call(rq, n, reply, &rlen);
                printk("  request sent as a query: status %d\n", (int)st);
                q_ok &= (n != 0u && st != PSA_SUCCESS);
            }
            /* the query sent as a request */
            st = path->raw_call(q, qlen);
            printk("  query sent as a request: status %d\n", (int)st);
            q_ok &= (st != PSA_SUCCESS);
            /* the query, twice: the same counter both times */
            for (int k = 0; k < 2; k++) {
                rlen = sizeof(reply);
                st = path->query_call(q, qlen, reply, &rlen);
                printk("  query %d: status %d, %u-byte reply\n", k + 1,
                       (int)st, (unsigned int)rlen);
                q_ok &= (st == PSA_SUCCESS && rlen != 0u);
                if (st == PSA_SUCCESS) {
                    print_reply(k == 0 ? path->tag
                                       : (path->tag[0] == 'A' ? "A2" : "B2"),
                                reply, rlen);
                }
            }
            printk("  [S19] %-42s expect: %-6s status: %4d  %s\n",
                   "counter query (reply checked on the host)", "reply",
                   (int)st, q_ok ? "PASS" : "FAIL");
#else
            printk("[S19] counter query, expect: not supported (not "
                   "built: POX_SEQ_QUERY, needs request auth)\n");
            st = path->query_call(q, qlen, reply, &rlen);
            bool q_ok = (st == PSA_ERROR_NOT_SUPPORTED);
            printk("  [S19] %-42s expect: %-6s status: %4d  %s\n",
                   "counter query (not built: not supported)", "unsup",
                   (int)st, q_ok ? "PASS" : "FAIL");
#endif
            total++;
            if (q_ok) {
                passed++;
            } else {
                ret = PSA_ERROR_GENERIC_ERROR;
            }
        }
    }

    printk("\n=== [2] PoX security test: %u/%u scenarios passed ===\n",
           passed, total);
    return ret;
}
