/* See dma_probe.h. DMA0 is driven through its NS registers directly. */

#include "dma_probe.h"

#ifdef POX_DMA_PROBE

#include <zephyr/kernel.h>
#include <zephyr/timing/timing.h>
#include <string.h>

#include "psa_attestation.h"
#include "tfm_attest_iat_defs.h"   /* IAT_POX_OUT */
#include "tfm_pox_request.h"

#if !defined(CONFIG_SOC_LPC55S69_CPU0)
#error "POX_DMA_PROBE drives the LPC55S69's DMA0: build with --hw"
#endif
#ifdef POX_REQUEST_AUTH
#error "POX_DMA_PROBE sends unauthenticated requests: build with --no-auth"
#endif

#define POX_DMA_PROBE_SPIN_US  2000u
#define PROBE_PATTERN          0xEEu
#define PROBE_INPUT            0x41u   /* F returns input + 1 = 0x42 */

/* LPC55S69 Non-secure aliases (UM11126). */
#define SYSCON_NS              0x40000000UL
#define SYSCON_PRESETCTRLCLR0  (*(volatile uint32_t *)(SYSCON_NS + 0x140))
#define SYSCON_AHBCLKCTRLSET0  (*(volatile uint32_t *)(SYSCON_NS + 0x220))
#define SYSCON_DMA0_BIT        (1UL << 20)

#define DMA0_NS                0x40082000UL
#define DMA_REG(off)           (*(volatile uint32_t *)(DMA0_NS + (off)))
#define DMA_CTRL               DMA_REG(0x000)
#define DMA_SRAMBASE           DMA_REG(0x008)
#define DMA_ENABLESET0         DMA_REG(0x020)
#define DMA_BUSY0              DMA_REG(0x038)
#define DMA_CH0_CFG            DMA_REG(0x400)
#define DMA_CH0_XFERCFG        DMA_REG(0x408)

/* XFERCFG: self-linked descriptor, the channel never stops. */
#define XFER_LOOP              ((1u << 0) | (1u << 1) | (1u << 2) | \
                                ((1024u - 1u) << 16))

struct dma_desc {
    uint32_t xfercfg;
    uint32_t src_end;
    uint32_t dst_end;
    uint32_t link;
};

static struct dma_desc desc_table[1] __aligned(512);
static struct dma_desc desc_reload __aligned(16);
static const uint8_t pattern = PROBE_PATTERN;

volatile uint8_t dma_probe_target;
volatile uint8_t dma_probe_seen;

void dma_probe_spin(void)
{
    const uint64_t want = ((uint64_t)timing_freq_get() * POX_DMA_PROBE_SPIN_US)
                          / 1000000u;
    timing_t c0 = timing_counter_get();
    timing_t c1;

    do {
        c1 = timing_counter_get();
    } while (timing_cycles_get(&c0, &c1) < want);
}

static void dma_arm_loop(void)
{
    SYSCON_AHBCLKCTRLSET0 = SYSCON_DMA0_BIT;
    SYSCON_PRESETCTRLCLR0 = SYSCON_DMA0_BIT;

    desc_reload = (struct dma_desc){
        .xfercfg = XFER_LOOP,
        .src_end = (uint32_t)(uintptr_t)&pattern,
        .dst_end = (uint32_t)(uintptr_t)&dma_probe_target,
        .link    = (uint32_t)(uintptr_t)&desc_reload,
    };
    desc_table[0] = desc_reload;
    desc_table[0].xfercfg = 0u;          /* reserved in the channel table */

    DMA_CTRL = 1u;
    DMA_SRAMBASE = (uint32_t)(uintptr_t)desc_table;
    DMA_CH0_CFG = 0u;                    /* memory to memory, no HW trigger */
    DMA_ENABLESET0 = 1u;
    DMA_CH0_XFERCFG = XFER_LOOP;         /* SWTRIG: starts now */
}

/* Is the loop writing? Clear the byte and see whether it comes back. */
static bool dma_running(void)
{
    dma_probe_target = 0u;
    dma_probe_spin();
    return dma_probe_target == PROBE_PATTERN;
}

/* CBOR head for a (possibly negative) integer label. */
static size_t cbor_int(uint8_t *out, int32_t v)
{
    uint8_t  major = (v < 0) ? 0x20u : 0x00u;
    uint32_t u = (v < 0) ? (uint32_t)(-1 - v) : (uint32_t)v;

    if (u < 24u) {
        out[0] = major | (uint8_t)u;
        return 1;
    }
    if (u <= 0xFFu) {
        out[0] = major | 24u; out[1] = (uint8_t)u;
        return 2;
    }
    if (u <= 0xFFFFu) {
        out[0] = major | 25u; out[1] = (uint8_t)(u >> 8); out[2] = (uint8_t)u;
        return 3;
    }
    out[0] = major | 26u;
    out[1] = (uint8_t)(u >> 24); out[2] = (uint8_t)(u >> 16);
    out[3] = (uint8_t)(u >> 8);  out[4] = (uint8_t)u;
    return 5;
}

/* The one-byte output claim (IAT_POX_OUT => h'xx') in a token, or -1. */
static int token_output(const uint8_t *tok, uint32_t len)
{
    uint8_t key[6];
    size_t  k = cbor_int(key, IAT_POX_OUT);

    key[k++] = 0x41u;                    /* byte string of length 1 */
    for (uint32_t i = 0; i + k < len; i++) {
        if (memcmp(&tok[i], key, k) == 0) {
            return tok[i + k];
        }
    }
    return -1;
}

typedef psa_status_t (*probe_call_t)(const uint8_t *, uint32_t,
                                     const uint8_t *, uint32_t,
                                     uint8_t *, uint32_t,
                                     uint8_t *, uint32_t *);

static const struct {
    const char  *name;
    probe_call_t call;
} paths[] = {
#ifdef CONFIG_TFM_PARTITION_PROOF_OF_EXECUTION
    { "PoX, dedicated partition (A)", att_get_pox_standalone },
#endif
#ifdef CONFIG_TFM_PARTITION_ATTESTATION_POX
    { "PoX, IA extension (B)", att_get_pox },
#endif
};

int dma_probe_run(void)
{
    const uint8_t expect = PROBE_INPUT + 1u;
    uint8_t  in = PROBE_INPUT;
    uint32_t out_len = 1u;
    int      bad = 0;

    timing_init();
    timing_start();

    printk("\n=== DMA probe: DMA0 loops 0x%02X into F's output ===\n",
           PROBE_PATTERN);
    dma_arm_loop();
    if (!dma_running()) {
        printk("PROBE BROKEN: the DMA loop does not write\n");
        return -1;
    }

    dma_probe_seen = 0u;
    (void)sample_function1(&in, 1u, (uint8_t *)&dma_probe_target, &out_len);
    printk("direct (control)              : F saw 0x%02X  (attack live if 0x%02X)\n",
           dma_probe_seen, PROBE_PATTERN);
    if (dma_probe_seen != PROBE_PATTERN) {
        printk("PROBE BROKEN: F's output was not overwritten\n");
        return -1;
    }

    for (size_t p = 0; p < ARRAY_SIZE(paths); p++) {
        static uint8_t token[ATT_MAX_TOKEN_SIZE];
        uint32_t token_len = sizeof(token);
        uint8_t  nonce[32];

        for (size_t i = 0; i < sizeof(nonce); i++) {
            nonce[i] = (uint8_t)(0xA5u ^ (p << 4) ^ i);
        }
        static uint8_t req[POX_REQUEST_MAX];
        tfm_pox_request_fields_t f = {
            .nonce = nonce, .nonce_len = sizeof(nonce),
            .faddr = (uint32_t)(uintptr_t)sample_function1,
            .input = &in, .input_len = 1u,
        };
        size_t req_len = tfm_pox_request_encode(req, sizeof(req), &f,
                                                TFM_POX_REQUEST_UNPROTECTED,
                                                NULL, 0u);

        dma_probe_seen = 0u;
        psa_status_t st = paths[p].call(req, (uint32_t)req_len,
                                        &in, 1u,
                                        (uint8_t *)&dma_probe_target, 1u,
                                        token, &token_len);
        uint8_t seen = dma_probe_seen;
        int     claim = (st == PSA_SUCCESS) ? token_output(token, token_len) : -1;
        bool    resumed = dma_running();
        bool    ok = (st == PSA_SUCCESS) && seen == expect &&
                     claim == expect && resumed;

        printk("%-30s: status %d, F saw 0x%02X, token output 0x%02X, "
               "DMA resumed after: %s  %s\n",
               paths[p].name, (int)st, seen, claim & 0xFF,
               resumed ? "yes" : "NO", ok ? "BLOCKED" : "NOT BLOCKED");
        bad += ok ? 0 : 1;
    }

    printk("=== DMA probe: %s ===\n", bad ? "DMA NOT BLOCKED" : "DMA blocked on every path");
    return bad ? -1 : 0;
}

#endif /* POX_DMA_PROBE */
