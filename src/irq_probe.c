/* See irq_probe.h. */

#include "irq_probe.h"

#ifdef POX_IRQ_PROBE

#include <zephyr/kernel.h>
#include <zephyr/timing/timing.h>
#include <stdio.h>
#include <stdbool.h>

#ifndef POX_IRQ_PROBE_MS
#define POX_IRQ_PROBE_MS 20
#endif

volatile uint32_t irq_probe_ticks;
volatile uint32_t irq_probe_last_delta;
volatile uint32_t irq_probe_last_cycles;

/* Longest gap between serviced NS interrupts (a count cannot show
 * a blackout's length). */
static timing_t last_tick_c;
static bool     last_tick_valid;
volatile uint32_t irq_probe_max_gap_cycles;

static void probe_tick(struct k_timer *t)
{
    timing_t now = timing_counter_get();

    ARG_UNUSED(t);
    irq_probe_ticks++;      /* runs in the Non-secure timer ISR */

    if (last_tick_valid) {
        uint32_t gap = (uint32_t)timing_cycles_get(&last_tick_c, &now);

        if (gap > irq_probe_max_gap_cycles) {
            irq_probe_max_gap_cycles = gap;
        }
    }
    last_tick_c = now;
    last_tick_valid = true;
}

K_TIMER_DEFINE(probe_timer, probe_tick, NULL);

void irq_probe_init(void)
{
    timing_init();
    timing_start();
    irq_probe_ticks = 0u;
    irq_probe_max_gap_cycles = 0u;
    last_tick_valid = false;
    k_timer_start(&probe_timer, K_MSEC(1), K_MSEC(1));
    k_sleep(K_MSEC(10));
    printf("[probe] timer warmup: %u ticks in 10 ms\n",
           (unsigned int)irq_probe_ticks);
}

void irq_probe_spin(void)
{
    /* DWT busy-wait: unaffected by interrupt masking. */
    const uint64_t want = ((uint64_t)timing_freq_get() * POX_IRQ_PROBE_MS)
                          / 1000u;
    uint32_t t0 = irq_probe_ticks;
    timing_t c0 = timing_counter_get();
    timing_t c1;

    do {
        c1 = timing_counter_get();
    } while (timing_cycles_get(&c0, &c1) < want);

    irq_probe_last_cycles = (uint32_t)timing_cycles_get(&c0, &c1);
    irq_probe_last_delta  = irq_probe_ticks - t0;
}

static uint32_t call_t0, call_delta;
static timing_t call_c0;
static uint32_t call_cycles;

void irq_probe_call_begin(void)
{
    call_t0 = irq_probe_ticks;
    call_c0 = timing_counter_get();
}

void irq_probe_call_end(void)
{
    timing_t c1 = timing_counter_get();

    call_cycles = (uint32_t)timing_cycles_get(&call_c0, &c1);
    call_delta  = irq_probe_ticks - call_t0;
}

void irq_probe_report_call(const char *label)
{
    uint32_t mhz = (uint32_t)(timing_freq_get() / 1000000u);
    uint32_t ms  = mhz ? (call_cycles / (mhz * 1000u)) : 0u;

    uint32_t gap = irq_probe_max_gap_cycles;

    printf("[probe] %-22s ns_irqs=%-4u  elapsed=%u cycles (%u ms), "
           "expected~%u, max_ns_irq_gap=%u cycles (%u ms)\n",
           label,
           (unsigned int)call_delta,
           (unsigned int)call_cycles,
           (unsigned int)ms,
           (unsigned int)ms,
           (unsigned int)gap,
           (unsigned int)(mhz ? (gap / (mhz * 1000u)) : 0u));
}

void irq_probe_report(const char *label)
{
    uint32_t mhz = (uint32_t)(timing_freq_get() / 1000000u);
    uint32_t cyc = irq_probe_last_cycles;

    printf("[probe] %-22s ns_irqs=%-4u  spin=%u cycles (%u ms @ %u MHz)\n",
           label,
           (unsigned int)irq_probe_last_delta,
           (unsigned int)cyc,
           (unsigned int)(mhz ? (cyc / (mhz * 1000u)) : 0u),
           (unsigned int)mhz);
}

#endif /* POX_IRQ_PROBE */
