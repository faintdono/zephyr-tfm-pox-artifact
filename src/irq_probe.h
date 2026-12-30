/*
 * Are NS interrupts serviced while F runs? Counts NS ticks during F
 * called directly (control) and through PoX. direct > 0 and pox == 0:
 * masked; pox > 0: preemptible; direct == 0: probe broken.
 */

#ifndef POX_IRQ_PROBE_H
#define POX_IRQ_PROBE_H

#ifdef POX_IRQ_PROBE

#include <stdint.h>

/* Incremented from a 1 ms Non-secure timer ISR. */
extern volatile uint32_t irq_probe_ticks;

extern volatile uint32_t irq_probe_last_delta;   /* ticks during the call */
extern volatile uint32_t irq_probe_last_cycles;  /* DWT cycles for the call */

/* Longest gap between two serviced NS interrupts. */
extern volatile uint32_t irq_probe_max_gap_cycles;

void irq_probe_init(void);

void irq_probe_spin(void);

void irq_probe_report(const char *label);

/* Bracket whole secure calls. */
void irq_probe_call_begin(void);
void irq_probe_call_end(void);
void irq_probe_report_call(const char *label);

#endif /* POX_IRQ_PROBE */
#endif /* POX_IRQ_PROBE_H */
