/*
 * Can NSPE-armed DMA rewrite F's output during a PoX request? Arms a
 * self-reloading DMA0 loop writing 0xEE into F's output byte, then
 * runs F directly (control) and through each PoX path, and checks DMA0
 * runs again afterwards. LPC55S69, no-auth builds only.
 */

#ifndef POX_DMA_PROBE_H
#define POX_DMA_PROBE_H

#ifdef POX_DMA_PROBE

#include <stdint.h>

/* The byte the DMA loop overwrites; F's output buffer in the probe. */
extern volatile uint8_t dma_probe_target;

extern volatile uint8_t dma_probe_seen;

void dma_probe_spin(void);

/** Run the probe. 0 = all as expected. */
int dma_probe_run(void);

#endif /* POX_DMA_PROBE */

#endif /* POX_DMA_PROBE_H */
