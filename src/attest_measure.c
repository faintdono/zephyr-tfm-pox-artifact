/*
 * Case study (POX_CASE_STUDY): F hashes the start of the NS image with
 * SHA-256 and the token attests the 32-byte digest. Uses NS mbedTLS:
 * F must not call back into the Secure world.
 */

#ifdef POX_CASE_STUDY

#include <zephyr/kernel.h>
#include <zephyr/devicetree.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <mbedtls/sha256.h>

#define NS_SLOT_NODE   DT_CHOSEN(zephyr_code_partition)
#define NS_SLOT_ADDR   ((const uint8_t *)DT_REG_ADDR(NS_SLOT_NODE))
#define MEASURE_LEN    4096u

int sample_function1(uint8_t *input, uint32_t input_len,
                     uint8_t *output, uint32_t *output_len)
{
    uint8_t digest[32];

    ARG_UNUSED(input);
    ARG_UNUSED(input_len);

    if (output == NULL) {
        return -1;
    }

    if (mbedtls_sha256(NS_SLOT_ADDR, MEASURE_LEN, digest, 0) != 0) {
        return -3;
    }

    memcpy(output, digest, sizeof(digest));

    /* output_len is Secure memory: never dereference. */
    ARG_UNUSED(output_len);

#ifndef POX_RUN_BENCHMARK
    printf("attested measurement: SHA-256(NS image @ %p, %u bytes)\n",
           (const void *)NS_SLOT_ADDR, (unsigned int)MEASURE_LEN);
    printf("  digest  = ");
    for (int i = 0; i < 32; i++) {
        printf("%02X", digest[i]);
    }
    printf("\n  attested claim = %u bytes (full digest)\n",
           (unsigned int)sizeof(digest));
#endif
    return 0;
}

#endif /* POX_CASE_STUDY */
