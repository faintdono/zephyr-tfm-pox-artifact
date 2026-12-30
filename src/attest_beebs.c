/*
 * BEEBS kernels as the attested function (POX_BEEBS): prime, crc32 or
 * search (third_party/beebs, GPL-3.0), the set TRACES evaluates.
 * Output: [0..3] benchmark() result, [4..7] verify_benchmark().
 */

#ifdef POX_BEEBS

#include <stdint.h>
#include <string.h>

#include "support.h"

void initialise_benchmark(void);

int sample_function1(uint8_t *input, uint32_t input_len,
                     uint8_t *output, uint32_t *output_len)
{
    (void)input;
    (void)input_len;
    /* output_len is Secure memory: never dereference. */
    (void)output_len;

    if (output == NULL) {
        return -1;
    }

    initialise_benchmark();
    int32_t r  = (int32_t)benchmark();
    int32_t ok = (int32_t)verify_benchmark((int)r);

    memcpy(output, &r, sizeof(r));
    memcpy(output + sizeof(r), &ok, sizeof(ok));
    return 0;
}

#endif /* POX_BEEBS */
