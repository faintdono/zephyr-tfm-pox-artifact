/* NS-side PoX test suite. */

#ifndef POX_TEST_H
#define POX_TEST_H

#include <stdbool.h>
#include "psa/error.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Run sample_function1 through every enabled PoX path. */
psa_status_t pox_function_run(void);

/* Security scenarios; run after pox_function_run(). Ends with a warm
 * reboot for S6 and does not return on success. */
psa_status_t pox_security_test(void);

/* True on the boot after that reboot. */
bool pox_security_test_resume_pending(void);

/* S6 and the final tally, on the boot after the reboot. */
psa_status_t pox_security_test_after_reboot(void);

#ifdef __cplusplus
}
#endif

#endif /* POX_TEST_H */
