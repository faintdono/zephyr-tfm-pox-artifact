/* Request envelope for this build: bare map (no auth), COSE_Mac0
 * (POX_SYMMETRIC) or COSE_Sign1. */

#ifndef POX_REQUEST_PROT_H
#define POX_REQUEST_PROT_H

#include "tfm_pox_request.h"

#if !defined(POX_REQUEST_AUTH)
#define POX_REQ_PROTECTION TFM_POX_REQUEST_UNPROTECTED
#elif defined(POX_SYMMETRIC)
#define POX_REQ_PROTECTION TFM_POX_REQUEST_MAC0_HMAC256
#else
#define POX_REQ_PROTECTION TFM_POX_REQUEST_SIGN1_ES256
#endif

#endif /* POX_REQUEST_PROT_H */
