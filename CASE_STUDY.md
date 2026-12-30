# Case Study: On-Demand Firmware Audit of a Deployed Device

A worked deployment scenario for Proof-of-Execution, implemented and
run on commercial silicon (NXP LPCXpresso55S69).

---

## 1. The scenario

An operator runs a fleet of industrial gateways in the field. Each
gateway is physically accessible to third parties — in a cabinet on a
factory floor, a roadside enclosure, a substation. The operator must be
able to answer, at an arbitrary moment and for a specific device:

> *Is this device, right now, running the firmware we approved?*

This is a routine obligation rather than a hypothetical. Regulatory
regimes covering connected industrial equipment increasingly require
evidence of firmware integrity on demand and after incidents, not only
at manufacture. The operator needs an answer that:

1. **is current** — reflects the device's state now, not at last boot,
   which may have been months ago;
2. **was solicited** — produced because the operator asked, at a moment
   the operator chose, so a captured earlier answer is not reusable;
3. **is device-specific** — cannot be produced by a different device, or
   replayed from a healthy one to cover a compromised one;
4. **does not depend on trusting the device's application** — the
   application is exactly what may have been compromised.

## 2. Why platform attestation alone is not enough

Standard PSA initial attestation gives the operator a signed token
containing boot-time measurements. That is strong evidence about *what
was loaded at reset*, and it is the right primitive for onboarding.

It does not answer the question above. The measurements are chosen by
the platform, not the operator; they describe the image at boot, not
the device now; and the token can be requested by any non-secure code,
so an attacker who controls the application can request one whenever it
suits them and replay it later. Nothing in the token records *who asked
for it, or when*.

The gap is **authorization**. The operator wants to direct the device to
perform a specific measurement, at a time of the operator's choosing,
and receive evidence bound to that request. That is what PoX adds:

| | Plain attestation | Proof of Execution |
|---|---|---|
| What is measured | fixed at boot, platform-chosen | a function the verifier names |
| When | whenever NS asks | only when the verifier authorizes |
| Freshness | challenge only | challenge + anti-replay (sequence number kept in ITS) |
| Replayable by the app? | yes | no — one authorization, one use |
| Binds the request? | no | yes — signed transcript in the token |

## 3. What we implemented

The attested function performs the measurement the operator wants: a
SHA-256 over the device's own non-secure firmware image.

```
src/attest_measure.c    sample_function1() → SHA-256(NS image, 4 KiB)
```

The token the device returns then supports exactly the claim the
scenario needs:

> *this device*, in *this boot session*, under a *fresh authorization
> issued by this operator*, measured its own firmware and obtained
> *this* digest.

Nothing about the measurement is chosen or timed by the device.

## 4. The exchange, as it actually runs

Executed on the LPC55S69 with `tools/pox demo --hw --case`.

**Step 1 — the operator issues an authorization.** The verifier signs a
transcript binding the target function's address, a fresh nonce, the
session, and the device's current boot epoch, using a key the device
holds only the public half of.

```
transcript version : v2   (former nonce-ring build; current builds use version 3)
bound function     : sample_function1 @ 0x000310ED
bound boot epoch   : 1
```

**Step 2 — the device verifies the authorization before acting.** TF-M
checks the signature and the anti-replay state inside the secure world.
Only then does it invoke the named function through `ns_execute`.

**Step 3 — the device measures itself and returns signed evidence.**

```
attested measurement: SHA-256(NS image @ 0x30000, 4096 bytes)
  digest  = 20E9BF1DD3ECDFC155969D4854E6E1AAA712B65AD03476941D7095D0671569EF
  attested claim = 32 bytes (full digest)
```

**Step 4 — the operator verifies offline.** The returned token is
checked against the device attestation key, and its challenge,
function address and input are compared with the request the operator
sent — so the operator confirms the device answered *this* request,
not a replayed one.

```
COSE_Sign1 signature ......... OK (device attestation key)
claim formats ................ OK
function address, input ...... OK (match the request)
RESULT: VERIFIED
```

Both PoX deployments were exercised in the same run and returned
identical claims — a useful cross-check, since they are independent
implementations of the same contract:

| Token | `faddr` | `exec_output` |
|---|---|---|
| `token_att.cbor` | `0x000310ED` | `0x20` |
| `token_standalone.cbor` | `0x000310ED` | `0x20` |

## 5. The adversary, in the same run

The scenario's threat model is an attacker who controls the gateway's
non-secure application. The device's own test suite exercises exactly
that adversary against both paths, and rejects all of it — **16/16, no
false rejections**:

| Attack | Outcome |
|---|---|
| Replay a captured authorization | rejected (−133) |
| Forge the operator's signature | rejected (−133) |
| Redirect the grant to a different function | rejected (−133) |
| Substitute another session's identity | rejected (−133) |
| Malformed credentials | rejected (−132) |
| Reuse an authorization from before a reboot | rejected (−133) |
| Hand-crafted malformed wire request | rejected (−135) |
| A fresh, valid authorization (control) | token issued |

The redirection and cross-boot cases matter most for this scenario. The
first stops an attacker pointing a legitimate grant at a function that
returns a convenient answer; the second stops a compromised device
re-presenting evidence gathered when it was healthy. Both were also
observed firing unprompted during hardware bring-up, which is stronger
evidence than a contrived test: credentials from one boot stopped
validating on the next, and credentials signed for one build were
rejected by another.

For contrast, the same suite against a build with session authentication
compiled out **accepts** replay, forgery and session substitution. That
is the baseline this design exists to close.

## 6. What deployment would require

The demonstration uses development keys and a demonstration-width claim.
A real deployment needs:

- **Real keys.** All keys here are public test vectors (RFC 6979 P-256,
  TF-M dummy IAK), accepted only because `POX_ALLOW_PLACEHOLDER_KEY` is
  on. Production requires provisioning a real operator verification key
  and device attestation key, and dropping that flag.
- ~~**A wider output claim.**~~ **Done (2026-08-11).** The token signs
  the full 32-byte digest as the `IAT_POX_OUT` byte string, on both
  deployment paths, verified in the CBOR: `3A 00 01 25 04 58 20` then
  the digest. Tokens grew from 644/642 B to 674/676 B. A substituted
  image no longer passes on a 1/256 chance; this is now an integrity
  check rather than an illustration of one.
- **Coverage of the whole image.** We measure 4 KiB; a real audit
  measures the full slot, at proportionally higher cost.
- **Verifier-side session state.** The operator must track per-device
  sessions and sequence numbers to issue valid authorizations (the
  build used here also bound a boot epoch; current builds keep the
  sequence number in ITS instead); the sequence number gives a replay guarantee with no
  bounded window.

## 7. What the case study taught us

**The attested function cannot call back into the secure world.** Our
first implementation measured the image with `psa_hash_compute()` — a
PSA crypto *service*. On hardware the device reset mid-call, every time.
`sample_function1` is invoked *by* the secure world through
`ns_execute`, so it runs in a borrowed context while a secure service
call is still in flight; calling a secure service from there re-enters
TF-M while the PoX partition is blocked awaiting the callback.

The failure presents misleadingly: the reset advances the boot epoch, so
the *next* boot rejects the credentials with −133, which looks like a
credential problem and is not one. Re-implementing against the
non-secure mbedTLS build resolved it.

This bounds what PoX can attest. The attested workload may use
non-secure resources freely, but any secure-world service it needs must
be invoked before the PoX call or supplied by the secure side. Workloads
whose value depends on sealed storage or secure key operations cannot
simply call for them from inside the attested function.

**The protocol imposes no workload-dependent penalty.** Substituting the
real measurement for the benchmark's trivial function — a 27,000×
heavier workload — raised each PoX path by ~603 k cycles, matching the
workload's own cost to within 1.4 % on both paths. The measurement is
0.61 % of a request; the rest is the authorization check. A deployer can
therefore budget PoX as *protocol cost + whatever the attested work
costs*, with no cross-term. (Figures in `results/archive/RESULTS.md` §7b.)

## 8. Reproducing it

```sh
tools/pox demo --hw --case            # request authentication
tools/pox demo --hw --case --no-auth  # baseline: the same attacks succeed
tools/pox demo --hw --case -v       # full decoded claim set
```

Drop `--hw` to run the same exchange under QEMU. Artifacts:
`build/demo.log`, `build/tokens/token_*.cbor`.

## Appendix: why measure firmware rather than a sensor

An obvious alternative attested workload is a sensor reading — attested
telemetry, where an operator needs assurance that a reported value
genuinely came from a specific device at a specific time rather than
being fabricated by a compromised application. That is a legitimate PoX
scenario, but it is a *weaker* one, and the reason is worth stating.

A sensor value enters the attested function from somewhere. If that
somewhere sits outside the TCB — a peripheral on a second core, a
device on a shared bus, a co-processor publishing through shared memory
— then the token proves what the attested function *read*, not that the
reading was honest. The proof stops at the TCB boundary, and everything
beyond it is assumption.

Measuring the device's own firmware avoids this: the measured object is
the code the prover is running, the hash is computed inside the
measured path, and nothing outside the TCB supplies the value. The
chain from authorization to claim has no external link.

This also bounds how a deployment should choose its attested workload:
prefer data the attested function can derive itself over data it must
be handed. Where telemetry genuinely must be attested, the sensor's
trust relationship has to be argued separately — PoX does not extend
the TCB to cover it.

(The LPC55S69 does have a die-temperature sensor. Zephyr's
`nxp_lpadc_temp40` driver does not build for this part — it expects
`FSL_FEATURE_LPADC_TEMP_PARAMETER_A`, while the LPC55S69 HAL defines
only chip-revision-qualified names such as `..._A_CHIP_REV_0A` — so the
comparison above is a design argument, not a measured one.)
