#
# Copyright (c) 2021 Nordic Semiconductor ASA
#
# SPDX-License-Identifier: Apache-2.0
#

cmake_minimum_required(VERSION 3.20.0)

if(POX_RUN_BENCHMARK)
  list(APPEND EXTRA_CONF_FILE ${CMAKE_CURRENT_SOURCE_DIR}/conf/bench.conf)
endif()

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})

# Request authentication (verifier-signed requests). Turn it OFF to
# build the no-auth baseline and isolate its cost by differencing runs:
#   west build -p auto -b mps2/an521/cpu0/ns . -- -DPOX_REQUEST_AUTH=OFF
# The no-auth build sends the bare CBOR payload map (no COSE envelope,
# no signature or tag) and the secure side skips the verify and the
# sequence check, so the delta vs the default build is the
# authentication cost including its extra request bytes.
#
# The signed request binds a sequence number that the device stores in
# ITS before it runs F, so a captured request is rejected also after a
# reboot. Test credentials come from tools/pox sign (a freshly flashed
# device starts at sequence 0).
option(POX_REQUEST_AUTH
       "Enable PoX request authentication in TF-M" ON)

# Optional counter query (TF-M POX_SEQ_QUERY): a Verifier that lost its
# counter asks the device for the stored one. Needs POX_REQUEST_AUTH.
option(POX_SEQ_QUERY
       "Build the PoX counter query (TFM_*_GET_POX_SEQ)" OFF)

# Peak-RAM measurement: pre-fill partition stacks with 0xdeadbeef at
# boot (upstream TF-M feature, config_base.cmake). Fill happens once at
# partition init, so latency numbers are unaffected; still OFF by
# default so footprint numbers match the shipped configuration.
# Measure with tools/pox ram after a -DPOX_STACK_WATERMARKS=ON run.
option(POX_STACK_WATERMARKS
       "Watermark TF-M partition stacks for peak-RAM measurement" OFF)

# Make Secure thread-mode execution non-preemptible by Non-secure
# interrupts (TF-M's CONFIG_TFM_SECURE_THREAD_MASK_NS_INTERRUPT, which
# defaults OFF upstream). ns_execute()'s attested-output snapshot is
# only indivisible with this on - see conf/tfm_project_config.h.
# Turning it OFF is for measuring what the stock default costs in
# safety, not a supported configuration.
option(POX_MASK_NS_IRQ
       "Mask NS interrupts during Secure thread execution" ON)
if(POX_MASK_NS_IRQ)
  set(POX_TFM_CONFIG_ARG
      -DPROJECT_CONFIG_HEADER_FILE=${CMAKE_CURRENT_LIST_DIR}/conf/tfm_project_config.h)
else()
  set(POX_TFM_CONFIG_ARG "")
  message(WARNING
    "POX_MASK_NS_IRQ=OFF: NS interrupts can preempt Secure thread code, "
    "so the attested-output snapshot in ns_execute() is racy. "
    "Research builds only.")
endif()

# Symmetric build: HMAC-SHA256 instead of ECDSA P-256 everywhere.
#  - Initial Attestation protects its tokens with COSE_Mac0 under a
#    symmetric IAK (TF-M SYMMETRIC_INITIAL_ATTESTATION): iat, att_pox.
#  - The dedicated partition protects its own token with COSE_Mac0
#    under a symmetric PoX key: pox_standalone.
#  - With request authentication, the Verifier sends each request as a
#    COSE_Mac0 (HMAC-SHA256) under a key it shares with the device, on
#    both paths. TF-M derives the PoX token and request choices from
#    SYMMETRIC_INITIAL_ATTESTATION, so one option switches everything.
# The Verifier then holds every key, so it could forge tokens, third
# parties cannot check them, and the device must keep the request key
# secret.
# DMA blocking (TF-M POX_DMA_BLOCK): the Platform service stops every
# NSPE-programmable DMA engine for the whole of each PoX request, because
# a DMA transfer the NSPE armed beforehand could otherwise rewrite F's
# input or output while F runs. OFF only to reproduce that attack with
# the DMA probe (POX_DMA_PROBE); the default is the only safe setting.
option(POX_DMA_BLOCK
       "Block NSPE-programmable DMA during each PoX request" ON)
if(NOT POX_DMA_BLOCK)
  message(WARNING
    "POX_DMA_BLOCK=OFF: an NSPE-armed DMA transfer can rewrite F's input "
    "or output during a PoX request. Research builds only.")
endif()

option(POX_SYMMETRIC
       "HMAC-SHA256 instead of ECDSA for tokens and request authentication" OFF)

# The dedicated partition signs its tokens with its own TF-M builtin key
# (held by the Crypto service). ON: it signs with the IAK instead, which
# isolates the cost of keeping a separate key. Measurement builds only.
option(POX_TOKEN_KEY_IAK
       "Dedicated PoX partition signs its tokens with the IAK" OFF)

set_property(TARGET zephyr_property_target
  APPEND PROPERTY TFM_CMAKE_OPTIONS
  -DSYMMETRIC_INITIAL_ATTESTATION=${POX_SYMMETRIC}
  # PoX request authentication (verifier-signed requests). The Zephyr
  # build bypasses TF-M's Kconfig, so the options must be passed here.
  # Two independent flags: standalone PoX partition / attestation-
  # partition PoX path — both follow POX_REQUEST_AUTH above.
  -DPOX_REQUEST_AUTH=${POX_REQUEST_AUTH}
  -DPOX_DMA_BLOCK=${POX_DMA_BLOCK}
  -DPOX_TOKEN_KEY_IAK=${POX_TOKEN_KEY_IAK}
  -DPOX_REQUEST_AUTH_ATT=${POX_REQUEST_AUTH}
  -DPOX_SEQ_QUERY=${POX_SEQ_QUERY}
  # PoX secure-side debug logging. Set OFF for benchmark runs: all
  # [PoX]/[Attest][PoX] log calls compile out, removing UART overhead
  # from the comparison against the unmodified baseline.
  -DPOX_LOG_ENABLE=OFF
  # Token size headroom for the PoX claims: function address, the
  # input (up to 64 bytes), the output and the session claims.
  -DPSA_INITIAL_ATTEST_MAX_TOKEN_SIZE=0x340
  # DEV ONLY: accept the placeholder verifier public key (RFC 6979
  # P-256 test key) in pox_session.c. Remove once a real verifier key
  # is provisioned.
  -DPOX_ALLOW_PLACEHOLDER_KEY=ON
  # Stack watermarking for tools/pox ram (see option above).
  -DCONFIG_TFM_STACK_WATERMARKS=${POX_STACK_WATERMARKS}
  # Project overrides for TF-M's own build-time config. Currently just
  # CONFIG_TFM_SECURE_THREAD_MASK_NS_INTERRUPT, which ns_execute()'s
  # output snapshot depends on for correctness - see the header.
  # POX_MASK_NS_IRQ=OFF drops the override to reproduce TF-M's stock
  # default; research builds only, the default is unsafe for PoX.
  ${POX_TFM_CONFIG_ARG}
)

project(tfm_secure_partition)

# Latency benchmark, run after the tests. Optional so functional and
# security runs stay short (tools/pox build --bench).
option(POX_RUN_BENCHMARK
       "Run the PoX latency benchmark after the tests" OFF)
if(POX_RUN_BENCHMARK)
  target_compile_definitions(app PRIVATE POX_RUN_BENCHMARK)
endif()

# Research probe: count Non-secure interrupts serviced while the
# attested function runs, entered directly vs. through ns_execute().
# Answers whether the Secure BASEPRI raised by
# CONFIG_TFM_SECURE_THREAD_MASK_NS_INTERRUPT also masks NS interrupts
# while the core executes Non-secure code. Off by default: it makes the
# attested function ~20 ms long and would wreck every latency figure.
option(POX_IRQ_PROBE
       "Measure NS interrupt servicing during the attested function" OFF)
if(POX_IRQ_PROBE AND POX_RUN_BENCHMARK)
  message(FATAL_ERROR "POX_IRQ_PROBE makes the attested function ~20 ms; "
                      "it cannot share a build with POX_RUN_BENCHMARK.")
endif()

target_sources(app PRIVATE
  src/main.c
  src/benchmark.c
  src/psa_attestation.c
  src/util_sformat.c
  src/util_app_log.c
  src/irq_probe.c
)

if(POX_IRQ_PROBE)
  target_compile_definitions(app PRIVATE POX_IRQ_PROBE)
endif()

# Research probe: can a DMA transfer the NSPE armed earlier rewrite F's
# output during a PoX request (src/dma_probe.h)? LPC55S69, no-auth only.
option(POX_DMA_PROBE
       "Probe whether NSPE-armed DMA can rewrite F's output during PoX" OFF)
if(POX_DMA_PROBE AND (POX_RUN_BENCHMARK OR POX_IRQ_PROBE))
  message(FATAL_ERROR "POX_DMA_PROBE needs a build of its own.")
endif()
target_sources(app PRIVATE src/dma_probe.c)
if(POX_DMA_PROBE)
  target_compile_definitions(app PRIVATE POX_DMA_PROBE)
endif()

# Milliseconds between CSV report lines; empty disables pacing.
#
# Unpaced, the console outruns a 115200-baud UART and the tail report
# blocks are lost mid-stream. Report-only: report() runs after
# samples[] is filled and every timed region has closed, so this cannot
# perturb a measurement.
set(POX_BENCH_EMIT_PACE_MS "10" CACHE STRING
    "ms between CSV report lines (empty = unpaced)")
if(NOT POX_BENCH_EMIT_PACE_MS STREQUAL "")
  target_compile_definitions(app PRIVATE
      POX_BENCH_EMIT_PACE_MS=${POX_BENCH_EMIT_PACE_MS})
endif()

# pox_test.c is PoX-only end to end (it includes the PoX interface
# headers unconditionally, and those do not exist in an upstream TF-M
# tree). Compile it only when a PoX partition is actually enabled, so
# the same app builds against a pre-PoX baseline for comparison:
#   west build -b <board> . -- -DEXTRA_CONF_FILE=conf/baseline.conf
# with both PoX partitions set to n.
if(CONFIG_TFM_PARTITION_PROOF_OF_EXECUTION OR
   CONFIG_TFM_PARTITION_ATTESTATION_POX)
  target_sources(app PRIVATE src/pox_test.c)
endif()

if(POX_STACK_WATERMARKS)
  # QEMU's memsave reads through the CPU, which must be in the Secure
  # world to see partition stacks: keep issuing secure calls after the
  # benchmark so tools/pox ram can catch one mid-flight.
  target_compile_definitions(app PRIVATE POX_BENCH_RAM_KEEPALIVE)
endif()

# End-to-end case study: the attested function performs a meaningful
# workload instead of incrementing an integer. Swaps sample_function1's
# body only — credential signing binds the same symbol, so every other
# part of the pipeline is unchanged.
#
# src/attest_measure.c computes a SHA-256 over the device's own
# non-secure firmware. Board-agnostic: the measured region's base comes
# from the devicetree, so it follows whatever slot the board defines,
# and it needs no peripheral.
#
#   tools/pox build --case --board lpcxpresso55s69/lpc55s69/cpu0/ns
option(POX_CASE_STUDY
       "Attested function performs a meaningful workload" OFF)
if(POX_CASE_STUDY)
  target_sources(app PRIVATE src/attest_measure.c)
  target_compile_definitions(app PRIVATE POX_CASE_STUDY)
endif()

# BEEBS workloads: one kernel from third_party/beebs (GPL-3.0,
# unmodified) becomes the attested function - see src/attest_beebs.c.
# These are the three BEEBS programs TRACES evaluates on a Cortex-M33.
#
#   tools/pox build --beebs prime|crc32|search \
#       --board lpcxpresso55s69/lpc55s69/cpu0/ns
set(POX_BEEBS "" CACHE STRING
    "BEEBS kernel as attested function: prime, crc32, search, or empty")
if(POX_BEEBS)
  if(POX_CASE_STUDY)
    message(FATAL_ERROR "POX_BEEBS and POX_CASE_STUDY both replace the "
                        "attested function; pick one.")
  endif()
  set(_beebs ${CMAKE_CURRENT_LIST_DIR}/third_party/beebs)
  if(POX_BEEBS STREQUAL "prime")
    set(_beebs_src ${_beebs}/src/prime/libprime.c)
  elseif(POX_BEEBS STREQUAL "crc32")
    set(_beebs_src ${_beebs}/src/crc32/crc_32.c)
  elseif(POX_BEEBS STREQUAL "search")
    set(_beebs_src ${_beebs}/src/sglib-arraybinsearch/arraybinsearch.c)
  else()
    message(FATAL_ERROR
      "POX_BEEBS must be prime, crc32, or search (got '${POX_BEEBS}')")
  endif()
  target_sources(app PRIVATE src/attest_beebs.c ${_beebs_src})
  target_include_directories(app PRIVATE
    ${_beebs}/support ${_beebs}/src/sglib-arraybinsearch)
  target_compile_definitions(app PRIVATE POX_BEEBS)
  # Third-party code: keep its warnings out of the project's build log.
  set_source_files_properties(${_beebs_src} PROPERTIES COMPILE_OPTIONS "-w")
endif()

# Embedded applications as the attested function - see src/attest_apps.c.
# syringe: OpenSyringePump bolus(); temp: DHT22-style sensor read;
# ultrasonic: HC-SR04-style ranger. Actuator pins drive the board LEDs;
# sensor input lines are emulated (no sensor attached).
#
#   tools/pox build --app syringe|temp|ultrasonic \
#       --board lpcxpresso55s69/lpc55s69/cpu0/ns
set(POX_APP "" CACHE STRING
    "Application as attested function: syringe, temp, ultrasonic, or empty")
if(POX_APP)
  if(POX_CASE_STUDY OR POX_BEEBS)
    message(FATAL_ERROR "POX_APP, POX_BEEBS and POX_CASE_STUDY all replace "
                        "the attested function; pick one.")
  endif()
  if(POX_APP STREQUAL "syringe")
    set(_app_def POX_APP_SYRINGE)
  elseif(POX_APP STREQUAL "temp")
    set(_app_def POX_APP_TEMP)
  elseif(POX_APP STREQUAL "ultrasonic")
    set(_app_def POX_APP_ULTRASONIC)
  else()
    message(FATAL_ERROR
      "POX_APP must be syringe, temp, or ultrasonic (got '${POX_APP}')")
  endif()
  target_sources(app PRIVATE src/attest_apps.c)
  target_compile_definitions(app PRIVATE POX_APP ${_app_def})
endif()

# Let the NS test suite know request auth is on (enables the
# replay, reboot-replay and sequence scenarios).
if(POX_REQUEST_AUTH)
  target_compile_definitions(app PRIVATE POX_REQUEST_AUTH)
  if(POX_SEQ_QUERY)
    target_compile_definitions(app PRIVATE POX_SEQ_QUERY)
  endif()
endif()

# The NS side builds requests with the same cryptography
# (src/pox_request_prot.h).
if(POX_SYMMETRIC)
  target_compile_definitions(app PRIVATE POX_SYMMETRIC)
endif()

target_include_directories(app PRIVATE
  $<TARGET_PROPERTY:tfm,TFM_BINARY_DIR>/api_ns/interface/include
)

