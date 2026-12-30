"""poxtools - build, test and measurement tooling for zephyr-tfm-pox.

Entry point: tools/pox (see cli.py). One module per command family:

  env        paths, toolchain discovery, process helpers
  build      west build + credential re-sign cycle
  creds      verifier-side signer; credential header readers
  demo       end-to-end demo (QEMU or LPC55S69)
  qemu, hw   console capture on QEMU / on the board (+ integrity check)
  tokens     token extraction from console logs
  campaign   hardware campaigns: image + capture with provenance
  regress    `pox test` and `pox bench`
  peak_ram, footprint, analyze, parse_bench   measurement and post-processing
"""
