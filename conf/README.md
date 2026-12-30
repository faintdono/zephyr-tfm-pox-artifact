# Build-variant Kconfig overlays

Passed explicitly with `-DEXTRA_CONF_FILE=` (or `tools/pox build --conf`),
*not* auto-applied — these are not Zephyr `boards/` overlays.

| File | Effect | Used for |
|---|---|---|
| `baseline.conf` | both PoX partitions off | pre-PoX reference build (pair with a `manifest-rev` TF-M checkout) |
| `variant_att.conf` | standalone PoX partition off | per-deployment footprint: attestation-extension only |
| `variant_sa.conf` | attestation-PoX path off | per-deployment footprint: dedicated partition only |
| `isolation2.conf` | `CONFIG_TFM_ISOLATION_LEVEL=2` | isolation-level comparison |
| `bench.conf` | TF-M partition log level ERROR | added automatically when `POX_RUN_BENCHMARK=ON`: keeps attestation INFO logs out of the timed region |
