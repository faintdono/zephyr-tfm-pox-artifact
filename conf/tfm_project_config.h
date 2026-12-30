/*
 * tfm_project_config.h - project overrides for TF-M build-time config.
 *
 * Passed to the TF-M build as PROJECT_CONFIG_HEADER_FILE, which
 * secure_fw/include/config_tfm.h includes BEFORE config/config_base.h.
 * Every option in config_base.h is #ifndef-guarded, so defining it
 * here wins without modifying the TF-M tree.
 */

#ifndef POX_TFM_PROJECT_CONFIG_H
#define POX_TFM_PROJECT_CONFIG_H

/*
 * Make Secure thread-mode execution non-preemptible by Non-secure
 * interrupts. REQUIRED for PoX correctness, not an optimisation.
 *
 * ns_execute() attests the output buffer by snapshotting it into
 * Secure memory in the instruction sequence right after the non-secure
 * callback returns. That snapshot is only indivisible if no
 * Non-secure code can run in between.
 *
 * AIRCR.PRIS alone does NOT give that. PRIS maps Non-secure exception
 * priorities into 0x80-0xFF so every Secure *exception* outranks every
 * Non-secure one - but Secure *thread* mode runs with no exception
 * active, i.e. at the lowest execution priority, so any enabled
 * Non-secure interrupt (effective priority 0x80) preempts it.
 * Preemption follows priority, not security state.
 *
 * With this option set, the SPM and the TrustZone veneers raise
 * BASEPRI to SECURE_THREAD_EXECUTION_PRIORITY (0x80) for the duration
 * of Secure thread execution, so Non-secure interrupts cannot preempt
 * Secure code (secure_fw/spm/include/tfm_arch.h, backend_ipc.c,
 * partitions/ns_agent_tz/psa_api_veneers.c).
 *
 * Without it, a Non-secure interrupt can fire between the attested
 * function returning and the snapshot, letting another Non-secure
 * thread rewrite the output buffer - so the token would attest a value
 * the attested function did not produce.
 *
 * TF-M defaults this to 0. Armv8-M Mainline only; the Cortex-M33
 * qualifies.
 */
#define CONFIG_TFM_SECURE_THREAD_MASK_NS_INTERRUPT 1

#endif /* POX_TFM_PROJECT_CONFIG_H */
