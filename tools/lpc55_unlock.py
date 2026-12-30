# pyocd user script: force the LPC5500 debug-mailbox unlock.
#
# TF-M configures the AHB secure controller so the flash controller is
# Secure-only. The debugger attaches Non-secure, so `pyocd flash` faults
# at 0x40034fe0. pyocd's own check_locked_state() skips the unlock
# because AP#0 is enabled (cores are readable, just non-secure), so we
# issue the mailbox START_DBG_SESSION explicitly (UM11126 51.6.1).
#
# `target` is not defined here: pyocd injects it into a user script's
# namespace at run time (static checkers report it as undefined).
def did_connect():
    try:
        target.unlock(target.aps[2])
        print("lpc55_unlock: debug mailbox unlock issued")
    except Exception as e:
        print("lpc55_unlock: FAILED:", e)
