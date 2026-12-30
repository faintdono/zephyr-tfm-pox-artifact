# -----------------------------------------------------------------------------
# Copyright (c) 2019-2024, Arm Limited. All rights reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#
# -----------------------------------------------------------------------------

"""
This module contains classes that represent claims for PSA IoT Profile1 Attestation token.
"""

import string

from iatverifier.attest_token_verifier import AttestationClaim
from iatverifier.attest_token_verifier import CompositeAttestClaim
from iatverifier.lifecycle_claim import GenericLifecycleClaim

# IAT custom claims
ARM_RANGE = -75000

# SW component IDs
SW_COMPONENT_RANGE = 0

class InstanceIdClaim(AttestationClaim):
    """Class representing a PSA Attestation Token Instance ID claim"""
    def __init__(self, *, verifier, expected_len, necessity=AttestationClaim.MANDATORY):
        super().__init__(verifier=verifier, necessity=necessity)
        self.expected_len = expected_len

    def get_claim_key(self=None):
        return ARM_RANGE - 9  # UEID

    def get_claim_name(self=None):
        return 'INSTANCE_ID'

    def verify(self, token_item):
        self._validate_bytestring_length_equals(token_item.value, 'INSTANCE_ID', self.expected_len)
        if token_item.value[0] != 0x01:
            msg = 'Invalid INSTANCE_ID: first byte must be 0x01, found: 0x{}'
            self.verifier.error(msg.format(token_item.value[0]))


class ChallengeClaim(AttestationClaim):
    """Class representing a PSA Attestation Token Challenge claim.
    With `expected`, the challenge must equal the nonce the verifier
    sent (freshness, P3)."""
    HASH_SIZES = [32, 48, 64]

    def __init__(self, *, expected=None, **kwargs):
        super().__init__(**kwargs)
        self.expected = expected

    def get_claim_key(self=None):
        return ARM_RANGE - 8  # nonce

    def get_claim_name(self=None):
        return 'CHALLENGE'

    def verify(self, token_item):
        self._check_type('CHALLENGE', token_item.value, bytes)

        value_len = len(token_item.value)
        if value_len not in ChallengeClaim.HASH_SIZES:
            msg = 'Invalid CHALLENGE length; must one of {}, found {} bytes'
            self.verifier.error(msg.format(ChallengeClaim.HASH_SIZES, value_len))
        if self.expected is not None and token_item.value != self.expected:
            self.verifier.error('CHALLENGE mismatch: token {} expected {}'.format(
                token_item.value.hex(), self.expected.hex()))


class ImplementationIdClaim(AttestationClaim):
    """Class representing a PSA Attestation Token Implementation ID claim"""
    def get_claim_key(self=None):
        return ARM_RANGE - 3

    def get_claim_name(self=None):
        return 'IMPLEMENTATION_ID'


class HardwareVersionClaim(AttestationClaim):
    """Class representing a PSA Attestation Token Hardware version claim"""
    def verify(self, token_item):
        self._check_type('HARDWARE_VERSION', token_item.value, str)

        value_len = len(token_item.value)
        expected_len = 19 # 'EAN13-Version' 13 + 1 + 5. e.g.:0604565272829-10010
        if len(token_item.value) != expected_len:
            msg = 'Invalid HARDWARE_VERSION length; must be {} characters, found {} characters'
            self.verifier.error(msg.format(expected_len, value_len))
        for idx, character in enumerate(token_item.value):
            if character not in string.digits:
                if idx != 13 or character not in '-':
                    msg = 'Invalid character {} at position {}'
                    self.verifier.error(msg.format(character, idx+1))


    def get_claim_key(self=None):
        return ARM_RANGE - 5

    def get_claim_name(self=None):
        return 'HARDWARE_VERSION'

    @classmethod
    def is_utf_8(cls):
        return True


class SWComponentsClaim(CompositeAttestClaim):
    """Class representing a PSA Attestation Token Software Components claim"""
    def get_claim_key(self=None):
        return ARM_RANGE - 6

    def get_claim_name(self=None):
        return 'SW_COMPONENTS'

class SWComponentTypeClaim(AttestationClaim):
    """Class representing a PSA Attestation Token Software Component Measurement Type claim"""
    def get_claim_key(self=None):
        return SW_COMPONENT_RANGE + 1

    def get_claim_name(self=None):
        return 'SW_COMPONENT_TYPE'

    @classmethod
    def is_utf_8(cls):
        return True


class NoMeasurementsClaim(AttestationClaim):
    """Class representing a PSA Attestation Token No Software Measurements claim"""
    def get_claim_key(self=None):
        return ARM_RANGE - 7

    def get_claim_name(self=None):
        return 'NO_MEASUREMENTS'


class ClientIdClaim(AttestationClaim):
    """Class representing a PSA Attestation Token Client ID claim"""
    def get_claim_key(self=None):
        return ARM_RANGE - 1

    def get_claim_name(self=None):
        return 'CLIENT_ID'

    def verify(self, token_item):
        self._check_type('CLIENT_ID', token_item.value, int)

class SecurityLifecycleClaim(GenericLifecycleClaim):
    """Class representing a PSA Attestation Token Security Lifecycle claim"""
    SL_VALUES= [
        ("SL_UNKNOWN", 0x0000, 0x00ff),
        ("SL_ASSEMBLY_AND_TEST", 0x1000, 0x10ff),
        ("SL_PSA_ROT_PROVISIONING", 0x2000, 0x20ff),
        ("SL_SECURED", 0x3000, 0x30ff),
        ("SL_NON_PSA_ROT_DEBUG", 0x4000, 0x40ff),
        ("SL_RECOVERABLE_PSA_ROT_DEBUG", 0x5000, 0x50ff),
        ("SL_DECOMMISSIONED", 0x6000, 0x60ff),
    ]

    def get_claim_key(self=None):
        return ARM_RANGE - 2

    def get_claim_name(self=None):
        return 'SECURITY_LIFECYCLE'

class ProfileIdClaim(AttestationClaim):
    """Class representing a PSA Attestation Token Profile Definition claim"""
    def get_claim_key(self=None):
        return ARM_RANGE

    def get_claim_name(self=None):
        return 'PROFILE_ID'

    def verify(self, token_item):
        self._check_type('PROFILE_ID', token_item.value, str)

    @classmethod
    def is_utf_8(cls):
        return True


class BootSeedClaim(AttestationClaim):
    """Class representing a PSA Attestation Token Boot Seed claim"""
    def get_claim_key(self=None):
        return ARM_RANGE - 4

    def get_claim_name(self=None):
        return 'BOOT_SEED'

    def verify(self, token_item):
        self._validate_bytestring_length_is_at_least(token_item.value, 'BOOT_SEED', 32)


class VerificationServiceClaim(AttestationClaim):
    """Class representing a PSA Attestation Token Verification Service Indicator claim"""
    def get_claim_key(self=None):
        return ARM_RANGE - 10 # originator

    def get_claim_name(self=None):
        return 'VERIFICATION_SERVICE'

    @classmethod
    def is_utf_8(cls):
        return True

class FunctionAddress(AttestationClaim):
    """Address of the attested function F. The device does not measure
    F at run time: its code is covered by the boot measurement of the
    non-secure image (SW_COMPONENTS), so the verifier checks that this
    address is where F sits in its own build (`expected`, int)."""
    def __init__(self, *, expected=None, **kwargs):
        super().__init__(**kwargs)
        self.expected = expected

    def get_claim_key(self=None):
        return ARM_RANGE - 12

    def get_claim_name(self=None):
        return 'FUNCTION_ADDRESS'

    def verify(self, token_item):
        self._check_type('FUNCTION_ADDRESS', token_item.value, int)
        # Bit 0 is the Thumb bit, not part of the address.
        if (self.expected is not None and isinstance(token_item.value, int)
                and (token_item.value | 1) != (self.expected | 1)):
            self.verifier.error(
                'FUNCTION_ADDRESS mismatch: token 0x{:08X} expected 0x{:08X}'.format(
                    token_item.value, self.expected))

class ExecutionValue(AttestationClaim):
    """F's output, copied device-side as soon as F returned. The caller
    chooses how many bytes are attested (up to MAX_LEN) and that length
    is not in the signed request, so the verifier compares the whole
    value, and with it the length, against the output it received."""
    MAX_LEN = 32

    def __init__(self, *, expected=None, **kwargs):
        super().__init__(**kwargs)
        self.expected = expected

    def get_claim_key(self=None):
        return ARM_RANGE - 16

    def get_claim_name(self=None):
        return 'EXECUTION_VALUE'

    def verify(self, token_item):
        self._check_type('EXECUTION_VALUE', token_item.value, bytes)
        if isinstance(token_item.value, bytes) and len(token_item.value) > self.MAX_LEN:
            self.verifier.error('EXECUTION_VALUE longer than {} bytes'.format(self.MAX_LEN))
        if self.expected is not None and token_item.value != self.expected:
            self.verifier.error('EXECUTION_VALUE mismatch: token {} ({} bytes) expected {} ({} bytes)'.format(
                token_item.value.hex(), len(token_item.value),
                self.expected.hex(), len(self.expected)))

class _RetiredPoxClaim(AttestationClaim):
    """A claim label earlier PoX token layouts used. A current device
    never emits it, so a token carrying one is rejected."""
    def verify(self, token_item):
        self.verifier.error('{} is a retired claim; the token comes from '
                            'an older PoX build'.format(self.get_claim_name()))

class RetiredFunctionHash(_RetiredPoxClaim):
    """Was SHA-256 of F's code, taken before F ran"""
    def get_claim_key(self=None):
        return ARM_RANGE - 13

    def get_claim_name(self=None):
        return 'FUNCTION_HASH'

class InputValue(AttestationClaim):
    """F's input itself, copied device-side before F ran. The device
    rejects inputs over MAX_LEN bytes, so every token carries it."""
    MAX_LEN = 64

    def __init__(self, *, expected=None, **kwargs):
        super().__init__(**kwargs)
        self.expected = expected

    def get_claim_key(self=None):
        return ARM_RANGE - 14

    def get_claim_name(self=None):
        return 'INPUT_VALUE'

    def verify(self, token_item):
        self._check_type('INPUT_VALUE', token_item.value, bytes)
        if isinstance(token_item.value, bytes) and len(token_item.value) > self.MAX_LEN:
            self.verifier.error('INPUT_VALUE longer than {} bytes'.format(self.MAX_LEN))
        if self.expected is not None and token_item.value != self.expected:
            self.verifier.error('INPUT_VALUE mismatch: token {} expected {}'.format(
                token_item.value.hex(), self.expected.hex()))

class RetiredInputHash(_RetiredPoxClaim):
    """Was SHA-256 of F's input"""
    def get_claim_key(self=None):
        return ARM_RANGE - 15

    def get_claim_name(self=None):
        return 'INPUT_HASH'


# PoX session-authentication claims (private-use labels, see
# secure_fw/partitions/proof_of_execution/pox_common.h in TF-M).
POX_SESSION_RANGE = -65536

class PoxSessionIdClaim(AttestationClaim):
    """Class representing a PoX Session ID claim"""
    def get_claim_key(self=None):
        return POX_SESSION_RANGE - 1  # -65537

    def get_claim_name(self=None):
        return 'POX_SESSION_ID'

    def verify(self, token_item):
        self._check_type('POX_SESSION_ID', token_item.value, bytes)
        value_len = len(token_item.value)
        if not 8 <= value_len <= 32:
            msg = 'Invalid POX_SESSION_ID length; must be 8..32 bytes, found {} bytes'
            self.verifier.error(msg.format(value_len))


class PoxCallerIdClaim(AttestationClaim):
    """Class representing a PoX Caller ID claim (SPM-supplied client ID)"""
    def get_claim_key(self=None):
        return POX_SESSION_RANGE - 2  # -65538

    def get_claim_name(self=None):
        return 'POX_CALLER_ID'

    def verify(self, token_item):
        self._check_type('POX_CALLER_ID', token_item.value, int)


class RetiredPoxBootEpoch(_RetiredPoxClaim):
    """Was the device's boot counter, bound into each request. The
    request counter is now kept in ITS across reboots instead."""
    def get_claim_key(self=None):
        return POX_SESSION_RANGE - 3  # -65539

    def get_claim_name(self=None):
        return 'POX_BOOT_EPOCH'


class PoxSeqClaim(AttestationClaim):
    """Class representing a PoX sequence claim.

    Verifier-assigned request counter, bound into the request. The
    device accepts a request only if its seq exceeds the highest one it
    has stored in ITS, so seq values order a device's executions also
    across reboots. At most INT64_MAX.
    """
    def get_claim_key(self=None):
        return POX_SESSION_RANGE - 5  # -65541

    def get_claim_name(self=None):
        return 'POX_SEQ'

    def verify(self, token_item):
        self._check_type('POX_SEQ', token_item.value, int)
        if isinstance(token_item.value, int) and not (
                0 < token_item.value <= 0x7FFFFFFFFFFFFFFF):
            self.verifier.error(
                'Invalid POX_SEQ: must be in 1..INT64_MAX, found {}'.format(
                    token_item.value))


class RetiredPoxSessionSignature(_RetiredPoxClaim):
    """Was the verifier's request signature, echoed in the token. The
    device still verifies it on every request; a token is issued only
    after that check passed, so the echo carried no information."""
    def get_claim_key(self=None):
        return POX_SESSION_RANGE - 4  # -65540

    def get_claim_name(self=None):
        return 'POX_SESSION_SIGNATURE'

class SignerIdClaim(AttestationClaim):
    """Class representing a PSA Attestation Token Software Component Signer ID claim"""
    def get_claim_key(self=None):
        return SW_COMPONENT_RANGE + 5

    def get_claim_name(self=None):
        return 'SIGNER_ID'

    def verify(self, token_item):
        self._validate_bytestring_length_is_at_least(token_item.value, 'SIGNER_ID', 32)


class SwComponentVersionClaim(AttestationClaim):
    """Class representing a PSA Attestation Token Software Component Version claim"""
    def get_claim_key(self=None):
        return SW_COMPONENT_RANGE + 4

    def get_claim_name(self=None):
        return 'SW_COMPONENT_VERSION'

    @classmethod
    def is_utf_8(cls):
        return True


class MeasurementValueClaim(AttestationClaim):
    """Class representing a PSA Attestation Token Software Component Measurement value claim"""
    def get_claim_key(self=None):
        return SW_COMPONENT_RANGE + 2

    def get_claim_name(self=None):
        return 'MEASUREMENT_VALUE'

    def verify(self, token_item):
        self._validate_bytestring_length_is_at_least(token_item.value, 'MEASUREMENT', 32)


class MeasurementDescriptionClaim(AttestationClaim):
    """Class representing PSA Attestation Token Software Component Measurement description claim"""
    def get_claim_key(self=None):
        return SW_COMPONENT_RANGE + 6

    def get_claim_name(self=None):
        return 'MEASUREMENT_DESCRIPTION'

    @classmethod
    def is_utf_8(cls):
        return True

    