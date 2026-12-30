# -----------------------------------------------------------------------------
# Copyright (c) 2022, Arm Limited. All rights reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#
# -----------------------------------------------------------------------------

"""Contains class for verifying PSA Attestation Token profile PSA_IOT_PROFILE_1"""

from pycose.headers import Algorithm

from iatverifier.attest_token_verifier import AttestationTokenVerifier as Verifier
from iatverifier.attest_token_verifier import AttestationClaim as Claim
from iatverifier.psa_iot_profile1_token_claims import ProfileIdClaim, ClientIdClaim
from iatverifier.psa_iot_profile1_token_claims import SecurityLifecycleClaim, ImplementationIdClaim
from iatverifier.psa_iot_profile1_token_claims import BootSeedClaim, HardwareVersionClaim
from iatverifier.psa_iot_profile1_token_claims import NoMeasurementsClaim, ChallengeClaim
from iatverifier.psa_iot_profile1_token_claims import InstanceIdClaim, VerificationServiceClaim
from iatverifier.psa_iot_profile1_token_claims import SWComponentsClaim, SWComponentTypeClaim
from iatverifier.psa_iot_profile1_token_claims import SwComponentVersionClaim, MeasurementValueClaim
from iatverifier.psa_iot_profile1_token_claims import MeasurementDescriptionClaim, SignerIdClaim
from iatverifier.psa_iot_profile1_token_claims import FunctionAddress, ExecutionValue
from iatverifier.psa_iot_profile1_token_claims import InputValue
from iatverifier.psa_iot_profile1_token_claims import PoxSessionIdClaim, PoxCallerIdClaim
from iatverifier.psa_iot_profile1_token_claims import PoxSeqClaim, RetiredPoxBootEpoch
from iatverifier.psa_iot_profile1_token_claims import RetiredFunctionHash, RetiredInputHash
from iatverifier.psa_iot_profile1_token_claims import RetiredPoxSessionSignature

class PSAIoTProfile1TokenVerifier(Verifier):
    """Verifier class for PSA Attestation Token profile PSA_IOT_PROFILE_1"""

    def get_claim_key(self=None):
        return None  # In case of root tokens the key is not used.

    def get_claim_name(self=None):
        return 'PSA_IOT_PROFILE1_TOKEN'

    def _get_p_header(self):
        return {Algorithm: self._get_cose_alg()}

    def _get_wrapping_tag(self):
        return None

    def _parse_p_header(self, msg):
        alg = self._get_cose_alg()
        try:
            msg_alg = msg.get_attr(Algorithm)
        except AttributeError as exc:
            raise ValueError(f'Missing algorithm from protected header (expected {alg})') from exc
        if alg != msg_alg:
            raise ValueError(f'Unexpected algorithm in protected header (expected {alg} ' +
                f'instead of {msg_alg})')

    def __init__(self, *, method, cose_alg, signing_key, configuration,
                 pox_verifier_key=None, expected_faddr=None,
                 expected_input=None, expected_output=None,
                 expected_challenge=None, expected_measurements=None):
        # pox_verifier_key: enables the PoX claim set (FUNCTION_ADDRESS,
        # INPUT_VALUE, EXECUTION_VALUE and the POX_* session claims).
        # expected_faddr: address (int) of the attested function in the
        # verifier's own build; FUNCTION_ADDRESS must equal it. The code
        # at that address is covered by SW_COMPONENTS, not by a claim of
        # its own. Unchecked when None.
        # expected_input: bytes INPUT_VALUE must equal; unchecked when
        # None (the verifier did not choose the input).
        # expected_output: bytes EXECUTION_VALUE must equal, value and
        # length: the output the verifier received from the NSPE.
        # Unchecked when None.
        # expected_challenge: bytes CHALLENGE must equal (the nonce the
        # verifier sent). Unchecked when None.
        # expected_measurements: reference MEASUREMENT_VALUEs (bytes) of
        # the images the verifier trusts; the token's SW_COMPONENTS must
        # report exactly this set. Unchecked when None.
        self.pox_verifier_key = pox_verifier_key
        self.expected_measurements = (
            None if expected_measurements is None
            else {bytes(m) for m in expected_measurements})

        # First prepare the claim hierarchy for this token
        sw_component_claims = [
            (SWComponentTypeClaim, {'verifier': self, 'necessity': Claim.OPTIONAL}),
            (SwComponentVersionClaim, {'verifier': self, 'necessity': Claim.OPTIONAL}),
            (MeasurementValueClaim, {'verifier': self, 'necessity': Claim.MANDATORY}),
            (MeasurementDescriptionClaim, {'verifier': self, 'necessity': Claim.OPTIONAL}),
            (SignerIdClaim, {'verifier': self, 'necessity': Claim.RECOMMENDED}),
        ]

        verifier_claims = [
            (ProfileIdClaim, {'verifier': self, 'necessity': Claim.OPTIONAL}),
            (ClientIdClaim, {'verifier': self, 'necessity': Claim.MANDATORY}),
            (SecurityLifecycleClaim, {'verifier': self, 'necessity': Claim.MANDATORY}),
            (ImplementationIdClaim, {'verifier': self, 'necessity': Claim.MANDATORY}),
            (BootSeedClaim, {'verifier': self, 'necessity': Claim.MANDATORY}),
            (HardwareVersionClaim, {'verifier': self, 'necessity': Claim.OPTIONAL}),
            (SWComponentsClaim, {
                'verifier': self,
                'claims': sw_component_claims,
                'is_list': True,
                'necessity': Claim.OPTIONAL}),
            (NoMeasurementsClaim, {'verifier': self, 'necessity': Claim.OPTIONAL}),
            (ChallengeClaim, {'verifier': self, 'necessity': Claim.MANDATORY,
                              'expected': expected_challenge}),
            (InstanceIdClaim, {'verifier': self, 'expected_len': 33, 'necessity': Claim.MANDATORY}),
            (VerificationServiceClaim, {'verifier': self, 'necessity': Claim.OPTIONAL}),
        ]

        # PoX claim set: only expected when a PoX verifier key is supplied.
        if pox_verifier_key is not None:
            verifier_claims += [
                (FunctionAddress, {'verifier': self, 'necessity': Claim.MANDATORY,
                                   'expected': expected_faddr}),
                (InputValue, {'verifier': self, 'necessity': Claim.MANDATORY,
                              'expected': expected_input}),
                (ExecutionValue, {'verifier': self, 'necessity': Claim.MANDATORY,
                                  'expected': expected_output}),
                (PoxSessionIdClaim, {'verifier': self, 'necessity': Claim.OPTIONAL}),
                (PoxCallerIdClaim, {'verifier': self, 'necessity': Claim.OPTIONAL}),
                (PoxSeqClaim, {'verifier': self, 'necessity': Claim.OPTIONAL}),
                # Labels of older token layouts: present means reject.
                (RetiredFunctionHash, {'verifier': self, 'necessity': Claim.OPTIONAL}),
                (RetiredInputHash, {'verifier': self, 'necessity': Claim.OPTIONAL}),
                (RetiredPoxSessionSignature, {'verifier': self, 'necessity': Claim.OPTIONAL}),
                (RetiredPoxBootEpoch, {'verifier': self, 'necessity': Claim.OPTIONAL}),
            ]

        # initialise the base part of the token
        super().__init__(
            claims=verifier_claims,
            configuration=configuration,
            necessity=Claim.MANDATORY,
            method=method,
            cose_alg=cose_alg,
            signing_key=signing_key)

    def verify(self, token_item):

        root_claims_token_item = token_item.value
        root_claims_dict = root_claims_token_item.value

        assert(isinstance(root_claims_dict, dict))

        sw_component_present = False
        no_measurement_present = False
        for claim_token_item in root_claims_dict.values():
            # Check if claim_token_item is a TokenItem object with claim_type attribute
            if hasattr(claim_token_item, 'claim_type'):
                if (isinstance(claim_token_item.claim_type, SWComponentsClaim)):
                    sw_component_present = True
                if (isinstance(claim_token_item.claim_type, NoMeasurementsClaim)):
                    no_measurement_present = True

        if not sw_component_present and not no_measurement_present:
            self.error('Invalid IAT: no software measurements defined and '
                  'NO_MEASUREMENTS claim is not present.')

        if self.expected_measurements is not None:
            seen = set()
            for item in root_claims_dict.values():
                if not isinstance(getattr(item, 'claim_type', None), SWComponentsClaim):
                    continue
                for comp in item.value:
                    fields = comp.value if hasattr(comp, 'value') else comp
                    for f in fields.values():
                        if isinstance(getattr(f, 'claim_type', None), MeasurementValueClaim):
                            seen.add(bytes(f.value))
            if seen != self.expected_measurements:
                missing = sorted(m.hex() for m in self.expected_measurements - seen)
                unknown = sorted(m.hex() for m in seen - self.expected_measurements)
                self.error('SW_COMPONENTS do not match the reference measurements: '
                           'missing {} unknown {}'.format(missing, unknown))

    def pox_input_value(self, token):
        """INPUT_VALUE bytes of a parsed token, or None."""
        for item in token.value.value.values():
            if isinstance(getattr(item, 'claim_type', None), InputValue):
                return item.value
        return None
