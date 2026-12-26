"""Synthetic relying party. No browser proxy, credential creation or device access."""
from time import monotonic
from fido2.server import Fido2Server, reject_cross_origin
from fido2.webauthn import (PublicKeyCredentialRpEntity, UserVerificationRequirement,
                            AuthenticatorData, AuthenticatorAssertionResponse,
                            AuthenticationResponse, CollectedClientData)
from .contract import Assertion, CoreV1, enabled

RP = 'login.example.invalid'
ORIGIN = 'https://' + RP


def verify_discoverable(record, handle: bytes, core: CoreV1 | None = None) -> bool:
    """One assertion against one pre-provisioned synthetic public fixture."""
    try:
        if (not enabled(core, 'webauthn.get') or type(handle) is not bytes
                or not 1 <= len(handle) <= 64):
            return False
        server = Fido2Server(PublicKeyCredentialRpEntity(id=RP, name='Fixture'),
                             verify_origin=lambda o: o == ORIGIN,
                             verify_top_origin=reject_cross_origin)
        opts, state = server.authenticate_begin(
            credentials=None, user_verification=UserVerificationRequirement.REQUIRED)
        if opts.public_key.allow_credentials is not None:
            return False
        deadline = monotonic() + 30
        result = core.discover(RP, ORIGIN, opts.public_key.challenge, 'required')
        if type(result) is not Assertion or monotonic() >= deadline:
            return False
        for value, limit in ((result.credential_id,1023),(result.user_handle,64),
                             (result.client_data,2048),(result.authenticator_data,37),
                             (result.signature,80)):
            if type(value) is not bytes or not 0 < len(value) <= limit:
                return False
        if result.user_handle != handle or result.credential_id != record.credential_id:
            return False
        client = CollectedClientData(result.client_data)
        auth = AuthenticatorData(result.authenticator_data)
        if client.cross_origin or client.top_origin is not None or auth.counter != 0 or auth.flags != 5:
            return False
        response = AuthenticationResponse(raw_id=result.credential_id,
            response=AuthenticatorAssertionResponse(client_data=client, authenticator_data=auth,
                        signature=result.signature, user_handle=result.user_handle))
        return server.authenticate_complete(state, [record], response) is record
    except Exception:
        return False
