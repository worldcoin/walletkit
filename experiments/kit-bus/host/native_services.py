"""Services that only the platform can provide. Stubs for the NFC stack,
the attestation API and the hardware keystore."""

from worldid.host.v1 import host_pb2
from worldid.nfc.v1 import nfc_pb2


class ChipReader:
    """`worldid.nfc.v1.ChipReaderService`, the native part of the NFC kit."""

    async def ReadDocument(self, request, call):
        return nfc_pb2.ReadDocumentResponse(
            data_groups=[
                nfc_pb2.DataGroup(name="DG1", data=b"P<UTOERIKSSON<<ANNA<MARIA"),
                nfc_pb2.DataGroup(name="DG2", data=b"<face image>" * 64),
                nfc_pb2.DataGroup(name="SOD", data=b"<signed data group hashes>"),
            ],
            active_authentication_signature=b"<chip signature>",
        )


class Attestation:
    """`worldid.host.v1.AttestationService`."""

    async def Attest(self, request, call):
        return host_pb2.AttestResponse(token=f"attested:{request.request_digest.hex()[:8]}")


class Keystore:
    """`worldid.host.v1.KeystoreService`. The key stays here."""

    async def Seal(self, request, call):
        return host_pb2.SealResponse(sealed=b"sealed[" + request.key_label.encode() + b"]:" + request.plaintext)
