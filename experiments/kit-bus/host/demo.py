"""Plays the app: registers the native services, runs the flows, and prints
what crossed the bus for each of them."""

import asyncio
import logging
import os
import sys
from pathlib import Path

from google.protobuf import text_format

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "gen"))

from kitbus import ROUTER, BusError, Port  # noqa: E402
from native_services import Attestation, ChipReader, Keystore  # noqa: E402
from worldid.authenticator.v1 import credentials_pb2, registration_pb2  # noqa: E402
from worldid.backup.v1 import backup_pb2  # noqa: E402
from worldid.bus.v1 import bus_pb2, router_pb2  # noqa: E402
from worldid.host.v1 import host_pb2  # noqa: E402
from worldid.nfc.v1 import nfc_pb2  # noqa: E402
from worldid.orb.v1 import orb_pb2  # noqa: E402

PROOF_OF_HUMANITY = 1
PASSPORT = 9303
LIBRARY = ROOT.parent / "target" / "debug" / "libkitbus.so"


def service(module, name):
    return module.DESCRIPTOR.services_by_name[name]


class App:
    def __init__(self, port):
        self.port = port
        self.router = port.client(ROUTER, service(router_pb2, "RouterService"))
        self.orb = port.client("issuer/orb", service(orb_pb2, "OrbService"))
        self.nfc = port.client("issuer/nfc", service(nfc_pb2, "NfcService"))
        self.backup = port.client("backup", service(backup_pb2, "BackupService"))
        self.registration = port.client("authenticator", service(registration_pb2, "RegistrationService"))
        self.credentials = port.client("authenticator", service(credentials_pb2, "CredentialsService"))

    async def flow(self, title, action):
        """Runs one flow under its own trace id, then prints its trace."""
        print(f"\n## {title}\n")
        trace_id = os.urandom(16)
        try:
            print(f"result: {one_line(await action(trace_id))}")
        except BusError as error:
            print(f"failed: {error}")
        events = (await self.router.GetTrace(router_pb2.GetTraceRequest(clear=True))).events
        print()
        for event in events:
            if event.trace_id == trace_id:
                print(describe(event))

    async def missing_services(self):
        missing = (await self.router.CheckReady(router_pb2.CheckReadyRequest())).missing
        return [f"{item.required_by} needs {item.service.service} at {item.service.party}" for item in missing]


def one_line(result):
    if isinstance(result, str):
        return result
    return text_format.MessageToString(result, as_one_line=True) or "(empty)"


def describe(event):
    method = event.method.rsplit(".", 1)[-1]
    if not event.is_response:
        return f"  {event.__getattribute__('from'):>14} -> {event.to:<14} {method}  ({event.payload_bytes} B)"
    outcome = bus_pb2.Code.Name(event.error) if event.error else f"ok, {event.payload_bytes} B"
    return f"  {event.__getattribute__('from'):>14} <- {event.to:<14} {method}  ({outcome})"


async def main():
    port = Port(str(LIBRARY))
    port.start()
    app = App(port)

    print("## Startup\n")
    print("before the host registers anything:")
    for line in await app.missing_services():
        print(f"  missing: {line}")
    port.serve("issuer/nfc", service(nfc_pb2, "ChipReaderService"), ChipReader())
    port.serve("host", service(host_pb2, "AttestationService"), Attestation())
    port.serve("host", service(host_pb2, "KeystoreService"), Keystore())
    await port.register()
    print(f"after registering the native services: {len(await app.missing_services())} missing")

    await app.flow(
        "Orb enrollment",
        lambda trace: app.orb.Enroll(orb_pb2.EnrollRequest(signup_id="signup-1"), trace_id=trace),
    )
    await app.flow(
        "Recovery agent binding",
        lambda trace: app.orb.BindRecoveryAgent(orb_pb2.BindRecoveryAgentRequest(), trace_id=trace),
    )
    await app.flow(
        "Document enrollment (chip read in native code)",
        lambda trace: app.nfc.EnrollDocument(
            nfc_pb2.EnrollDocumentRequest(document_type=nfc_pb2.DOCUMENT_TYPE_PASSPORT), trace_id=trace
        ),
    )

    selection = registration_pb2.ApproveRegistrationRequest(
        issuer_schema_ids=[PROOF_OF_HUMANITY, PASSPORT],
        supported_attachment_kinds=["poh_ad_v1"],
    )
    await app.flow(
        "Register a new authenticator: preview for the consent screen",
        lambda trace: app.registration.PreviewRegistration(selection, trace_id=trace),
    )

    approved = None

    async def approve(trace):
        nonlocal approved
        approved = await app.registration.ApproveRegistration(selection, trace_id=trace)
        return f"sealed response of {len(approved.sealed_response)} B"

    await app.flow("Register a new authenticator: approve", approve)
    await app.flow(
        "Register a new authenticator: complete (same device, so everything is already present)",
        lambda trace: app.registration.CompleteRegistration(
            registration_pb2.CompleteRegistrationRequest(sealed_response=approved.sealed_response), trace_id=trace
        ),
    )
    await app.flow(
        "Backup",
        lambda trace: app.backup.CreateBackup(backup_pb2.CreateBackupRequest(), trace_id=trace),
    )
    await app.flow(
        "Denied: the app asks the authenticator for an on-chain key signature",
        lambda trace: app.credentials.SignRecoveryAgentChallenge(
            credentials_pb2.SignRecoveryAgentChallengeRequest(challenge=b"challenge"), trace_id=trace
        ),
    )


if __name__ == "__main__":
    logging.basicConfig(level=logging.ERROR)
    asyncio.run(main())
