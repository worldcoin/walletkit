//! Every first-party kit linked into one library, behind a two-function C
//! interface.

mod ffi;

use kit_authenticator::{Authenticator, IssuerBindings};
use kit_backup::BackupKit;
use kit_bus::Bus;
use kit_nfc::NfcKit;
use kit_orb::OrbKit;
use kit_protocol::{issuer_schema_ids, parties};

/// Creates a bus with all kits of this bundle installed. Host services
/// still have to be registered through the port.
pub fn assemble() -> Bus {
    let bus = Bus::new();
    Authenticator::install(&bus, issuer_bindings());
    OrbKit::install(&bus);
    NfcKit::install(&bus);
    BackupKit::install(&bus);
    bus
}

fn issuer_bindings() -> IssuerBindings {
    IssuerBindings::from([
        (
            parties::ISSUER_ORB.to_owned(),
            vec![issuer_schema_ids::PROOF_OF_HUMANITY],
        ),
        (
            parties::ISSUER_NFC.to_owned(),
            vec![
                issuer_schema_ids::PASSPORT,
                issuer_schema_ids::MY_NUMBER_CARD,
            ],
        ),
    ])
}
