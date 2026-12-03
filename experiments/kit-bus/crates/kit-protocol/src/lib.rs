//! Message types and service stubs generated from `proto/worldid`.

macro_rules! package {
    ($name:ident, $file:literal) => {
        pub mod $name {
            pub mod v1 {
                include!(concat!(env!("OUT_DIR"), "/", $file));
            }
        }
    };
}

package!(primitives, "worldid.primitives.v1.rs");
package!(authenticator, "worldid.authenticator.v1.rs");
package!(issuer, "worldid.issuer.v1.rs");
package!(orb, "worldid.orb.v1.rs");
package!(nfc, "worldid.nfc.v1.rs");
package!(backup, "worldid.backup.v1.rs");
package!(host, "worldid.host.v1.rs");

/// Names under which the parties of this bundle are addressed.
pub mod parties {
    pub const APP: &str = "app";
    pub const AUTHENTICATOR: &str = "authenticator";
    pub const BACKUP: &str = "backup";
    pub const HOST: &str = "host";
    pub const ISSUER_ORB: &str = "issuer/orb";
    pub const ISSUER_NFC: &str = "issuer/nfc";
}

pub mod issuer_schema_ids {
    pub const PROOF_OF_HUMANITY: u64 = 1;
    pub const PASSPORT: u64 = 9303;
    pub const MY_NUMBER_CARD: u64 = 9310;
}
