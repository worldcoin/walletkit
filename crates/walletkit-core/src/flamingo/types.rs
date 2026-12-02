use flamingo_verifier_sealed_types::DebugReport;

/// Engine diagnostic delivery status. JSON is excluded from `Debug` output.
///
/// A report may describe biometric data. It must not be forwarded without the user's explicit
/// consent, and then only to the Engine Provider.
#[derive(Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FlamingoDebugReport {
    /// Original Engine JSON without reserialization.
    Available {
        /// Bounded original UTF-8 JSON.
        json: String,
    },
    /// The Engine did not produce a report, or did not run.
    NotProduced,
    /// Entire report omitted while preserving the outcome.
    OmittedTooLarge {
        /// Original UTF-8 byte count.
        original_size_bytes: u64,
    },
}

impl std::fmt::Debug for FlamingoDebugReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Available { json } => f
                .debug_struct("Available")
                .field("bytes", &json.len())
                .finish(),
            Self::NotProduced => f.write_str("NotProduced"),
            Self::OmittedTooLarge {
                original_size_bytes,
            } => f
                .debug_struct("OmittedTooLarge")
                .field("original_size_bytes", original_size_bytes)
                .finish(),
        }
    }
}

impl From<DebugReport> for FlamingoDebugReport {
    fn from(value: DebugReport) -> Self {
        match value {
            DebugReport::Available { json } => Self::Available { json },
            DebugReport::NotProduced => Self::NotProduced,
            DebugReport::OmittedTooLarge {
                original_size_bytes,
            } => Self::OmittedTooLarge {
                original_size_bytes,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use flamingo_verifier_sealed_types::DebugReport;

    use super::FlamingoDebugReport;

    #[test]
    fn keeps_the_engine_json_without_reserializing_it() {
        let json = "{ \"raw\": [1, 2] }\n".to_owned();
        assert_eq!(
            FlamingoDebugReport::from(DebugReport::Available { json: json.clone() }),
            FlamingoDebugReport::Available { json }
        );
        assert_eq!(
            FlamingoDebugReport::from(DebugReport::OmittedTooLarge {
                original_size_bytes: 200_000
            }),
            FlamingoDebugReport::OmittedTooLarge {
                original_size_bytes: 200_000
            }
        );
    }
}
