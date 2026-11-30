use std::collections::BTreeMap;

use mls_rs_codec::{MlsDecode, MlsEncode, MlsSize};
use mls_rs_core::extension::{ExtensionList, ExtensionType};

/// app_data_dictionary
pub const APPLICATION_DATA: ExtensionType = ExtensionType::new(0x0006);

#[derive(Clone, Debug, Default, PartialEq, Eq, MlsEncode, MlsSize)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
/// Application specific data
///
/// Application data allows applications to manage their data without registering a custom extension, by
/// storing it in components.
///
/// It may appear in the following places (draft-ietf-mls-extensions-11, Section 7.1.1):
/// * KP: KeyPackage objects
/// * LN: LeafNode objects
/// * GC: GroupContext objects
/// * GI: GroupInfo objects
pub struct ApplicationDataDictionary {
    /// Component data indexed by component id. Components are sorted by component id.
    ///
    /// Each component specifies an update structure used in `AppDataUpdateProposal`
    pub component_data: BTreeMap<ComponentId, Vec<u8>>,
}

impl MlsDecode for ApplicationDataDictionary {
    fn mls_decode(reader: &mut &[u8]) -> Result<Self, mls_rs_codec::Error> {
        let component_data = mls_rs_codec::iter::mls_decode_collection(reader, |data| {
            let mut component_data = BTreeMap::new();
            let mut last_component_id = None;

            while !data.is_empty() {
                let component_id = ComponentId::mls_decode(data)?;
                let component = Vec::<u8>::mls_decode(data)?;

                // components MUST be sorted by component id without duplicates
                if last_component_id.is_some_and(|last| component_id <= last) {
                    return Err(mls_rs_codec::Error::InvalidContent);
                }

                last_component_id = Some(component_id);
                component_data.insert(component_id, component);
            }

            Ok(component_data)
        })?;

        Ok(Self { component_data })
    }
}

pub fn application_data_from_extensions(
    extensions: &ExtensionList,
) -> Result<Option<ApplicationDataDictionary>, crate::mls_rs_codec::Error> {
    for extension in extensions.iter() {
        if extension.extension_type == APPLICATION_DATA {
            return Ok(Some(ApplicationDataDictionary::mls_decode(
                &mut &*extension.extension_data,
            )?));
        }
    }
    Ok(None)
}

pub type ComponentId = u16;

#[cfg(test)]
mod tests {
    use super::*;
    use assert_matches::assert_matches;

    #[test]
    fn application_data_dictionary_wire_format() {
        let dictionary = ApplicationDataDictionary {
            component_data: BTreeMap::from([(3, vec![]), (1, vec![0xaa])]),
        };

        let encoded = dictionary.mls_encode_to_vec().unwrap();
        assert_eq!(encoded, [0x07, 0x00, 0x01, 0x01, 0xaa, 0x00, 0x03, 0x00]);

        let decoded = ApplicationDataDictionary::mls_decode(&mut &*encoded).unwrap();
        assert_eq!(decoded, dictionary);
    }

    #[test]
    fn application_data_dictionary_rejects_unsorted_components() {
        let encoded = [0x07, 0x00, 0x03, 0x00, 0x00, 0x01, 0x01, 0xaa];

        assert_matches!(
            ApplicationDataDictionary::mls_decode(&mut &encoded[..]),
            Err(mls_rs_codec::Error::InvalidContent)
        );
    }

    #[test]
    fn application_data_dictionary_rejects_duplicate_components() {
        let encoded = [0x07, 0x00, 0x01, 0x01, 0xaa, 0x00, 0x01, 0x00];

        assert_matches!(
            ApplicationDataDictionary::mls_decode(&mut &encoded[..]),
            Err(mls_rs_codec::Error::InvalidContent)
        );
    }
}
