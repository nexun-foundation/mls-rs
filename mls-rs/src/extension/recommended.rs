// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// Copyright by contributors to this project.
// SPDX-License-Identifier: (Apache-2.0 OR MIT)

//! Recommended components from [The Messaging Layer Security (MLS) Extensions][1].
//!
//! [1]: https://datatracker.ietf.org/doc/html/draft-ietf-mls-extensions-11

use mls_rs_codec::MlsEncode;
use mls_rs_core::extension::{Extension, ExtensionList};

use crate::{
    client::MlsError,
    group::{application_data::application_data_from_extensions, ComponentId, APPLICATION_DATA},
};

/// Id of the `last_resort_key_package` component (draft-ietf-mls-extensions-11, Section 6.4).
pub const LAST_RESORT_KEY_PACKAGE: ComponentId = 0x0004;

/// Last resort KeyPackages.
///
/// The `last_resort_key_package` component allows clients that pre-publish KeyPackages to
/// signal to the Delivery Service which KeyPackages are meant to be used as last resort
/// KeyPackages, which MAY be used more than once. It carries no data and is set in the
/// `app_data_dictionary` extension of the KeyPackage (draft-ietf-mls-extensions-11, Section 6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LastResortKeyPackage;

impl LastResortKeyPackage {
    /// Marks the KeyPackage whose extensions are `key_package_extensions` as a last resort one.
    pub fn mark(key_package_extensions: &mut ExtensionList) -> Result<(), MlsError> {
        let mut application_data =
            application_data_from_extensions(key_package_extensions)?.unwrap_or_default();

        application_data
            .component_data
            .insert(LAST_RESORT_KEY_PACKAGE, Vec::new());

        key_package_extensions.set(Extension::new(
            APPLICATION_DATA,
            application_data.mls_encode_to_vec()?,
        ));

        Ok(())
    }

    /// Whether the KeyPackage whose extensions are `key_package_extensions` is a last resort one.
    pub fn is_marked(key_package_extensions: &ExtensionList) -> Result<bool, MlsError> {
        Ok(
            application_data_from_extensions(key_package_extensions)?.is_some_and(
                |application_data| {
                    application_data
                        .component_data
                        .contains_key(&LAST_RESORT_KEY_PACKAGE)
                },
            ),
        )
    }
}
