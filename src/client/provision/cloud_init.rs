// Copyright (C) 2026 gabkhanfig
// SPDX-License-Identifier: GPL-2.0-only

use crate::client::iso::writer::{IsoBuilder, IsoBuilderErr};

pub struct NoCloudSeed {
    /// The raw bytes for the `user-data` file.
    pub user_data: Vec<u8>,
    /// The raw bytes for the `meta-data` file.
    pub meta_data: Vec<u8>,
    /// The raw bytes for the `network-config` file.
    pub network_config: Option<Vec<u8>>,
}

impl NoCloudSeed {
    /// Turns `self` into an `IsoBuilder`, ready to write to a `seed.iso` file that can actually
    /// be used by QEMU to boot a VM that requires a cloud-init seed.
    pub fn into_seed_iso(self) -> Result<IsoBuilder, IsoBuilderErr> {
        // cloud-init looks for a volume labelled either `CIDATA` or `cidata`.
        let mut iso = IsoBuilder::new("CIDATA", "cidata")?;
        iso.add_file("user-data", self.user_data)?;
        iso.add_file("meta-data", self.meta_data)?;
        if let Some(network_config) = self.network_config {
            iso.add_file("network-config", network_config)?;
        }
        Ok(iso)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::client::iso::filesystem::image::IsoImage;

    /// The names and contents our reader finds in the root of the built seed.
    fn read_back(seed: NoCloudSeed) -> Vec<(String, Vec<u8>)> {
        let image = seed.into_seed_iso().unwrap().build(Vec::new()).unwrap();
        let mut iso = IsoImage::new(Cursor::new(image)).unwrap();
        assert_eq!(iso.volume().volume_id, "CIDATA");
        let root = iso.root();
        iso.read_dir(&root)
            .unwrap()
            .into_iter()
            .map(|entry| {
                let data = iso.read_file_bytes(&entry).unwrap();
                (entry.name, data)
            })
            .collect()
    }

    #[test]
    fn each_file_gets_its_own_contents() {
        let files = read_back(NoCloudSeed {
            user_data: b"user".to_vec(),
            meta_data: b"meta".to_vec(),
            network_config: Some(b"network".to_vec()),
        });
        assert_eq!(
            files,
            [
                ("meta-data".to_owned(), b"meta".to_vec()),
                ("network-config".to_owned(), b"network".to_vec()),
                ("user-data".to_owned(), b"user".to_vec()),
            ]
        );
    }

    #[test]
    fn network_config_is_optional() {
        let files = read_back(NoCloudSeed {
            user_data: b"user".to_vec(),
            meta_data: b"meta".to_vec(),
            network_config: None,
        });
        let names: Vec<_> = files.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["meta-data", "user-data"]);
    }
}
