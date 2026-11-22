// Copyright (C) 2026 gabkhanfig
// SPDX-License-Identifier: GPL-2.0-only

use std::{path::Path, str::FromStr};

use anyhow::Context;

use crate::{
    client::iso::{
        extract::efi_boot_arch,
        filesystem::{image::IsoImage, udf::UdfSectorType},
    },
    util::cpu_arch::Arch,
};

pub mod encoding;
pub mod extract;
pub mod filesystem;
pub mod installer;
pub mod sector;
pub mod writer;

// Relevant reading.
// https://en.wikipedia.org/wiki/ISO_9660
// https://wiki.osdev.org/ISO_9660
// https://en.wikipedia.org/wiki/Universal_Disk_Format

pub struct IsoMetadata {
    arch: Arch,
    // boot_support: IsoBootSupport,
}

pub struct IsoBootSupport {
    bios: bool,
    uefi: bool,
    // track the entries here too?
}

pub fn inspect_iso(file: &Path) -> anyhow::Result<()> {
    let opened_file =
        std::fs::File::open(file).with_context(|| format!("Failed to open {}", file.display()))?;
    let mut iso = IsoImage::new(opened_file)?;

    println!("Descriptors: {:?}", iso.descriptors());
    println!("Volume ID: {}", iso.volume().volume_id);
    println!("Name encoding: {:?}", iso.encoding());

    let root = iso.root();
    println!("Root directory:");
    for entry in iso.read_dir(&root)? {
        let size: u64 = entry.extents.iter().map(|e| u64::from(e.len)).sum();
        println!("  {:?} {} ({size} bytes)", entry.kind, entry.name);
    }

    println!("EFI boot arch: {:?}", efi_boot_arch(&mut iso)?);
    Ok(())
}
