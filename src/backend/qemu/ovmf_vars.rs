//! QEMU 11.2 dropped its 32-bit edk2 binaries (QEMU commit `403337f1e6`), which also removed
//! `edk2-i386-vars.fd`. While it seems like it's just for i386, it was also used for x86_64!
//! QEMU 11.2 is bundling `edk2-x86_64-code.fd` with no vars file to go with it.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use anyhow::Context;

/// Where QEMU's own bundled firmware is installed by Homebrew.
pub const HOMEBREW_QEMU_SHARE: &str = "/opt/homebrew/share/qemu";
/// Where QEMU's own bundled firmware is installed on Windows.
pub const WINDOWS_QEMU_SHARE: &str = "C:\\Program Files\\qemu\\share";

const X64_CODE_FILENAME: &str = "edk2-x86_64-code.fd";
const X64_VARS_FILENAME: &str = "edk2-x86_64-vars.fd";

/// Fills the 4M flash layout alongside the 3653632 byte code image.
const VARS_SIZE: usize = 0x84000;
const FTW_WORKING_BLOCK_OFFSET: usize = 0x41000;

/// `EFI_FIRMWARE_VOLUME_HEADER` followed by an empty `VARIABLE_STORE_HEADER`.
#[rustfmt::skip]
const STORE_HEADERS: [u8; 100] = [
    // Zero vector
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    // gEfiSystemNvDataFvGuid
    0x8d, 0x2b, 0xf1, 0xff, 0x96, 0x76, 0x8b, 0x4c, 0xa9, 0x85, 0x27, 0x47, 0x07, 0x5b, 0x4f, 0x50,
    // Volume length (0x84000)
    0x00, 0x40, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
    // Signature "_FVH", then attributes
    0x5f, 0x46, 0x56, 0x48, 0xff, 0xfe, 0x04, 0x00,
    // Header length (0x48), checksum, extended header offset, reserved, revision
    0x48, 0x00, 0xaf, 0xb8, 0x00, 0x00, 0x00, 0x02,
    // Block map: 0x84 blocks of 0x1000 bytes, then the terminator
    0x84, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    // gEfiAuthenticatedVariableGuid
    0x78, 0x2c, 0xf3, 0xaa, 0x7b, 0x94, 0x9a, 0x43, 0xa1, 0x80, 0x2e, 0x14, 0x4e, 0xc3, 0x77, 0x92,
    // Store size (0x3ffb8), formatted, healthy, reserved
    0xb8, 0xff, 0x03, 0x00, 0x5a, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// `EFI_FAULT_TOLERANT_WORKING_BLOCK_HEADER`
#[rustfmt::skip]
const FTW_WORKING_BLOCK_HEADER: [u8; 32] = [
    // gEdkiiWorkingBlockSignatureGuid
    0x2b, 0x29, 0x58, 0x9e, 0x68, 0x7c, 0x7d, 0x49, 0xa0, 0xce, 0x65, 0x00, 0xfd, 0x9f, 0x1b, 0x95,
    // CRC32, then the valid state flags
    0x2c, 0xaf, 0x2c, 0x64, 0xfe, 0xff, 0xff, 0xff,
    // Write queue size (0xfe0)
    0xe0, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Byte-identical to QEMU <= 11.1's `edk2-i386-vars.fd`, and Ubuntu's `OVMF_VARS_4M.fd`.
fn blank_x64_vars() -> Vec<u8> {
    let mut vars = vec![0xff; VARS_SIZE];
    vars[..STORE_HEADERS.len()].copy_from_slice(&STORE_HEADERS);
    vars[FTW_WORKING_BLOCK_OFFSET..FTW_WORKING_BLOCK_OFFSET + FTW_WORKING_BLOCK_HEADER.len()]
        .copy_from_slice(&FTW_WORKING_BLOCK_HEADER);
    vars
}

/// Writes to a unique file (also unique to the PID).
fn write_blank_x64_vars(temp: &Path) -> std::io::Result<PathBuf> {
    static COUNTER: AtomicU32 = AtomicU32::new(0);

    std::fs::create_dir_all(temp)?;
    let dest = temp.join(X64_VARS_FILENAME);
    let partial = temp.join(format!(
        "{X64_VARS_FILENAME}.{}-{}.tmp",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let result =
        std::fs::write(&partial, blank_x64_vars()).and_then(|()| std::fs::rename(&partial, &dest));
    if let Err(e) = result {
        let _ = std::fs::remove_file(&partial);
        return Err(e);
    }
    Ok(dest)
}

/// Pairs the x86_64 code image QEMU bundles in `share_dir` with a generated blank vars file in
/// `temp`. Returns `None` if there is no code image. Callers must prefer a real vars file, and copy
/// the generated one rather than booting from it directly.
pub fn bundled_x64_with_generated_vars(
    share_dir: &str,
    temp: &Path,
) -> anyhow::Result<Option<(String, String)>> {
    let code = Path::new(share_dir).join(X64_CODE_FILENAME);
    if !code.exists() {
        return Ok(None);
    }
    let vars = write_blank_x64_vars(temp).with_context(|| {
        format!(
            "Failed to generate UEFI vars for {} in {}",
            code.display(),
            temp.display()
        )
    })?;
    Ok(Some((
        code.to_string_lossy().into_owned(),
        vars.to_string_lossy().into_owned(),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("virtci-ovmf-vars-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn blank_vars_match_qemu_template() {
        let vars = blank_x64_vars();
        assert_eq!(vars.len(), 540_672);
        // Hash of `edk2-i386-vars.fd` from QEMU 11.1.0.
        assert_eq!(
            blake3::hash(&vars).to_hex().as_str(),
            "bc7ba590df577bc4b7591cb3ea6861ccbd86b77d3734e473e7b23d805b7cc1b8"
        );
    }

    #[test]
    fn code_without_vars_uses_generated_vars() {
        let dir = test_dir("generated");
        let temp = dir.join("temp");
        let expected_code = dir.join(X64_CODE_FILENAME);
        std::fs::write(&expected_code, b"code").unwrap();

        for _ in 0..2 {
            let (code, vars) = bundled_x64_with_generated_vars(dir.to_str().unwrap(), &temp)
                .unwrap()
                .unwrap();
            assert_eq!(Path::new(&code), expected_code);
            assert_eq!(std::fs::read(vars).unwrap(), blank_x64_vars());
        }
        assert_eq!(std::fs::read_dir(&temp).unwrap().count(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn missing_code_finds_nothing() {
        let dir = test_dir("missing");
        let temp = dir.join("temp");
        let found = bundled_x64_with_generated_vars(dir.to_str().unwrap(), &temp).unwrap();
        assert!(found.is_none());
        assert!(!temp.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
