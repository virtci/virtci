// Copyright (C) 2026 gabkhanfig
// SPDX-License-Identifier: GPL-2.0-only

use std::path::{Path, PathBuf};

use anyhow::Context;

use crate::VciGlobalPaths;
use crate::backend::qemu::ovmf_vars;
use crate::vm_image::{
    Arch, BackendConfig, GuestOs, ImageDescription, QemuConfig, SshConfig, UefiSplit, expand_path,
    localize_uefi_vars, read_line, read_line_with_default, save_config, validate_image_name,
};

/// Interactive QEMU image setup
/// 1. Image name (what to call it)
/// 2. Guest OS selection (will impact some defaults like tpm)
/// 3. Architecture (defaults to host)
/// 4. Path to existing qcow2 file
/// 5. SSH credentials
/// 6. UEFI config (not required)
/// 7. Advanced options (tpm, nvme, cpu model, extra drives/devices)
/// 8. Summary + confirmation
/// 9. Save .vci file
pub fn run_interactive_setup(paths: &VciGlobalPaths, system: bool) -> anyhow::Result<()> {
    println!("VCI QEMU Image Setup");
    println!("====================\n");

    let dest_home: PathBuf = if system {
        paths.system_home.clone()
    } else {
        paths.user_home.clone()
    };

    let name = prompt_image_name(paths)?;
    let guest_os = prompt_guest_os()?;
    let arch = prompt_architecture()?;
    let image_path = prompt_image_path()?;
    let ssh = prompt_ssh_config()?;
    let uefi = prompt_uefi_config(guest_os, arch, &paths.temp)?;
    let (tpm, nvme, cpu_model, additional_drives, additional_devices, readonly_isos) =
        prompt_advanced_options(guest_os, arch)?;

    #[cfg(target_os = "windows")]
    let needs_wsl2 =
        crate::backend::qemu::image_runs_in_wsl2(tpm, uefi.is_some(), arch, paths.wsl.as_ref());
    #[cfg(target_os = "windows")]
    if uefi.is_some() && !tpm && !needs_wsl2 {
        eprintln!("UEFI image will run natively on the Windows host under TCG emulation.");
    }

    #[cfg(target_os = "windows")]
    let wsl_distro: Option<String> = if needs_wsl2 {
        match &paths.wsl {
            None => anyhow::bail!(
                "A WSL2 distro is required for TPM VMs on Windows \
                 (swtpm is unavailable on the Windows host)."
            ),
            Some(wsl_paths) => Some(wsl_paths.distro.clone()),
        }
    } else {
        None
    };

    #[cfg_attr(not(target_os = "windows"), allow(unused_mut))]
    let mut config = ImageDescription {
        name,
        os: guest_os,
        arch,
        ssh,
        managed: None,
        backend: BackendConfig::Qemu(QemuConfig {
            image: image_path,
            uefi,
            cpu_model,
            additional_drives,
            additional_devices,
            tpm,
            nvme,
            readonly_isos,
        }),
        remote: None,
        #[cfg(target_os = "windows")]
        wsl_distro,
    };

    print_summary(&config);

    if prompt_yes_no("Save this configuration?", true)? {
        #[cfg(target_os = "windows")]
        if needs_wsl2 {
            let wsl = paths
                .wsl
                .as_ref()
                .expect("TPM/UEFI requires WSL2 paths (validated above)");
            if system {
                anyhow::bail!(
                    "Setting up a TPM or UEFI image with --system is not yet supported; \
                     omit --system to install it into your user home."
                );
            }
            stage_qemu_image_into_wsl(&mut config, wsl)?;
            let dest_vci = wsl
                .to_unc(&wsl.user_home)
                .join(format!("{}.vci", config.name));
            let vci_out =
                serde_json::to_string_pretty(&config).context("Failed to serialize config")?;
            std::fs::write(&dest_vci, vci_out)
                .with_context(|| format!("Failed to write {}", dest_vci.display()))?;
            println!(
                "\nSaved to {} (in WSL distro '{}')",
                dest_vci.display(),
                wsl.distro
            );
            println!("Use in workflows with: image: {}", config.name);
            return Ok(());
        }

        localize_uefi_vars(&mut config, &dest_home, system).map_err(anyhow::Error::msg)?;
        save_config(&config, &dest_home, system).map_err(anyhow::Error::msg)?;
        println!("\nSaved to {}/{}.vci", dest_home.display(), config.name);
        println!("Use in workflows with: image: {}", config.name);
    } else {
        println!("Setup cancelled.");
    }

    Ok(())
}

#[cfg(target_os = "windows")]
fn copy_host_file_into_wsl(
    src_host: &str,
    dest_wsl: &str,
    distro: &str,
    label: &str,
) -> anyhow::Result<()> {
    let file =
        std::fs::File::open(src_host).with_context(|| format!("Failed to open {src_host}"))?;
    let size = file
        .metadata()
        .with_context(|| format!("Failed to stat {src_host}"))?
        .len();
    let mut reader = crate::vm_image::progress::ProgressReader::new(file, size, label.to_string());

    let mut child = std::process::Command::new("wsl")
        .args([
            "-d",
            distro,
            "--",
            "sh",
            "-c",
            &format!("cat > '{dest_wsl}'"),
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .with_context(|| format!("Failed to spawn `wsl` to write {dest_wsl}"))?;

    let mut stdin = child
        .stdin
        .take()
        .context("Failed to capture `wsl` stdin")?;
    let copy_res = std::io::copy(&mut reader, &mut stdin);
    drop(stdin); // close so the in-distro `cat` sees EOF

    let output = child
        .wait_with_output()
        .context("Failed to wait on `wsl` writer")?;
    if !output.status.success() {
        anyhow::bail!(
            "Writing {dest_wsl} into WSL failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    copy_res.with_context(|| format!("Failed to stream {src_host} into WSL"))?;
    Ok(())
}

#[cfg(target_os = "windows")]
fn stage_file(src_host: &str, managed_dir: &str, distro: &str) -> anyhow::Result<String> {
    let base = crate::vm_image::export::filename_of(src_host);
    let dest = format!("{}/{}", managed_dir.trim_end_matches('/'), base);
    copy_host_file_into_wsl(src_host, &dest, distro, &format!("Copying {base}"))?;
    Ok(dest)
}

#[cfg(target_os = "windows")]
fn stage_drive_into_wsl(drive: &str, managed_dir: &str, distro: &str) -> anyhow::Result<String> {
    let mut out = Vec::new();
    for part in drive.split(',') {
        if let Some(file) = part.strip_prefix("file=") {
            let dest = stage_file(file, managed_dir, distro)?;
            out.push(format!("file={dest}"));
        } else {
            out.push(part.to_string());
        }
    }
    Ok(out.join(","))
}

#[cfg(target_os = "windows")]
fn stage_qemu_image_into_wsl(
    config: &mut ImageDescription,
    wsl: &crate::global_paths::WslPaths,
) -> anyhow::Result<()> {
    let distro = wsl.distro.clone();
    let wsl_home = wsl.user_home.trim_end_matches('/');
    let managed_dir = format!("{wsl_home}/{}", config.name);

    crate::vm_image::import::wsl_mkdir_p(&distro, &managed_dir)?;

    println!("\nStaging image files into WSL distro '{distro}' (ext4)...");

    let BackendConfig::Qemu(ref mut qemu) = config.backend else {
        anyhow::bail!("stage_qemu_image_into_wsl called on a non-QEMU image");
    };

    qemu.image = stage_file(&qemu.image, &managed_dir, &distro)?;

    if let Some(ref mut uefi) = qemu.uefi {
        uefi.code = stage_file(&uefi.code, &managed_dir, &distro)?;
        uefi.vars = stage_file(&uefi.vars, &managed_dir, &distro)?;
    }

    if let Some(ref mut drives) = qemu.additional_drives {
        for drive in drives.iter_mut() {
            *drive = stage_drive_into_wsl(drive, &managed_dir, &distro)?;
        }
    }

    if let Some(ref mut isos) = qemu.readonly_isos {
        for iso in isos.iter_mut() {
            *iso = stage_file(iso, &managed_dir, &distro)?;
        }
    }

    config.managed = Some(true);
    Ok(())
}

/// Step 1
fn prompt_image_name(paths: &VciGlobalPaths) -> anyhow::Result<String> {
    println!("Step 1: Image Name");
    println!("  This name will be used in workflow files (e.g., image: win-11-arm64)");

    loop {
        let name = read_line("Image name: ")?;

        match validate_image_name(&name, paths) {
            Ok(()) => {
                println!();
                return Ok(name);
            }
            Err(e) => {
                println!("  Error: {e}\n");
            }
        }
    }
}

/// Step 2
fn prompt_guest_os() -> anyhow::Result<GuestOs> {
    println!("Step 2: Guest OS");
    println!("  1) Linux");
    println!("  2) macOS");
    println!("  3) Windows");
    println!("  4) FreeBSD");
    println!("  5) Other");

    loop {
        let input = read_line("Select OS [1-5]: ")?;

        let os = match input.as_str() {
            "1" => GuestOs::Linux,
            "2" => GuestOs::MacOS,
            "3" => GuestOs::Windows,
            "4" => GuestOs::FreeBSD,
            "5" => GuestOs::Other,
            _ => {
                println!("  Error: Invalid selection. Enter 1-5.\n");
                continue;
            }
        };

        println!();
        return Ok(os);
    }
}

/// Step 3
fn prompt_architecture() -> anyhow::Result<Arch> {
    let default = match std::env::consts::ARCH {
        "x86_64" => Arch::X64,
        "aarch64" => Arch::ARM64,
        "riscv64" => Arch::RISCV64,
        _ => panic!("Unsupported CPU architecture"),
    };

    let default_num = match default {
        Arch::X64 => "1",
        Arch::ARM64 => "2",
        Arch::RISCV64 => "3",
    };

    println!("Step 3: Architecture");
    println!("  1) x64");
    println!("  2) arm64");
    println!("  3) riscv64");

    loop {
        let input = read_line_with_default("Select architecture", default_num)?;

        let arch = match input.as_str() {
            "1" => Arch::X64,
            "2" => Arch::ARM64,
            "3" => Arch::RISCV64,
            _ => {
                println!("  Error: Invalid selection. Enter 1-3.\n");
                continue;
            }
        };

        println!();
        return Ok(arch);
    }
}

/// Step 4
fn prompt_image_path() -> anyhow::Result<String> {
    println!("Step 4: Disk Image Path");
    println!("  Path to the qcow2 disk image file.");

    loop {
        let input = read_line("Image path: ")?;

        if input.is_empty() {
            println!("  Error: Path cannot be empty.\n");
            continue;
        }

        let expanded = expand_path(&input);

        if !expanded.exists() {
            println!("  Error: File does not exist: {}\n", expanded.display());
            continue;
        }

        if !expanded.is_file() {
            println!("  Error: Path is not a file: {}\n", expanded.display());
            continue;
        }

        match validate_qcow2(&expanded) {
            Ok(()) => {}
            Err(e) => {
                println!("  Error: {e}\n");
                continue;
            }
        }

        let absolute = expanded
            .canonicalize()
            .unwrap_or(expanded)
            .to_string_lossy()
            .to_string();

        println!("  Using: {absolute}\n");
        return Ok(absolute);
    }
}

/// https://www.qemu.org/docs/master/interop/qcow2.html
fn validate_qcow2(path: &std::path::Path) -> anyhow::Result<()> {
    // Bytes 0 - 3 "QFI\xfb"
    const QCOW2_MAGIC: [u8; 4] = [0x51, 0x46, 0x49, 0xFB];

    use std::io::Read;

    let mut file = std::fs::File::open(path).context("Cannot open file")?;

    let mut header = [0u8; 8];
    file.read_exact(&mut header)
        .context("Cannot read file header")?;

    if header[0..4] != QCOW2_MAGIC {
        anyhow::bail!("Not a valid qcow2 file (invalid magic bytes)");
    }

    // Bytes 4-7 version number (2 or 3 big-endian u32)
    let version = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
    if version != 2 && version != 3 {
        anyhow::bail!("Unsupported qcow2 version: {version} (expected 2 or 3)");
    }

    Ok(())
}

/// Step 5
fn prompt_ssh_config() -> anyhow::Result<SshConfig> {
    println!("Step 5: SSH Configuration");
    println!("  1) Password");
    println!("  2) SSH Key");

    let auth_method = loop {
        let input = read_line("Select auth method [1-2]: ")?;
        match input.as_str() {
            "1" => break 1,
            "2" => break 2,
            _ => {
                println!("  Error: Invalid selection. Enter 1 or 2.\n");
            }
        }
    };

    println!();

    let user = loop {
        let input = read_line("Username: ")?;
        if input.is_empty() {
            println!("  Error: Username cannot be empty.\n");
            continue;
        }
        break input;
    };

    if auth_method == 1 {
        let pass = loop {
            let input = read_line("Password: ")?;
            if input.is_empty() {
                println!("  Error: Password cannot be empty.\n");
                continue;
            }
            break input;
        };

        println!();
        Ok(SshConfig {
            user,
            pass: Some(pass),
            key: None,
        })
    } else {
        let key = loop {
            let input = read_line("Private key path: ")?;
            if input.is_empty() {
                println!("  Error: Key path cannot be empty.\n");
                continue;
            }

            let expanded = expand_path(&input);
            if !expanded.exists() {
                println!("  Error: File does not exist: {}\n", expanded.display());
                continue;
            }
            if !expanded.is_file() {
                println!("  Error: Path is not a file: {}\n", expanded.display());
                continue;
            }

            let absolute = expanded
                .canonicalize()
                .unwrap_or(expanded)
                .to_string_lossy()
                .to_string();

            println!("  Using: {absolute}\n");
            break absolute;
        };

        Ok(SshConfig {
            user,
            pass: None,
            key: Some(key),
        })
    }
}

/// Step 6
fn prompt_uefi_config(os: GuestOs, arch: Arch, temp: &Path) -> anyhow::Result<Option<UefiSplit>> {
    println!("Step 6: UEFI Configuration");

    if matches!(os, GuestOs::Windows) {
        println!("  WARNING: Windows 11 requires UEFI. Only skip if using an older version.");
    }
    if matches!(arch, Arch::ARM64 | Arch::RISCV64) {
        println!("  NOTE: {arch:?} VMs typically require UEFI firmware.");
    }

    println!("  1) No UEFI (legacy BIOS)");
    println!("  2) UEFI (code + vars files)");

    let default_uefi =
        matches!(os, GuestOs::Windows) || matches!(arch, Arch::ARM64 | Arch::RISCV64);

    let choice = loop {
        let default_str = if default_uefi { "2" } else { "1" };
        let input = read_line_with_default("Select UEFI mode", default_str)?;
        match input.as_str() {
            "1" => break 1,
            "2" => break 2,
            _ => {
                println!("  Error: Invalid selection. Enter 1 or 2.\n");
            }
        }
    };

    if choice == 1 {
        println!();
        return Ok(None);
    }

    println!();

    let defaults = find_uefi_firmware(arch, temp)?;

    let default_code: Option<&str> = defaults.as_ref().map(|(code, _)| code.as_str());
    let default_vars: Option<&str> = defaults.as_ref().map(|(_, vars)| vars.as_str());

    let code = prompt_uefi_file("UEFI code file", default_code)?;
    let vars = prompt_uefi_file("UEFI vars file", default_vars)?;

    println!();
    Ok(Some(UefiSplit { code, vars }))
}

fn prompt_uefi_file(label: &str, default: Option<&str>) -> anyhow::Result<String> {
    loop {
        let input = if let Some(def) = default {
            read_line_with_default(label, def)?
        } else {
            read_line(&format!("{label}: "))?
        };

        if input.is_empty() {
            println!("  Error: Path cannot be empty.\n");
            continue;
        }

        let expanded = expand_path(&input);

        if !expanded.exists() {
            println!("  Error: File does not exist: {}\n", expanded.display());
            continue;
        }

        if !expanded.is_file() {
            println!("  Error: Path is not a file: {}\n", expanded.display());
            continue;
        }

        let absolute = expanded
            .canonicalize()
            .unwrap_or(expanded)
            .to_string_lossy()
            .to_string();

        return Ok(absolute);
    }
}

/// The 4M variants seem to work best for x64? Maybe? This will try to find the firmware.
/// `temp` is where a vars file is generated if QEMU only bundles the code. See [`ovmf_vars`].
pub fn find_uefi_firmware(arch: Arch, temp: &Path) -> anyhow::Result<Option<(String, String)>> {
    let candidates: Vec<(&str, &str)> = match arch {
        Arch::ARM64 => vec![
            // macOS Homebrew
            (
                "/opt/homebrew/share/qemu/edk2-aarch64-code.fd",
                "/opt/homebrew/share/qemu/edk2-arm-vars.fd",
            ),
            // QEMU 11.2 renamed its bundled vars file.
            (
                "/opt/homebrew/share/qemu/edk2-aarch64-code.fd",
                "/opt/homebrew/share/qemu/edk2-aarch64-vars.fd",
            ),
            // Linux (various distros)
            (
                "/usr/share/AAVMF/AAVMF_CODE.fd",
                "/usr/share/AAVMF/AAVMF_VARS.fd",
            ),
            (
                "/usr/share/edk2/aarch64/QEMU_EFI-pflash.raw",
                "/usr/share/edk2/aarch64/vars-template-pflash.raw",
            ),
            // Windows
            (
                "C:\\Program Files\\qemu\\share\\edk2-aarch64-code.fd",
                "C:\\Program Files\\qemu\\share\\edk2-arm-vars.fd",
            ),
            // QEMU 11.2 renamed its bundled vars file.
            (
                "C:\\Program Files\\qemu\\share\\edk2-aarch64-code.fd",
                "C:\\Program Files\\qemu\\share\\edk2-aarch64-vars.fd",
            ),
        ],
        Arch::X64 => vec![
            // Linux Ubuntu/Debian (4M first)
            (
                "/usr/share/OVMF/OVMF_CODE_4M.fd",
                "/usr/share/OVMF/OVMF_VARS_4M.fd",
            ),
            // Linux Arch (4M)
            (
                "/usr/share/edk2-ovmf/x64/OVMF_CODE.4m.fd",
                "/usr/share/edk2-ovmf/x64/OVMF_VARS.4m.fd",
            ),
            // Linux Ubuntu/Debian (fallback)
            (
                "/usr/share/OVMF/OVMF_CODE.fd",
                "/usr/share/OVMF/OVMF_VARS.fd",
            ),
            // Linux Fedora
            (
                "/usr/share/edk2/ovmf/OVMF_CODE.fd",
                "/usr/share/edk2/ovmf/OVMF_VARS.fd",
            ),
            // macOS Homebrew
            (
                "/opt/homebrew/share/qemu/edk2-x86_64-code.fd",
                "/opt/homebrew/share/qemu/edk2-i386-vars.fd",
            ),
            // Windows
            (
                "C:\\Program Files\\qemu\\share\\edk2-x86_64-code.fd",
                "C:\\Program Files\\qemu\\share\\edk2-i386-vars.fd",
            ),
        ],
        Arch::RISCV64 => vec![
            // Linux Ubuntu/Debian (qemu-efi-riscv64 package)
            (
                "/usr/share/qemu-efi-riscv64/RISCV_VIRT_CODE.fd",
                "/usr/share/qemu-efi-riscv64/RISCV_VIRT_VARS.fd",
            ),
            // Linux Fedora / Arch (edk2-riscv64)
            (
                "/usr/share/edk2/riscv64/RISCV_VIRT_CODE.fd",
                "/usr/share/edk2/riscv64/RISCV_VIRT_VARS.fd",
            ),
            // macOS Homebrew
            (
                "/opt/homebrew/share/qemu/edk2-riscv-code.fd",
                "/opt/homebrew/share/qemu/edk2-riscv-vars.fd",
            ),
            // QEMU 11.2 renamed its bundled firmware.
            (
                "/opt/homebrew/share/qemu/edk2-riscv64-code.fd",
                "/opt/homebrew/share/qemu/edk2-riscv64-vars.fd",
            ),
            // Windows
            (
                "C:\\Program Files\\qemu\\share\\edk2-riscv-code.fd",
                "C:\\Program Files\\qemu\\share\\edk2-riscv-vars.fd",
            ),
            // QEMU 11.2 renamed its bundled firmware.
            (
                "C:\\Program Files\\qemu\\share\\edk2-riscv64-code.fd",
                "C:\\Program Files\\qemu\\share\\edk2-riscv64-vars.fd",
            ),
        ],
    };

    for (code, vars) in candidates {
        if std::path::Path::new(code).exists() && std::path::Path::new(vars).exists() {
            return Ok(Some((code.to_string(), vars.to_string())));
        }
    }

    if matches!(arch, Arch::X64) {
        for share_dir in [
            ovmf_vars::HOMEBREW_QEMU_SHARE,
            ovmf_vars::WINDOWS_QEMU_SHARE,
        ] {
            let found = ovmf_vars::bundled_x64_with_generated_vars(share_dir, temp)?;
            if found.is_some() {
                return Ok(found);
            }
        }
    }

    Ok(None)
}

/// Step 7
#[allow(clippy::type_complexity)]
fn prompt_advanced_options(
    os: GuestOs,
    arch: Arch,
) -> anyhow::Result<(
    bool,
    bool,
    Option<String>,
    Option<Vec<String>>,
    Option<Vec<String>>,
    Option<Vec<String>>,
)> {
    println!("Step 7: Advanced Options");

    let default_tpm = matches!(os, GuestOs::Windows);
    let default_nvme = false;
    let is_macos_x64 = matches!((os, arch), (GuestOs::MacOS, Arch::X64));
    let default_cpu_model: Option<&str> = if is_macos_x64 {
        Some("Nehalem,vendor=GenuineIntel")
    } else {
        None
    };

    println!("  Defaults for {os:?} {arch:?}:");
    println!(
        "    TPM: {}",
        if default_tpm { "enabled" } else { "disabled" }
    );
    if matches!(os, GuestOs::Windows) {
        println!("      (Windows 11 requires TPM)");
    }
    println!("    NVMe: disabled (virtio-blk)");
    println!("      (Use NVMe if VM was created with UTM - UTM uses NVMe by default)");
    println!("      (If VM fails to boot, try recreating config with NVMe enabled)");
    if let Some(cpu) = default_cpu_model {
        println!("    CPU model: {cpu}");
    }
    if is_macos_x64 {
        println!("    macOS x64 requires OpenCore bootloader and Apple SMC device");
    }
    println!();

    let customize = prompt_yes_no("Customize advanced options?", false)?;

    let tpm;
    let nvme;
    let cpu_model;
    let additional_drives;
    let additional_devices;

    if customize {
        println!();

        if matches!(os, GuestOs::Windows) {
            println!("  TPM (Trusted Platform Module)");
            println!("    Windows 11 requires TPM 2.0");
            tpm = prompt_yes_no("  Enable TPM?", default_tpm)?;
        } else {
            tpm = prompt_yes_no("Enable TPM?", default_tpm)?;
        }

        println!();
        println!("  Storage Controller");
        println!("    virtio-blk: Better performance, standard for QEMU");
        println!("    NVMe: Required for VMs created with UTM (macOS VM manager)");
        nvme = prompt_yes_no("  Use NVMe instead of virtio-blk?", default_nvme)?;

        println!();
        cpu_model = if let Some(default) = default_cpu_model {
            let input = read_line_with_default("CPU model", default)?;
            Some(input)
        } else {
            let input = read_line("CPU model (enter for auto): ")?;
            if input.is_empty() { None } else { Some(input) }
        };

        if is_macos_x64 {
            let (drives, devices) = prompt_macos_x64_config()?;
            additional_drives = drives;
            additional_devices = devices;
        } else {
            additional_drives = None;
            additional_devices = None;
        }
    } else {
        tpm = default_tpm;
        nvme = default_nvme;
        cpu_model = default_cpu_model.map(std::string::ToString::to_string);

        if is_macos_x64 {
            // needs OpenCore anyways
            println!();
            println!("  macOS x64 requires OpenCore bootloader configuration.");
            let (drives, devices) = prompt_macos_x64_config()?;
            additional_drives = drives;
            additional_devices = devices;
        } else {
            additional_drives = None;
            additional_devices = None;
        }
    }

    let readonly_isos = prompt_readonly_isos()?;

    println!();
    Ok((
        tpm,
        nvme,
        cpu_model,
        additional_drives,
        additional_devices,
        readonly_isos,
    ))
}

pub fn prompt_yes_no(prompt: &str, default: bool) -> anyhow::Result<bool> {
    let default_str = if default { "Y/n" } else { "y/N" };
    loop {
        let input = read_line(&format!("{prompt} [{default_str}]: "))?;
        match input.to_lowercase().as_str() {
            "" => return Ok(default),
            "y" | "yes" => return Ok(true),
            "n" | "no" => return Ok(false),
            _ => {
                println!("  Error: Enter y or n.\n");
            }
        }
    }
}

#[allow(clippy::type_complexity)]
fn prompt_macos_x64_config() -> anyhow::Result<(Option<Vec<String>>, Option<Vec<String>>)> {
    println!();
    println!("  OpenCore Bootloader");
    println!("    macOS on QEMU x64 requires an OpenCore bootloader image.");
    println!("    See the following links for potential setup:");
    println!(
        "    - https://github.com/quickemu-project/quickemu/wiki/03-Create-macOS-virtual-machines"
    );
    println!("    - https://github.com/kholia/OSX-KVM");

    let opencore_path = loop {
        let input = read_line("  OpenCore qcow2 path: ")?;
        if input.is_empty() {
            println!("    Error: OpenCore path is required for macOS x64.\n");
            continue;
        }

        let expanded = expand_path(&input);
        if !expanded.exists() {
            println!("    Error: File does not exist: {}\n", expanded.display());
            continue;
        }
        if !expanded.is_file() {
            println!("    Error: Path is not a file: {}\n", expanded.display());
            continue;
        }

        let absolute = expanded
            .canonicalize()
            .unwrap_or(expanded)
            .to_string_lossy()
            .to_string();

        break absolute;
    };

    let additional_drives = vec![format!(
        "id=BootLoader,if=none,format=qcow2,file={}",
        opencore_path
    )];

    let additional_devices = vec![
        "isa-applesmc,osk=ourhardworkbythesewordsguardedpleasedontsteal(c)AppleComputerInc"
            .to_string(),
        "ahci,id=ahci".to_string(),
        "ide-hd,bus=ahci.0,drive=BootLoader,bootindex=0".to_string(),
        "virtio-blk-pci,drive=SystemDisk".to_string(),
    ];

    println!("    Using: {opencore_path}");

    Ok((Some(additional_drives), Some(additional_devices)))
}

fn prompt_readonly_isos() -> anyhow::Result<Option<Vec<String>>> {
    println!();
    println!("  Read-only ISO drives (optional)");
    println!("    Attach raw ISO images as read-only virtio drives.");
    println!("    Useful for cloud-init seed ISOs, data discs, etc.");
    println!("    Enter one path for line, or enter to skip/finish.");

    let mut isos: Vec<String> = Vec::new();

    loop {
        let prompt = if isos.is_empty() {
            "  ISO path (enter to skip): ".to_string()
        } else {
            format!("  ISO path {} (enter to finish): ", isos.len() + 1)
        };

        let input = read_line(&prompt)?;

        if input.is_empty() {
            break;
        }

        let expanded = expand_path(&input);

        if !expanded.exists() {
            println!("    Error: File does not exist: {}\n", expanded.display());
            continue;
        }

        if !expanded.is_file() {
            println!("    Error: Path is not a file: {}\n", expanded.display());
            continue;
        }

        let absolute = expanded
            .canonicalize()
            .unwrap_or(expanded)
            .to_string_lossy()
            .to_string();

        println!("    Added: {absolute}");
        isos.push(absolute);
    }

    if isos.is_empty() {
        Ok(None)
    } else {
        Ok(Some(isos))
    }
}

fn print_summary(config: &ImageDescription) {
    println!();
    println!("Configuration Summary");
    println!("=====================");
    println!("  Name: {}", config.name);
    println!("  OS: {:?}", config.os);
    println!("  Architecture: {:?}", config.arch);
    println!();

    match &config.backend {
        BackendConfig::Qemu(qemu) => {
            println!("  QEMU Backend:");
            println!("    Image: {}", qemu.image);
            if let Some(ref uefi) = qemu.uefi {
                println!("    UEFI code: {}", uefi.code);
                println!("    UEFI vars: {}", uefi.vars);
            } else {
                println!("    UEFI: disabled (legacy BIOS)");
            }
            println!("    TPM: {}", if qemu.tpm { "enabled" } else { "disabled" });
            println!(
                "    NVMe: {}",
                if qemu.nvme {
                    "enabled"
                } else {
                    "disabled (virtio-blk)"
                }
            );
            if let Some(ref cpu) = qemu.cpu_model {
                println!("    CPU model: {cpu}");
            }
            if let Some(ref drives) = qemu.additional_drives {
                println!("    Additional drives: {}", drives.len());
                for drive in drives {
                    println!("      - {drive}");
                }
            }
            if let Some(ref devices) = qemu.additional_devices {
                println!("    Additional devices: {}", devices.len());
                for device in devices {
                    println!("      - {device}");
                }
            }
            if let Some(ref isos) = qemu.readonly_isos {
                println!("    Read-only ISOs: {}", isos.len());
                for iso in isos {
                    println!("      - {iso}");
                }
            }
        }
        // BackendConfig::Tart(tart) => {
        //     println!("  Tart Backend:");
        //     println!("    VM name: {}", tart.vm_name);
        // }
        BackendConfig::Tart(_) => {}
    }

    println!();
    println!("  SSH:");
    println!("    User: {}", config.ssh.user);
    if config.ssh.pass.is_some() {
        println!("    Auth: password");
    } else if let Some(ref key) = config.ssh.key {
        println!("    Auth: key ({key})");
    }
    println!();
}
