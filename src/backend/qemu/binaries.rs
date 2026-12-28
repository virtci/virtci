// Copyright (C) 2026 gabkhanfig
// SPDX-License-Identifier: GPL-2.0-only

use std::process::Command;
use std::sync::Arc;
use std::{path::Path, sync::Mutex};

use anyhow::Context;

use crate::util::bin_version::BinVersion;
use crate::{
    backend::{exec::TargetChildProcess, qemu::backend::SerialMode},
    util::cpu_arch::Arch,
    vm_image::HostExecTarget,
};

/// Build a [`Command`] that runs `program` on `exec_target`, wrapping through
/// `wsl -d <distro> --` (the target's own distro, not necessarily the default) when the
/// target is WSL2 — so binary probes run in the same distro the images are stored in.
pub fn target_command(exec_target: &HostExecTarget, program: &str) -> Command {
    match exec_target {
        HostExecTarget::WSL2(distro) => {
            let mut cmd = Command::new("wsl");
            cmd.args(["-d", distro.as_str(), "--", program]);
            cmd
        }
        _ => Command::new(program),
    }
}

/// Resolve the `qemu-system-<arch>` binary for `exec_target`, confirm it is
/// functional (by reading its version), and optionally require TPM support.
///
/// `exec_target` selects *how* the binary is invoked, not just where it lives:
/// [`HostExecTarget::WSL2`] runs everything through `wsl -d <distro> --` inside the
/// target's distro, so this works from a Windows host driving QEMU in WSL2.
///
/// # Returns
///
/// On `Ok`, the first tuple member is the binary to run (a path or bare name,
/// without any `wsl --` prefix, so re-wrap with the same target when launching),
/// and the second is the first line of its version output.
pub fn qemu_system_binary(
    arch: Arch,
    exec_target: &HostExecTarget,
    check_tpm: bool,
) -> anyhow::Result<(String, BinVersion)> {
    if check_tpm {
        assert!(!matches!(exec_target, HostExecTarget::WindowsNative));
    }

    let binary = resolve_system_binary(arch, exec_target);

    // winget installs x86_64-only QEMU, which on a Windows ARM64 host installs AND
    // prints to stdout with `--version` perfectly fine under Prism emulation, but crashes in the
    // Windows unwinder silently the moment TCG executes guest code. macOS and Linux have the
    // same shape: Rosetta 2, and Linux binfmt_misc handlers (FEX/box64/qemu-user, the latter
    // often registered globally by Docker multi-arch tooling), silently run wrong-arch QEMU
    // with hardware acceleration broken and TCG doubly emulated.
    // WSL2 needs the same check but in-distro.
    match exec_target {
        #[cfg(target_os = "windows")]
        HostExecTarget::WSL2(distro) => {
            ensure_built_for_wsl2_distro(distro, &binary)?;
        }
        #[cfg(not(target_os = "windows"))]
        HostExecTarget::WSL2(_) => {}
        _ => ensure_built_for_native_host(&binary)?,
    }

    let version = query_version(&binary, exec_target)
        .with_context(|| format!("QEMU binary '{binary}' is not functional"))?;

    if check_tpm {
        ensure_tpm_support(&binary, exec_target)?;
    }

    let version = BinVersion::from_qemu_version_string(&version)?;

    Ok((binary, version))
}

/// Resolve the `qemu-img` binary for `exec_target`, and confirm it is functional.
///
/// `exec_target` selects how the binary is invoked, not just where it is.
/// [`HostExecTarget::WSL2`] runs everything through `wsl -d <distro> --` inside the
/// target's distro, so this works from a Windows host driving QEMU in WSL2.
///
/// # Returns
///
/// On `Ok`, the first tuple member is the binary to run (a path or bare name,
/// without any `wsl --` prefix, so re-wrap with the same target when launching),
/// and the second is the first line of its version output.
pub fn qemu_image_binary(exec_target: &HostExecTarget) -> anyhow::Result<(String, String)> {
    let binary = resolve_img_binary(exec_target);
    let version = query_version(&binary, exec_target)
        .with_context(|| format!("QEMU img binary '{binary}' is not functional"))?;

    Ok((binary, version))
}

#[cfg_attr(not(target_os = "windows"), allow(unused_variables))]
pub fn qemu_machine(arch: Arch, exec_target: &HostExecTarget) -> &'static str {
    match arch {
        Arch::X64 => {
            // Emulate the APIC for windows hypervisor
            #[cfg(target_os = "windows")]
            if matches!(exec_target, HostExecTarget::WindowsNative) {
                return "q35,kernel-irqchip=off";
            }
            return "q35";
        }
        Arch::RISCV64 | Arch::ARM64 => "virt",
    }
}

/// Detect HVK (Hypervisor.framework) for a Mac host. Necessary for acceleration.
/// Possible for `kern.hv_support` to not be a registered sysctl oid, still means
/// no accel.
pub fn hvf_available() -> bool {
    if !cfg!(target_os = "macos") {
        return false;
    }
    std::process::Command::new("sysctl")
        .args(["-n", "kern.hv_support"])
        .output()
        .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "1")
}

/// QEMU older than 9.2 has an incorrect assertion in it's ARM software page-table walker
/// (`regime_is_user`, reached via `E10_*` translation regimes).
///
/// Some modern arm64 kernels can trigger this during boot, so you may see something like:
///
/// `ERROR:target/arm/internals.h:767:regime_is_user: code should not be reached`.
///
/// Only TCG code paths can encounter this. Only warn, not hard error.
pub fn warn_arm64_tcg_on_old_qemu(version: &BinVersion) {
    use colored::Colorize;

    let min_fixed_version = BinVersion {
        major: 9,
        minor: 2,
        patch: 0,
    };
    if (*version) < min_fixed_version {
        eprintln!(
            "{}",
            format!(
                "Warning: QEMU {}.{}.{} runs this ARM64 guest under TCG emulation, which \
                 before QEMU 9.2.0 can abort while booting modern arm64 kernels \
                 (\"regime_is_user: code should not be reached\"). If the VM dies during boot, \
                 upgrade QEMU to 9.2.0 or newer.",
                version.major, version.minor, version.patch
            )
            .yellow()
        );
    }
}

/// `hv-stimer` needs `hv-synic`, `hv-vpindex` and `hv-time`. `hv-synic` and `hv-stimer` must be
/// enabled together, or Windows keeps the RTC storm. See
/// <https://www.qemu.org/docs/master/system/i386/hyperv.html>.
const HYPERV_ENLIGHTENMENTS: &str = "hv-relaxed,hv-vapic,hv-spinlocks=0x1fff,hv-vpindex,\
hv-runtime,hv-synic,hv-stimer,hv-time,hv-frequencies,hv-tlbflush,hv-ipi";

/// Append [`HYPERV_ENLIGHTENMENTS`] to `cpu` for an x86_64 Windows guest running under KVM. These
/// are KVM features, so HVF/WHPX/TCG launches are left alone.
fn with_hyperv_enlightenments_if_needed(
    cpu: &str,
    arch: Arch,
    os: crate::vm_image::GuestOs,
    exec_target: &HostExecTarget,
    hw_accel: bool,
) -> String {
    let kvm = hw_accel && matches!(exec_target, HostExecTarget::Linux | HostExecTarget::WSL2(_));
    if kvm && arch == Arch::X64 && os == crate::vm_image::GuestOs::Windows {
        format!("{cpu},{HYPERV_ENLIGHTENMENTS}")
    } else {
        cpu.to_string()
    }
}

/// `hw_accel` is whether a same-arch hardware accelerator (KVM/HVF) is usable
/// for this launch, NOT whether one was merely requested.
#[allow(clippy::match_same_arms)]
#[allow(unused_variables)]
pub fn qemu_cpu(
    arch: Arch,
    exec_target: &HostExecTarget,
    hw_accel: bool,
    version: &BinVersion,
) -> &'static str {
    match arch {
        Arch::X64 => {
            // WHPX is sensitive to CPUID values set during vCPU initialization.
            // -cpu host (even with stripped flags) passes through host XSAVE
            // feature bits and other CPUID leaves that WHPX cannot handle,
            // causing an immediate triple-fault before the BIOS executes a
            // single instruction. qemu64 uses a fixed minimal CPUID set with
            // no host-derived values, which WHPX initializes correctly.
            #[cfg(target_os = "windows")]
            if matches!(exec_target, HostExecTarget::WindowsNative) {
                return "qemu64";
            }
            #[cfg(target_arch = "x86_64")]
            return "max";
            #[cfg(not(target_arch = "x86_64"))]
            return "qemu64";
        }
        Arch::RISCV64 => "max",
        Arch::ARM64 => {
            // `host` passes the host CPU through and only exists under KVM/HVF.
            #[cfg(target_arch = "aarch64")]
            if hw_accel {
                return "host";
            }
            let min_version_with_neoverse_n1 = BinVersion {
                major: 7,
                minor: 0,
                patch: 0,
            };
            if (*version) < min_version_with_neoverse_n1 {
                eprintln!(
                    "You are using QEMU {}.{}.{} which doesn't support `-cpu neoverse-n1`. \
                You may encounter issues using more recent arm64 UEFI firmware while using `-cpu max`. \
                If so, please update to QEMU 7.0.0 or higher.",
                    version.major, version.minor, version.patch
                );
                "max"
            } else {
                "neoverse-n1"
            }
        }
    }
}

fn resolve_system_binary(arch: Arch, exec_target: &HostExecTarget) -> String {
    if let Ok(custom) = std::env::var("VIRTCI_QEMU_BINARY") {
        return custom;
    }

    let base = match arch {
        Arch::X64 => "qemu-system-x86_64",
        Arch::ARM64 => "qemu-system-aarch64",
        Arch::RISCV64 => "qemu-system-riscv64",
    };

    if matches!(exec_target, HostExecTarget::WindowsNative) {
        let exe = format!("{base}.exe");
        let candidates = [
            // MSYS2 UCRT64 (mingw-w64-ucrt-x86_64-qemu) DOES NOT INCLUDE TPM SUPPORT ITS A LIE
            format!("C:\\msys64\\ucrt64\\bin\\{exe}"),
            // MSYS2 MINGW64
            format!("C:\\msys64\\mingw64\\bin\\{exe}"),
            // Official QEMU Windows installer ALSO DOESN'T INCLUDE TPM SUPPORT, LIES
            format!("C:\\Program Files\\qemu\\{exe}"),
        ];
        for candidate in candidates {
            if Path::new(&candidate).exists() {
                return candidate;
            }
        }
        return exe;
    }

    base.to_string()
}

fn resolve_img_binary(exec_target: &HostExecTarget) -> String {
    if let Ok(custom) = std::env::var("VIRTCI_QEMU_IMG_BINARY") {
        return custom;
    }

    let base = "qemu-img";

    if matches!(exec_target, HostExecTarget::WindowsNative) {
        let exe = "qemu-img.exe".to_string();
        let candidates = [
            format!("C:\\msys64\\ucrt64\\bin\\{exe}"),
            format!("C:\\msys64\\mingw64\\bin\\{exe}"),
            format!("C:\\Program Files\\qemu\\{exe}"),
        ];
        for candidate in candidates {
            if std::path::Path::new(&candidate).exists() {
                return candidate;
            }
        }
        return exe;
    }

    return base.to_string();
}

/// SUPER hard error if the executable at `binary` was built for a CPU architecture
/// other than the one this is ACTUALLY running on.
fn ensure_built_for_native_host(binary: &str) -> anyhow::Result<()> {
    let Some(path) = locate_on_path(binary) else {
        return Ok(());
    };
    let Some(built_for) = Arch::of_executable(&path) else {
        return Ok(());
    };
    let host = Arch::host();
    if built_for == host {
        return Ok(());
    }

    #[cfg_attr(not(target_os = "windows"), allow(unused_mut))]
    let mut message = format!(
        "QEMU binary '{}' is built for {} but this host natively runs {}.",
        path.display(),
        built_for.name(),
        host.name()
    );

    #[cfg(target_os = "windows")]
    if host == Arch::ARM64 && built_for == Arch::X64 {
        message.push_str(
            " QEMU installed from winget on Windows as of June 7th 2026 is built for \
        x86_64 hosts only. It may appear functional under Prism emulation, as --version will \
        succeed, but it will crash when the VM starts actually executing. Please install the \
        actual native Windows-on-ARM build at `https://qemu.weilnetz.de/aarch64/`, \
        or point VIRTCI_QEMU_BINARY to the right one.",
        );
    }

    #[cfg(target_os = "macos")]
    if host == Arch::ARM64 && built_for == Arch::X64 {
        message.push_str(
            " An x86_64 QEMU runs under Rosetta 2, where Hypervisor.framework acceleration \
        is unavailable and TCG is doubly emulated. This usually means QEMU came from an \
        x86_64 Homebrew prefix (/usr/local) migrated from an Intel Mac. Please reinstall \
        QEMU with native arm64 Homebrew (/opt/homebrew), or point VIRTCI_QEMU_BINARY to a \
        native build.",
        );
    }

    #[cfg(target_os = "linux")]
    message.push_str(
        " At best a binfmt_misc handler (FEX/box64/qemu-user, often registered globally by \
        Docker multi-arch tooling or Steam Frame) would silently emulate this QEMU, with KVM \
        unusable and TCG doubly emulated (or straight up fail). Please install the \
        distro's native QEMU package, or point VIRTCI_QEMU_BINARY to a native build.",
    );

    anyhow::bail!(message)
}

/// WSL2 variant of [`ensure_built_for_native_host`].
#[cfg(target_os = "windows")]
fn ensure_built_for_wsl2_distro(distro: &str, binary: &str) -> anyhow::Result<()> {
    let script = format!(
        "p=\"$(command -v '{binary}')\" || exit 9; \
         printf '%s\\n' \"$p\"; \
         cat /proc/sys/kernel/arch 2>/dev/null || uname -m; \
         od -An -tx1 -N20 \"$p\""
    );

    let Ok(output) = Command::new("wsl")
        .args(["-d", distro, "--exec", "sh", "-c", &script])
        .output()
    else {
        return Ok(());
    };
    if !output.status.success() {
        return Ok(());
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let Some((path, built_for, host)) = parse_wsl2_arch_probe(&stdout) else {
        return Ok(());
    };
    if built_for == host {
        return Ok(());
    }

    anyhow::bail!(
        "QEMU binary '{path}' in WSL2 distro '{distro}' is built for {} but the distro's \
         kernel runs {}. A binfmt_misc handler (qemu-user, registered kernel-wide for ALL \
         distros by Docker Desktop's multi-arch container support) can silently emulate it, \
         with KVM unusable and TCG doubly emulated. Please install the distro's native QEMU \
         package, or point VIRTCI_QEMU_BINARY to a native build.",
        built_for.name(),
        host.name()
    )
}

/// Parse the WSL2 arch probe output. Line 1 is the resolved binary path, line 2 the
/// kernel machine name, and the remaining lines are `od -An -tx1` hex bytes of the
/// ELF header. `None` when anything is missing or unrecognized (skips the check).
/// On `Some`, `(path inside the distro, arch the binary is built for, kernel arch)`.
#[cfg(target_os = "windows")]
fn parse_wsl2_arch_probe(stdout: &str) -> Option<(String, Arch, Arch)> {
    let mut lines = stdout.lines();
    let path = lines.next()?.trim();
    if path.is_empty() {
        return None;
    }
    let host = Arch::from_linux_machine_name(lines.next()?)?;
    let header: Vec<u8> = lines
        .flat_map(str::split_whitespace)
        .map(|hex| u8::from_str_radix(hex, 16))
        .collect::<Result<_, _>>()
        .ok()?;
    let built_for = Arch::from_elf_header(&header)?;
    Some((path.to_string(), built_for, host))
}

/// Find the file a bare program name resolves to, approximating the CreateProcess /
/// execvp PATH search. Paths that already contain a directory component are returned
/// as-is (when they exist), matching how [`resolve_system_binary`] produces them.
fn locate_on_path(binary: &str) -> Option<std::path::PathBuf> {
    let path = Path::new(binary);
    if path.components().count() > 1 {
        return path.is_file().then(|| path.to_path_buf());
    }
    let dirs = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&dirs) {
        let candidate = dir.join(path);
        if candidate.is_file() {
            return Some(candidate);
        }

        if cfg!(target_os = "windows") && path.extension().is_none() {
            let with_exe = candidate.with_extension("exe");
            if with_exe.is_file() {
                return Some(with_exe);
            }
        }
    }
    None
}

fn query_version(binary: &str, exec_target: &HostExecTarget) -> anyhow::Result<String> {
    let output = target_command(exec_target, binary)
        .arg("--version")
        .output()
        .with_context(|| format!("failed to execute QEMU binary '{binary}'"))?;

    if !output.status.success() {
        anyhow::bail!(
            "QEMU binary '{binary}' exited with {} on --version: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let first_line = stdout.lines().next().unwrap_or("").trim();
    if first_line.is_empty() {
        anyhow::bail!("QEMU binary '{binary}' produced no version output");
    }

    Ok(first_line.to_string())
}

fn ensure_tpm_support(binary: &str, exec_target: &HostExecTarget) -> anyhow::Result<()> {
    let output = target_command(exec_target, binary)
        .arg("-tpmdev")
        .arg("help")
        .output()
        .with_context(|| format!("failed to query TPM support from '{binary}'"))?;

    let listed = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    if listed.contains("emulator") {
        Ok(())
    } else {
        anyhow::bail!(
            "QEMU binary '{binary}' was not built with TPM (swtpm emulator) support. \
             On Windows, you must install via WSL2."
        )
    }
}

pub fn find_non_secboot_firmware(
    arch: Arch,
    exec_target: &HostExecTarget,
    temp: &Path,
) -> anyhow::Result<Option<(String, String)>> {
    // Secure Boot is an x86_64 Windows VM concern.
    if !matches!(arch, Arch::X64) {
        return Ok(None);
    }

    let candidates: &[(&str, &str)] = if matches!(exec_target, HostExecTarget::WindowsNative) {
        &[(
            "C:\\Program Files\\qemu\\share\\edk2-x86_64-code.fd",
            "C:\\Program Files\\qemu\\share\\edk2-i386-vars.fd",
        )]
    } else {
        &[
            (
                "/usr/share/OVMF/OVMF_CODE_4M.fd",
                "/usr/share/OVMF/OVMF_VARS_4M.fd",
            ),
            (
                "/usr/share/edk2-ovmf/x64/OVMF_CODE.4m.fd",
                "/usr/share/edk2-ovmf/x64/OVMF_VARS.4m.fd",
            ),
            (
                "/usr/share/OVMF/OVMF_CODE.fd",
                "/usr/share/OVMF/OVMF_VARS.fd",
            ),
            (
                "/usr/share/edk2/ovmf/OVMF_CODE.fd",
                "/usr/share/edk2/ovmf/OVMF_VARS.fd",
            ),
        ]
    };

    let found = candidates
        .iter()
        .find(|(code, vars)| firmware_pair_exists(exec_target, code, vars))
        .map(|(code, vars)| ((*code).to_string(), (*vars).to_string()));

    if found.is_none() && matches!(exec_target, HostExecTarget::WindowsNative) {
        return super::ovmf_vars::bundled_x64_with_generated_vars(
            super::ovmf_vars::WINDOWS_QEMU_SHARE,
            temp,
        );
    }
    Ok(found)
}

fn firmware_pair_exists(exec_target: &HostExecTarget, code: &str, vars: &str) -> bool {
    match exec_target {
        HostExecTarget::WSL2(_) => target_command(exec_target, "sh")
            .args(["-c", &format!("test -f '{code}' && test -f '{vars}'")])
            .status()
            .is_ok_and(|s| s.success()),
        _ => Path::new(code).exists() && Path::new(vars).exists(),
    }
}

pub struct QemuBuiltCommand {
    pub program: String,
    pub arguments: Vec<String>,
    pub version: BinVersion,
    /// Whether a hardware accelerator (KVM/HVF/WHPX) was requested. QEMU can still fall back to
    /// TCG if it fails to initialize.
    pub hw_accel: bool,
}

/// Append a QEMU `-flag value` pair. MUST be two separate argv strings.
pub fn push_arg(args: &mut Vec<String>, flag: &str, value: impl Into<String>) {
    args.push(flag.to_string());
    args.push(value.into());
}

/// Build the full `qemu-system-*` invocation for `backend`, ready to spawn on its `exec_target`.
/// Requires the SSH port to be acquired (`host_port`) and cpus/memory/offline resolved into
/// `start_config`.
pub fn build_qemu_args(backend: &super::backend::QemuBackend) -> anyhow::Result<QemuBuiltCommand> {
    use super::{binaries, kvm};
    use crate::vm_image::GuestOs;

    let qemu_config = backend
        .base_image
        .backend
        .as_qemu()
        .expect("Expected QEMU config");
    let arch = backend.base_image.arch;

    let (program, version) =
        binaries::qemu_system_binary(arch, &backend.exec_target, backend.is_tpm())?;

    let mut args = Vec::<String>::new();

    // KVM/HVF only accelerate same-arch guests, so a cross-arch guest is
    // always TCG even when the host hypervisor is available.
    let hw_accel = arch == Arch::host()
        && match backend.exec_target {
            HostExecTarget::Linux | HostExecTarget::WSL2(_) => {
                kvm::check_kvm_access(&backend.exec_target).is_ok()
            }
            HostExecTarget::MacOS => binaries::hvf_available(),
            // WHPX handled separately below
            HostExecTarget::WindowsNative => false,
        };

    if arch == Arch::ARM64 && !hw_accel {
        binaries::warn_arm64_tcg_on_old_qemu(&version);
    }

    push_arg(
        &mut args,
        "-machine",
        binaries::qemu_machine(arch, &backend.exec_target),
    );

    let cpu = match &qemu_config.cpu_model {
        Some(model) => model.clone(),
        None => with_hyperv_enlightenments_if_needed(
            binaries::qemu_cpu(arch, &backend.exec_target, hw_accel, &version),
            arch,
            backend.base_image.os,
            &backend.exec_target,
            hw_accel,
        ),
    };
    push_arg(&mut args, "-cpu", cpu);

    push_arg(&mut args, "-name", backend.run_marker());

    let cpus = backend
        .start_config
        .cpus
        .expect("cpus resolved before launch");
    let memory_mb = backend
        .start_config
        .memory_mb
        .expect("memory resolved before launch");
    push_arg(&mut args, "-smp", cpus.to_string());
    push_arg(&mut args, "-m", format!("{memory_mb}M"));

    if let Some(code) = &backend.uefi_code {
        push_arg(
            &mut args,
            "-drive",
            format!("if=pflash,format=raw,unit=0,readonly=on,file={code}"),
        );
        if let Some(vars) = &backend.uefi_vars {
            push_arg(
                &mut args,
                "-drive",
                format!(
                    "if=pflash,format=raw,unit=1,file={}",
                    vars.target().native_path()
                ),
            );
        }
    }

    // Extra drives like OpenCore. The spec already has `file=` in the exec namespace.
    for drive in &backend.additional_drives {
        push_arg(&mut args, "-drive", drive.spec.clone());
    }

    let disk = backend.disk.target().native_path();
    // tried all kinds of special `cache=` for Windows but it failed no matter what, so don't bother.
    // seems that the disks themselves never actually got corrupted.
    if qemu_config.additional_devices.is_some() {
        // Config is supplying it's own `-device` list.
        // TODO investigate correctness of this with many drives/devices
        push_arg(
            &mut args,
            "-drive",
            format!("id=SystemDisk,if=none,file={disk},format=qcow2"),
        );
    } else {
        match arch {
            Arch::ARM64 | Arch::RISCV64 => {
                push_arg(
                    &mut args,
                    "-drive",
                    format!("id=SystemDisk,if=none,file={disk},format=qcow2"),
                );
                if qemu_config.nvme {
                    push_arg(
                        &mut args,
                        "-device",
                        "nvme,drive=SystemDisk,serial=SystemDisk,bootindex=0",
                    );
                } else {
                    push_arg(
                        &mut args,
                        "-device",
                        "virtio-blk-pci,drive=SystemDisk,bootindex=0",
                    );
                }
            }
            Arch::X64 => {
                if qemu_config.nvme {
                    push_arg(
                        &mut args,
                        "-drive",
                        format!("id=SystemDisk,if=none,file={disk},format=qcow2"),
                    );
                    push_arg(
                        &mut args,
                        "-device",
                        "nvme,drive=SystemDisk,serial=SystemDisk,bootindex=0",
                    );
                } else if backend.base_image.os == GuestOs::Windows {
                    push_arg(
                        &mut args,
                        "-drive",
                        format!("file={disk},format=qcow2,if=ide"),
                    );
                } else {
                    push_arg(
                        &mut args,
                        "-drive",
                        format!("file={disk},format=qcow2,if=virtio"),
                    );
                }
            }
        }
    }

    if let Some(isos) = &qemu_config.readonly_isos {
        for iso in isos {
            push_arg(
                &mut args,
                "-drive",
                format!("file={iso},format=raw,if=virtio,readonly=on"),
            );
        }
    }

    if !backend.graphics {
        push_arg(&mut args, "-display", "none");
    }

    match &backend.serial {
        SerialMode::Off => {}
        SerialMode::Console => push_arg(&mut args, "-serial", "stdio"),
        SerialMode::File(serial_log) => push_arg(
            &mut args,
            "-serial",
            format!("file:{}", serial_log.native_path()),
        ),
    }

    // QMP to monitor for boot progress.
    // `server=on` so QEMU listens, `wait=off` so it can boot without any client attached.
    if let Some(qmp) = &backend.qmp {
        push_arg(
            &mut args,
            "-qmp",
            format!("tcp:127.0.0.1:{},server=on,wait=off", qmp.port),
        );
    }

    push_arg(&mut args, "-rtc", "base=utc");

    let mut whpx = false;

    match backend.exec_target {
        HostExecTarget::Linux | HostExecTarget::WSL2(_) => {
            if hw_accel {
                push_arg(&mut args, "-accel", "kvm");
            }
        }
        HostExecTarget::MacOS => {
            if hw_accel {
                push_arg(&mut args, "-accel", "hvf");
            }
        }
        HostExecTarget::WindowsNative => {
            // WHPX only accelerates same-architecture guests, and cannot emulate the OVMF pflash
            // MMIO that UEFI needs (QEMU GitLab #513). In either case fall through to TCG below.
            let has_uefi = backend.uefi_code.is_some() || backend.uefi_vars.is_some();
            if !has_uefi && arch == Arch::host() {
                whpx = true;
                push_arg(&mut args, "-accel", "whpx");
            } else {
                // For some reason Windows x86_64 under VM just completely is failing to boot with -icount not off
            }
        }
    }
    push_arg(&mut args, "-accel", "tcg");

    let host_port = backend
        .host_port
        .as_ref()
        .expect("host port acquired before build_qemu_args")
        .port;
    let inside = backend.inside_vm_port;
    let offline = backend.start_config.offline.unwrap_or(false);
    // slirp's `restrict=yes` is unusable on WSL2 from a Windows host.
    let use_restrict = offline && !matches!(backend.exec_target, HostExecTarget::WSL2(_));
    let netdev = if use_restrict {
        format!("user,id=net0,restrict=yes,hostfwd=tcp::{host_port}-:{inside}")
    } else {
        format!("user,id=net0,hostfwd=tcp::{host_port}-:{inside}")
    };
    push_arg(&mut args, "-netdev", netdev);

    // `disable-modern=on` forces virtio legacy (INTx, not MSI-X), required by WHPX.
    if matches!(backend.exec_target, HostExecTarget::WindowsNative) {
        push_arg(
            &mut args,
            "-device",
            "virtio-net-pci,netdev=net0,disable-modern=on",
        );
    } else {
        push_arg(&mut args, "-device", "virtio-net-pci,netdev=net0");
    }

    if let Some(tpm) = &backend.tpm_info {
        push_arg(
            &mut args,
            "-chardev",
            format!("socket,id=chrtpm,path={}", tpm.socket_path.native_path()),
        );
        push_arg(&mut args, "-tpmdev", "emulator,id=tpm0,chardev=chrtpm");
        let device = match arch {
            Arch::ARM64 | Arch::RISCV64 => "tpm-tis-device,tpmdev=tpm0",
            Arch::X64 => "tpm-tis,tpmdev=tpm0",
        };
        push_arg(&mut args, "-device", device);
    }

    if let Some(devices) = &qemu_config.additional_devices {
        for device in devices {
            push_arg(&mut args, "-device", device.clone());
        }
    }

    Ok(QemuBuiltCommand {
        program,
        arguments: args,
        version,
        hw_accel: hw_accel || whpx,
    })
}

pub fn format_launch_command(exec_target: &HostExecTarget, cmd: &QemuBuiltCommand) -> String {
    fn quote(s: &str) -> String {
        if s.is_empty() || s.chars().any(char::is_whitespace) {
            format!("'{}'", s.replace('\'', r"'\''"))
        } else {
            s.to_string()
        }
    }

    let mut parts: Vec<String> = Vec::new();
    if let HostExecTarget::WSL2(distro) = exec_target {
        parts.extend(["wsl".into(), "-d".into(), distro.clone(), "--".into()]);
    }
    parts.push(quote(&cmd.program));
    parts.extend(cmd.arguments.iter().map(|a| quote(a)));
    parts.join(" ")
}

pub enum QemuLaunchOutcome {
    Running,
    PortTaken,
    QmpPortTaken,
}

pub fn qemu_launch_outcome(
    qemu: &Arc<Mutex<TargetChildProcess>>,
    stderr_log: &Path,
    qmp_port: Option<u16>,
) -> anyhow::Result<QemuLaunchOutcome> {
    const POLL: std::time::Duration = std::time::Duration::from_millis(100);
    const ATTEMPTS: u32 = 15;

    for _ in 0..ATTEMPTS {
        std::thread::sleep(POLL);
        let exited = {
            let mut guard = qemu.lock().expect("QEMU process lock poisoned how?");
            guard.try_wait()
        };
        if exited {
            let stderr = std::fs::read_to_string(stderr_log).unwrap_or_default();
            let lower = stderr.to_lowercase();
            if lower.contains("host forwarding rule") {
                return Ok(QemuLaunchOutcome::PortTaken);
            }
            if let Some(port) = qmp_port
                && lower.contains(&format!("tcp:127.0.0.1:{port}"))
            {
                return Ok(QemuLaunchOutcome::QmpPortTaken);
            }
            anyhow::bail!("QEMU exited immediately after launch:\n{}", stderr.trim());
        }
    }

    Ok(QemuLaunchOutcome::Running)
}

#[cfg(test)]
mod hyperv_tests {
    use super::{HYPERV_ENLIGHTENMENTS, with_hyperv_enlightenments_if_needed};
    use crate::util::cpu_arch::Arch;
    use crate::vm_image::{GuestOs, HostExecTarget};

    #[test]
    fn windows_x64_under_kvm_gets_enlightenments() {
        let expected = format!("max,{HYPERV_ENLIGHTENMENTS}");
        for target in [
            HostExecTarget::Linux,
            HostExecTarget::WSL2("Ubuntu".to_string()),
        ] {
            assert_eq!(
                with_hyperv_enlightenments_if_needed(
                    "max",
                    Arch::X64,
                    GuestOs::Windows,
                    &target,
                    true
                ),
                expected
            );
        }
    }

    #[test]
    fn other_launches_are_untouched() {
        let cases = [
            // TCG fallback: no KVM to provide them.
            (Arch::X64, GuestOs::Windows, HostExecTarget::Linux, false),
            // Not Windows.
            (Arch::X64, GuestOs::Linux, HostExecTarget::Linux, true),
            // Not x86.
            (Arch::ARM64, GuestOs::Windows, HostExecTarget::Linux, true),
            // HVF / WHPX are not KVM.
            (Arch::X64, GuestOs::Windows, HostExecTarget::MacOS, true),
            (
                Arch::X64,
                GuestOs::Windows,
                HostExecTarget::WindowsNative,
                true,
            ),
        ];
        for (arch, os, target, hw_accel) in cases {
            assert_eq!(
                with_hyperv_enlightenments_if_needed("max", arch, os, &target, hw_accel),
                "max",
                "{arch:?} {os:?} {target:?} hw_accel={hw_accel}"
            );
        }
    }
}

// The WSL2 probe helpers only exist on Windows builds.
#[cfg(all(test, target_os = "windows"))]
mod tests {
    use super::parse_wsl2_arch_probe;
    use crate::util::cpu_arch::Arch;

    /// Real shape of the probe output: `command -v` path, machine name, then
    /// `od -An -tx1 -N20` (16 bytes per line, leading space).
    #[test]
    #[cfg(target_os = "windows")]
    fn wsl2_probe_native_aarch64() {
        let stdout = "/usr/bin/qemu-system-aarch64\n\
                      aarch64\n \
                      7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00\n \
                      03 00 b7 00\n";
        assert_eq!(
            parse_wsl2_arch_probe(stdout),
            Some((
                "/usr/bin/qemu-system-aarch64".to_string(),
                Arch::ARM64,
                Arch::ARM64
            ))
        );
    }

    #[test]
    #[cfg(target_os = "windows")]
    fn wsl2_probe_foreign_binary() {
        // x86_64 ELF (e_machine 0x003e) on an aarch64 kernel: the Docker Desktop
        // binfmt scenario.
        let stdout = "/usr/local/bin/qemu-system-aarch64\n\
                      aarch64\n \
                      7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00\n \
                      03 00 3e 00\n";
        assert_eq!(
            parse_wsl2_arch_probe(stdout),
            Some((
                "/usr/local/bin/qemu-system-aarch64".to_string(),
                Arch::X64,
                Arch::ARM64
            ))
        );
    }

    #[test]
    #[cfg(target_os = "windows")]
    fn wsl2_probe_malformed() {
        // Empty.
        assert_eq!(parse_wsl2_arch_probe(""), None);
        // Missing machine name and header.
        assert_eq!(
            parse_wsl2_arch_probe("/usr/bin/qemu-system-aarch64\n"),
            None
        );
        // Unrecognized machine name.
        assert_eq!(
            parse_wsl2_arch_probe("/usr/bin/qemu\narmv7l\n 7f 45 4c 46\n"),
            None
        );
        // Header bytes not hex (od missing / errored into stdout).
        assert_eq!(
            parse_wsl2_arch_probe("/usr/bin/qemu\naarch64\nod: not found\n"),
            None
        );
        // Truncated header.
        assert_eq!(
            parse_wsl2_arch_probe("/usr/bin/qemu\naarch64\n 7f 45 4c 46 02 01\n"),
            None
        );
    }
}
