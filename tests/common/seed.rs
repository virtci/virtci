// Copyright (C) 2026 gabkhanfig
// SPDX-License-Identifier: GPL-2.0-only

use std::path::PathBuf;

use virtci::client::provision::cloud_init::NoCloudSeed;

use super::TestEnv;

const USER_DATA: &str = r#"#cloud-config
users:
  - name: virtci
    plain_text_passwd: virtci
    lock_passwd: false
    shell: /bin/bash
    sudo: ALL=(ALL) NOPASSWD:ALL
ssh_pwauth: true
write_files:
  - path: /usr/local/sbin/virtci-boot-diag
    permissions: '0755'
    content: |
      #!/bin/sh
      # Cheap diagnostics first (in case journalctl is slow under TCG and gets timed out).
      exec > /dev/console 2>&1
      echo
      echo "=== VIRTCI BOOT DIAGNOSTICS (${1:-?}) ==="
      echo "-- date (utc) --"; date -u
      echo "-- failed units --"; systemctl --failed --no-pager
      echo "-- pending jobs --"; systemctl list-jobs --no-pager
      echo "-- journal (errors) --"; journalctl -xb -p err --no-pager | tail -n 120
      echo "-- journal (tail) --"; journalctl -xb --no-pager | tail -n 200
      echo "=== END VIRTCI BOOT DIAGNOSTICS (${1:-?}) ==="
  - path: /etc/systemd/system/emergency.service.d/10-virtci-dump.conf
    content: |
      [Service]
      ExecStartPre=-/usr/local/sbin/virtci-boot-diag emergency
  - path: /etc/systemd/system/rescue.service.d/10-virtci-dump.conf
    content: |
      [Service]
      ExecStartPre=-/usr/local/sbin/virtci-boot-diag rescue
runcmd:
  # Really tried a lot of stuff for Windows/TCG flakiness. systemd just keeps timing out.
  # This hopefully should fix that. The disks themselves aren't corrupted or anything.
  - |
    awk '($2=="/boot"||$2=="/boot/efi")&&$4!~/nofail/{$4=$4",nofail,x-systemd.device-timeout=5s"}{print}' /etc/fstab > /etc/fstab.virtci && cat /etc/fstab.virtci > /etc/fstab && rm -f /etc/fstab.virtci
  - systemctl mask serial-getty@ttyAMA0.service serial-getty@ttyS0.service
"#;

/// The instance id is fixed, so cloud-init doesn't treat a reused disk as a new machine.
const META_DATA: &str = "\
instance-id: virtci-4c5c69ce-fde5-498a-84a0-e1f4f8fbd2ae
local-hostname: virtci
";

const NETWORK_CONFIG: &str = r#"network:
  version: 2
  ethernets:
    id0:
      match:
        name: "en*"
      dhcp4: true
      optional: true
"#;

/// Writes the seed to `seed.iso` in the test's directory, replacing any from an earlier run.
pub fn write_seed_iso(env: &TestEnv) -> PathBuf {
    let path = env.test_dir.join("seed.iso");
    let seed = NoCloudSeed {
        user_data: USER_DATA.into(),
        meta_data: META_DATA.into(),
        network_config: Some(NETWORK_CONFIG.into()),
    };
    let iso = seed.into_seed_iso().expect("Failed to build seed.iso");
    let file = std::fs::File::create(&path).expect("Failed to create seed.iso");
    iso.build(std::io::BufWriter::new(file))
        .expect("Failed to write seed.iso");
    path
}
