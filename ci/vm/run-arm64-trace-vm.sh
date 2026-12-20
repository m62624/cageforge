#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run the native ARM64 binaries in an offline guest with its own userns settings.
set -euo pipefail
image=${1:?expected Noble ARM64 cloud image}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
payload="$work/payload"
mkdir -p "$payload/ci/cli" "$payload/crates/cageforge-config/examples/runnable/linux"
cp target/debug/cageforge-cli crates/cageforge-bwrap/assets/linux-aarch64/bwrap "$payload/"
rustc --edition=2024 ci/cli/config-reader.rs -o "$payload/config-reader"
cp ci/cli/service-startup-trace.py "$payload/ci/cli/"
cp crates/cageforge-config/examples/direct-network.toml "$payload/crates/cageforge-config/examples/"
cp crates/cageforge-config/examples/runnable/linux/smoke.toml "$payload/crates/cageforge-config/examples/runnable/linux/"
cd "$work"
genisoimage -quiet -R -V CFTRACE -o payload.iso "$payload"
echo 'instance-id: cageforge-arm-trace' > meta-data
# Satisfy network-online.target locally. The VM has no NIC, routes to the host, or uplink.
cat >network-config <<'NETWORK'
version: 2
dummy-devices:
  offline0:
    addresses: [192.0.2.1/32]
NETWORK
cat >user-data <<'CLOUD'
#cloud-config
ssh_genkeytypes: []
runcmd:
  - |
    exec >/dev/ttyAMA0 2>&1
    echo CFTRACE_BEGIN
    (
      set -eux
      test "$(uname -m)" = aarch64
      mount -o ro /dev/disk/by-label/CFTRACE /mnt
      install -m755 /mnt/bwrap /usr/bin/bwrap
      sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
      sysctl -w kernel.unprivileged_userns_clone=1
      runuser -u ubuntu -- python3 /mnt/ci/cli/service-startup-trace.py /mnt/cageforge-cli --linux-trace-fixture /mnt/config-reader
    )
    status=$?
    echo "CFTRACE_END status=$status"
    echo "$status" > /dev/virtio-ports/cageforge.result
    # The result is on the host. The writable guest overlay is disposable.
    systemctl poweroff --force --force
CLOUD
genisoimage -quiet -J -R -V cidata -o seed.iso user-data meta-data network-config
accel=(-accel tcg -cpu max)
if [[ -r /dev/kvm && -w /dev/kvm ]]; then accel=(-accel kvm -cpu host); fi
qemu-img create -q -f qcow2 -F qcow2 -b "$(realpath "$image")" guest.qcow2
vm_status=0
timeout 15m qemu-system-aarch64 -machine virt "${accel[@]}" -m 2048 -smp 2 \
  -bios /usr/share/qemu-efi-aarch64/QEMU_EFI.fd -display none -monitor none -no-reboot \
  -nic none -serial stdio -drive if=virtio,file=guest.qcow2,format=qcow2 \
  -drive if=virtio,file=seed.iso,format=raw,readonly=on \
  -drive if=virtio,file=payload.iso,format=raw,readonly=on \
  -device virtio-serial-pci -chardev file,id=result,path=result \
  -device virtserialport,chardev=result,name=cageforge.result >console.log 2>&1 || vm_status=$?
# A deadline during teardown is harmless only after a complete success record.
if [[ "$vm_status" != 0 && "$vm_status" != 124 ]] || ! cmp -s result <(printf '0\n'); then
  echo "ARM64 trace failed (QEMU status $vm_status, guest result: $(cat result 2>/dev/null || true))" >&2
  cat console.log >&2
  exit 1
fi
