#!/bin/bash
set -euo pipefail
umask 077
[[ $RUNNER_ENVIRONMENT == github-hosted && $GITHUB_REPOSITORY_ID == 1383172221 ]]
cd "$RUNNER_TEMP/admit"
[[ $(stat -c '%u' .) == "$UID" && -c /dev/kvm ]]
sha256sum /usr/bin/qemu-system-x86_64 /usr/bin/qemu-img /usr/bin/genisoimage > "$RUNNER_TEMP/result/tools.sha256"
echo "a11bc0870989619f49e9b7dc690a1e6ce527e0ceee85c89995129cbe9392b6a3  $RUNNER_TEMP/result/tools.sha256" | sha256sum --check
printf 'instance-id: qualified-phone\nlocal-hostname: offline-test\n' > meta-data
printf 'version: 2\nethernets: {}\n' > network-config
cat >user-data <<'USER'
#cloud-config
ssh_pwauth: false
disable_root: true
runcmd:
  - [sh, -c, "mount -o ro /dev/vdb /mnt && bash /mnt/data/guest.sh"]
power_state:
  mode: poweroff
  delay: now
  timeout: 60
USER
genisoimage -quiet -o inputs.iso -volid cidata -joliet -rock -graft-points \
    meta-data user-data network-config data=data
chmod 400 inputs.iso noble.img
mkdir scratch
qemu-img create -q -f qcow2 -F qcow2 -b "$PWD/noble.img" scratch/disk.qcow2 12G
truncate -s 1G scratch/output
unit=teleagent-build-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT
# A short preflight first proves the process group is killed on service exit.
scope=(sudo systemd-run --quiet --collect --wait --pipe --uid="$UID"
    -p SupplementaryGroups=kvm -p PrivateNetwork=yes -p PrivateMounts=yes
    -p PrivateTmp=yes -p NoNewPrivileges=yes -p ProtectSystem=strict
    -p ProtectControlGroups=yes -p ProtectKernelTunables=yes
    -p "ReadWritePaths=$PWD/scratch" -p "WorkingDirectory=$PWD/scratch"
    -p CPUQuota=200% -p MemoryMax=6G -p MemorySwapMax=0 -p TasksMax=128
    -p KillMode=control-group -p TimeoutStopSec=15s -p LimitCORE=0
    -p RuntimeMaxSec=1100s -p LimitFSIZE=15G)
"${scope[@]}" --unit="$unit-probe" /bin/bash -euc '
    sleep 120 </dev/null >/dev/null 2>&1 &
    echo "$!" > probe.pid
    cat /proc/self/cgroup > probe.cgroup
    test "$(ls /sys/class/net)" = lo
'
[[ ! -e /proc/$(cat scratch/probe.pid) ]]
[[ ! -e /sys/fs/cgroup/$(cut -d: -f3 scratch/probe.cgroup) ]]
hostnet=$(readlink /proc/self/ns/net)
hostmnt=$(readlink /proc/self/ns/mnt)
"${scope[@]}" --unit="$unit" /bin/bash -euc '
    [[ $(readlink /proc/self/ns/net) != "$1" && $(readlink /proc/self/ns/mnt) != "$2" ]]
    [[ $(ls /sys/class/net) = lo && ! -w ../inputs.iso && ! -w ../noble.img ]]
    [[ -r /dev/kvm && -w /dev/kvm && $(id -u) != 0 ]]
    cat /proc/self/cgroup > build.cgroup
    cg=/sys/fs/cgroup/$(cut -d: -f3 build.cgroup)
    [[ $(cat "$cg/memory.max") == 6442450944 && $(cat "$cg/memory.swap.max") == 0 ]]
    [[ $(cat "$cg/pids.max") == 128 ]]
    read -r quota period < "$cg/cpu.max"
    [[ $quota == $((period*2)) ]]
    printf "privateNet privateMount roInputs cpu=2 memory=6GiB swap=0 tasks=128 cleanupProbe=pass\n" > preflight
    exec /usr/bin/qemu-system-x86_64 -machine pc,accel=kvm -cpu host -smp 2 -m 4096 \
       -nodefaults -nic none -display none -monitor none -no-reboot \
       -serial file:console -serial file:verdict \
       -drive file=disk.qcow2,if=virtio,format=qcow2 \
       -drive file=../inputs.iso,if=virtio,format=raw,readonly=on \
       -drive file=output,if=virtio,format=raw
' _ "$hostnet" "$hostmnt"
[[ ! -e /sys/fs/cgroup/$(cut -d: -f3 scratch/build.cgroup) ]]
tr -cd '\12\15\40-\176' < scratch/verdict |tr -d '\r' > scratch/status
# Only bounded observation lines from the disposable serial port.
tail -c 2600 scratch/status |sed 's/^/guest | /'
grep -Fx 'OFFLINE 2 12GiB ro-input 1GiB-output' scratch/status
grep -Fx 'PASS installer verified all imported image identities' scratch/status
size=$(awk '$1=="RESULT" && NF==2 {print $2}' scratch/status)
[[ $size =~ ^[0-9]{9}$ && $size -le 805306368 && $size -ge 400000000 ]]
head -c "$size" scratch/output > "$RUNNER_TEMP/result/lab.tar"
echo "782b2c925086c0d664a6145bd184e65df943e35b36301b8192deec188e9be185  $RUNNER_TEMP/result/lab.tar" |sha256sum --check
cat scratch/preflight > "$RUNNER_TEMP/result/isolation.txt"
echo 'offlineGuest=pass outputVerified=true cgroupRemoved=true releaseApproved=false' >>"$RUNNER_TEMP/result/isolation.txt"
