#!/bin/bash
# Synthetic offline build. No secrets, no network hardware, no host shares.
set -euo pipefail
umask 022
exec > /dev/ttyS1 2>&1
trap 'echo "Failed at line $LINENO"' ERR
[[ $(id -u) == 0 && $(nproc) == 2 && $(ls /sys/class/net) == lo ]]
[[ $(blockdev --getsize64 /dev/vda) = 12884901888 ]]
[[ $(blockdev --getsize64 /dev/vdc) = 1073741824 && $(blockdev --getro /dev/vdb) = 1 ]]
[[ -z $(ip route) && -z $(ip -6 route show default) ]]
cd /mnt/data
sha256sum --quiet --check sources.sha256
sha256sum --quiet --check packages.sha256
echo 'OFFLINE 2 12GiB ro-input 1GiB-output'
export DEBIAN_FRONTEND=noninteractive
mkdir /build
cd /build
cp -r /mnt/data/{portable,packages} .
chmod -R u+w portable packages
# Restore checkout permissions after transfer through the read-only ISO.
find portable -type f -exec chmod 644 {} +
find portable -type d -exec chmod 755 {} +
for package in packages/*.deb; do
    dpkg-deb -f "$package"
    printf 'Filename: ./%s\nSize: %s\nSHA256: %s\n\n' "$package" \
      "$(stat -c %s "$package")" "$(sha256sum "$package" | cut -d' ' -f1)"
done >Packages
printf 'deb [trusted=yes] file:/build ./\n' >/tmp/local.list
opts=(-o Dir::Etc::sourcelist=/tmp/local.list -o Dir::Etc::sourceparts=- -o Acquire::Languages=none)
apt-get "${opts[@]}" update > /tmp/apt.log 2>&1 || { tail /tmp/apt.log; exit 1; }
apt-get "${opts[@]}" install -y --no-install-recommends docker.io docker-buildx > /tmp/docker.log 2>&1 || { tail -18 /tmp/docker.log; exit 1; }
systemctl start docker
docker load -i /mnt/data/base.tar
mkdir debs
cd portable
sed -i 's|^RUN bash /opt/modules.sh |RUN cp /var/cache/apt/archives/asterisk-modules_*.deb /tmp/ \&\& sed "/^apt-get download asterisk-modules$/d" /opt/modules.sh > /tmp/offline \&\& bash /tmp/offline \&\& rm /tmp/offline |' Dockerfile
{
    echo 'FROM teleagent-input-base:1 AS base'
    sed -n '/^FROM base AS runtime/,$p' Dockerfile | sed \
      's|^RUN |RUN --network=none --mount=type=bind,from=inputs,target=/var/cache/apt/archives,rw test "$(ls /sys/class/net)" = lo \&\& |'
} > /build/Offlinefile
for target in python pbx voice controller; do
    docker build --network=none --target "$target" -f /build/Offlinefile \
      --build-context inputs=/build/packages -t "teleagent-lab-$target:1" . >/tmp/build.log 2>&1 || { tail -28 /tmp/build.log; exit 1; }
    echo "Built $target"
done
python3 -I -B export.py /build
docker run --rm --network=none --cpus=2 --memory=1g --pids-limit=128 \
  -v /build/packages:/inputs:ro -v /build/debs:/out teleagent-lab-python:1 bash -euc '
    test "$(ls /sys/class/net)" = lo
    apt-get --print-uris --download-only --no-install-recommends -y install \
        docker.io docker-compose-v2 python3-websockets python3-pylibsrtp qrencode > /tmp/uris
    while read -r uri name size checksum; do
        [[ $uri == *https://* ]] || continue
        [[ $name == *.deb && $name != */* ]]
        cp "/inputs/$name" /out/
    done < /tmp/uris
  '
cd /build
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@1797408000 \
    --mode='u=rwX,go=rX' -cf lab.tar images.tar debs
sha256sum lab.tar
# Exercise the exact installer against Ubuntu's Docker store before export.
# Import only the three local images, without creating any phone services.
python3 -I -B - <<'PY'
from pathlib import Path
import runpy
installer = runpy.run_path('/mnt/data/deploy/portable/setup.py')
installer['load_bundle'](Path('/build/lab.tar'))
installer['check_images']()
print('PASS installer verified all imported image identities')
PY
dd if=lab.tar of=/dev/vdc bs=1M conv=fsync status=none
echo "RESULT $(stat -c %s lab.tar)"
