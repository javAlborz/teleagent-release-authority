#!/bin/bash
# Runs only on a fresh public runner. Retrieve the base, indexes and package data.
set -euo pipefail
umask 022
[[ $RUNNER_ENVIRONMENT == github-hosted && $GITHUB_REPOSITORY_ID == 1383172221 ]]
root=$(git rev-parse --show-toplevel)
[[ $(git -C source rev-parse HEAD:portable) == 2f086bf9422ed86673c7294b150ca48e006135c3 ]]
[[ $(git -C source rev-parse HEAD:deploy/portable) == b473786e1e96d68cd956235fd6596f44d26b071c ]]
[[ -c /dev/kvm && $(df -Pk "$RUNNER_TEMP"|awk 'END{print $4}') -ge 15728640 ]]
sudo apt-get update -qq
sudo apt-get install -y --no-install-recommends genisoimage qemu-system-x86 qemu-utils seabios
work=$RUNNER_TEMP/admit
mkdir -p "$work/trust" "$work/data/packages" "$RUNNER_TEMP/result"
cd "$work"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
   --retry 3 --max-time 300 https://cloud-images.ubuntu.com/noble/20260926/noble-server-cloudimg-amd64.img > noble.img
echo '6a81c37564db9b1ee84e141922625e1d7c5b389b99bb3c572e0243607d5bb4d2  noble.img'|sha256sum --check
git -C "$root/source" archive HEAD portable deploy/portable install.sh | tar -xf - -C data
# Refresh only signed index data using a fixed recipe under authority control.
cp /etc/ssl/certs/ca-certificates.crt trust/
cp data/portable/snapshot.sha256 trust/
cat > trust/Dockerfile <<'BASE'
FROM ubuntu:24.04@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18
COPY ca-certificates.crt /opt/apt-trust.crt
COPY snapshot.sha256 /opt/
RUN rm /etc/apt/sources.list.d/ubuntu.sources \
  && for suite in noble noble-updates noble-security; do \
    echo "deb [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] https://snapshot.ubuntu.com/ubuntu/20261217T100000Z/ $suite main universe" >>/etc/apt/sources.list; done \
  && printf 'Acquire::https::CaInfo "/opt/apt-trust.crt";\nAcquire::Retries "4";\nAcquire::By-Hash "no";\n' >/etc/apt/apt.conf.d/99portable \
  && apt-get --error-on=any update && cd /var/lib/apt/lists && sha256sum --check /opt/snapshot.sha256
BASE
docker build -t teleagent-input-base:1 trust
docker run --rm --cpus=2 --memory=2g --pids-limit=128 -v "$work/data/packages:/out" teleagent-input-base:1 bash -euc '
    cd /var/lib/apt/lists
    sha256sum --check /opt/snapshot.sha256
    apt-get --download-only --no-install-recommends -y install \
      python3 ca-certificates python3-websockets asterisk asterisk-modules \
      docker.io docker-compose-v2 docker-buildx python3-pylibsrtp qrencode \
      login=1:4.13+dfsg1-4ubuntu3.4 passwd=1:4.13+dfsg1-4ubuntu3.4
    cp /var/cache/apt/archives/*.deb /out/
    cd /out
    rm -f -- liblua5.1-0_*.deb
'
docker save -o data/base.tar teleagent-input-base:1
cd data
LC_ALL=C sha256sum packages/*.deb > packages.sha256
sha256sum packages.sha256 portable/snapshot.sha256
cp packages.sha256 "$RUNNER_TEMP/result/"
cp "$root/scripts/portable-guest.sh" guest.sh
find portable deploy -type f -print0 |LC_ALL=C sort -z |xargs -0 sha256sum > sources.sha256
sha256sum install.sh guest.sh >>sources.sha256
sha256sum sources.sha256
sha256sum --check <<'PIN'
56c12e088ad8217bc238411a8028b23a33ef704e8efccf35eee08346010f49e9  packages.sha256
3004f1e68c2cdd6f0dc46237099d39e68584dd475aa92800241aca1efca00b08  sources.sha256
PIN
cp sources.sha256 "$RUNNER_TEMP/result/"
