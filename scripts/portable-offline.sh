#!/bin/bash
# Unsigned diagnostic on an ephemeral Actions runner. No release entrypoint.
set -euo pipefail
umask 022
[[ $RUNNER_ENVIRONMENT == github-hosted && $GITHUB_REPOSITORY_ID == 1383172221 ]]
root=$(git rev-parse --show-toplevel)
pin=$root/scripts/fixtures/portable-trial.json
src=$root/source
[[ $(git -C "$src" rev-parse HEAD) == "$(jq -er .application "$pin")" ]]
[[ $(git -C "$src" rev-parse HEAD:portable) == "$(jq -er .portableTree "$pin")" ]]
work=$(mktemp -d "$RUNNER_TEMP/replica-XXXXXXXX")
out=$RUNNER_TEMP/result
mkdir "$out" "$work/trust" "$work/debs" "$work/packages"
git -C "$src" archive HEAD portable |tar -x -C "$work"
cd "$work/portable"
cp /etc/ssl/certs/ca-certificates.crt "$work/trust/"
# Fetch signed package indexes. The base stage installs no new packages.
docker build --target base --build-context "trust=$work/trust" -t teleagent-input-base:1 .
docker run --rm --cpus=2 --memory=2g --pids-limit=128 \
  -v "$work/packages:/out" teleagent-input-base:1 bash -euc '
    cd /var/lib/apt/lists
    sha256sum --check /opt/snapshot.sha256
    apt-get --download-only --no-install-recommends -y install \
      python3 ca-certificates python3-websockets asterisk asterisk-modules \
      docker.io docker-compose-v2 python3-pylibsrtp qrencode
    cp /var/cache/apt/archives/*.deb /out/
    cd /out
    # The reviewed runtime excludes the module which needs this library.
    rm -f -- liblua5.1-0_*.deb
  '
(cd "$work/packages" && LC_ALL=C sha256sum *.deb) > "$out/inputs.sha256"
cp snapshot.sha256 "$out/"
# Installations see a writable, nonpersistent package cache. Missing package
# bytes must fail locally. No new package scripts ran in the acquisition step.
echo '0a3b0fe34d946f17597988d1ed1c10e996057689033b1d86bdd1ad126100074c  inputs.sha256
1df51e94c1fc8cfced9f4e5ef1d9381c805c315cce8a51394c944f8fed92a130  guest.sha256
e82a2c347a4476dd508e2c5ca2a8da26f9a0bfc258c4fdb758bc418eed4d2ce2  snapshot.sha256' > "$work/known.sha256"
(cd "$out" && grep -v guest.sha256 "$work/known.sha256" |sha256sum --check)
# The reviewed /opt/modules.sh is part of the final image. Run an ephemeral
# copy that stages the exact same package from the local cache.
sed -i 's|^RUN bash /opt/modules.sh |RUN cp /var/cache/apt/archives/asterisk-modules_*.deb /tmp/ \&\& sed "/^apt-get download asterisk-modules$/d" /opt/modules.sh > /tmp/offline \&\& bash /tmp/offline \&\& rm /tmp/offline |' Dockerfile
grep -q 'bash /tmp/offline' Dockerfile
{
    echo 'FROM teleagent-input-base:1 AS base'
    sed -n '/^FROM base AS pbx/,$p' Dockerfile | sed \
      's|^RUN |RUN --network=none --mount=type=bind,from=inputs,target=/var/cache/apt/archives,rw test "$(ls /sys/class/net)" = lo \&\& |'
} > "$work/Offlinefile"
for target in python pbx voice controller; do
    docker build --network=none --target "$target" -f "$work/Offlinefile" \
      --build-context "inputs=$work/packages" -t "teleagent-lab-$target:1" .
done
python3 -I -B export.py "$work"
docker run --rm --network=none --cpus=2 --memory=1g --pids-limit=128 \
  -v "$work/packages:/inputs:ro" -v "$work/debs:/out" teleagent-lab-python:1 bash -euc '
    test "$(ls /sys/class/net)" = lo
    apt-get --print-uris --download-only --no-install-recommends -y install \
        docker.io docker-compose-v2 python3-websockets python3-pylibsrtp qrencode > /tmp/uris
    while read -r uri name size checksum; do
        [[ $uri == *https://* ]] || continue
        [[ $name == *.deb && $name != */* ]]
        cp "/inputs/$name" /out/
    done < /tmp/uris
  '
(cd "$work/debs" && LC_ALL=C sha256sum *.deb) > "$out/guest.sha256"
(cd "$out" && sha256sum --check "$work/known.sha256")
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@1797408000 \
    --mode='u=rwX,go=rX' -cf "$out/lab.tar" -C "$work" images.tar debs
(cd "$out" && sha256sum lab.tar inputs.sha256 guest.sha256 snapshot.sha256)
echo "$(jq -er .bundle "$pin")  $out/lab.tar" | sha256sum --check
