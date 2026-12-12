#!/usr/bin/python3 -I
"""Stage only the nine fixed Alpine runtime security updates; never install them."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil

MANIFEST_SHA = '1734969b007d82e6ead967572a2572be323ce4d0c04b172d0e2dddc442ab6673'
PACKAGES = {'busybox': '1.37.0-r32', 'busybox-binsh': '1.37.0-r32', 'ca-certificates-bundle': '20261020-r0', 'libcrypto3': '3.5.10-r0', 'libssl3': '3.5.10-r0', 'musl': '1.2.6-r3', 'musl-utils': '1.2.6-r3', 'ssl_client': '1.37.0-r32', 'zlib': '1.4-r0'}


def checked(path, digest, size):
    if path.is_symlink() or not path.is_file() or path.stat().st_size != size:
        raise ValueError('fixed APK material size or type differs')
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError('fixed APK material digest differs')
    return data


def stage(source, destination):
    record = Path(__file__).resolve().parent.parent / 'inputs/teleagent/runtime-apk-v88.json'
    raw = record.read_bytes()
    if len(raw) > 16384 or hashlib.sha256(raw).hexdigest() != MANIFEST_SHA:
        raise ValueError('runtime APK manifest differs')
    manifest = json.loads(raw)
    rows = manifest['packages']
    if len(rows) != 9 or {r['name']: r['version'] for r in rows} != PACKAGES:
        raise ValueError('runtime APK package selection differs')
    checked(source / 'APKINDEX.tar.gz', manifest['indexSha256'], manifest['indexBytes'])
    for row in rows:
        if row['filename'] != row['name'] + '-' + row['version'] + '.apk':
            raise ValueError('runtime APK filename differs')
        checked(source / row['filename'], row['sha256'], row['bytes'])
    destination.mkdir(mode=0o700)
    target = destination / 'apk/main/x86_64'
    target.mkdir(parents=True)
    for name in ['APKINDEX.tar.gz', *(r['filename'] for r in rows)]:
        shutil.copyfile(source / name, target / name)
        (target / name).chmod(0o444)
    (destination / 'apk/repositories').write_text('/materials/apk/main\n')
    return {'manifestSha256': MANIFEST_SHA, 'packages': PACKAGES, 'installed': False}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', required=True, type=Path)
    parser.add_argument('--destination', required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(stage(args.source, args.destination), sort_keys=True))
