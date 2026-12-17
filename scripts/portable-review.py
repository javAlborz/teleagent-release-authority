#!/usr/bin/env python3
"""Read-only comparison of pilot inputs. No authority credentials or signing."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import tarfile
import zipfile

ROLES = {'controller': ('20103:20103', 'python3'), 'voice': ('20102:20102', 'python3-websockets'),
         'pbx': ('20101:20101', 'teleagent-asterisk-modules')}
GIB = 1024 ** 3


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_zip(path, expected, names):
    require(0 < path.stat().st_size <= GIB, 'archive size')
    with path.open('rb') as file:
        require(hashlib.file_digest(file, 'sha256').hexdigest() == expected, 'archive digest')
    archive = zipfile.ZipFile(path)
    try:
        require(sorted(archive.namelist()) == sorted(names), 'unexpected ZIP member')
        for info in archive.infolist():
            require(0 < info.file_size < (GIB if info.filename == 'lab.tar' else 4 * 1024**2), 'member size')
    except Exception:
        archive.close()
        raise
    return archive


def check_report(archive, pin):
    report = json.loads(archive.read('summary.json'))
    require(report['releaseApproved'] is False and report['sha256'] == pin['bundle'], 'scan subject')
    require(set(report['images']) == set(ROLES), 'scan roles')
    for role, (_, package) in ROLES.items():
        result = report['images'][role]
        data = archive.read(role + '-packages.json')
        require(result['digest'] == 'sha256:' + pin['images'][role] and
                result['inventory'] == sha(data) and result['findings'] == [] and
                result['secrets'] == 0, 'scan identity or findings')
        packages = json.loads(data)
        names = {name for name, version in packages if name and version}
        require(len(packages) == result['packages'] >= 40 and package in names, 'inventory coverage')
        if role == 'pbx':
            require('asterisk' in names and not names.intersection({'liblua5.1-0','asterisk-modules'}),
                    'unexpected Asterisk package set')
    return report['dbUpdated']


def check_oci(stream, pin):
    blobs = {}
    objects = {}
    with tarfile.open(fileobj=stream, mode='r|') as image:
        for member in image:
            name = member.name
            require(member.isfile() and name not in blobs and len(blobs) < 12 and
                    0 < member.size <= GIB, 'OCI member')
            source = image.extractfile(member)
            if member.size > 1024**2:
                fingerprint = hashlib.sha256()
                while block := source.read(1024**2):
                    fingerprint.update(block)
                digest = fingerprint.hexdigest()
            else:
                data = source.read()
                digest = sha(data)
                objects[name] = json.loads(data)
            if name not in ('index.json', 'manifest.json', 'oci-layout'):
                require(name == 'blobs/sha256/' + digest, 'OCI content digest')
            blobs[name] = member.size
    require(objects['oci-layout'] == {'imageLayoutVersion': '1.0.0'}, 'OCI layout')
    used = {'index.json', 'oci-layout', 'manifest.json'}

    def ref(desc, media):
        require(desc['mediaType'] == 'application/vnd.oci.image.' + media and
                re.fullmatch(r'sha256:[a-f0-9]{64}', desc['digest']), 'descriptor')
        path = 'blobs/sha256/' + desc['digest'][7:]
        require(path in blobs and blobs[path] == desc['size'], 'descriptor size')
        used.add(path)
        return path

    expected = []
    subjects = set()
    for entry in objects['index.json']['manifests']:
        tag = entry['annotations']['org.opencontainers.image.ref.name']
        role = re.fullmatch('teleagent-lab-(pbx|controller|voice):1', tag)
        require(role and role[1] not in subjects and entry['annotations']['io.containerd.image.name']
                == 'docker.io/library/' + tag, 'role binding')
        role = role[1]
        subjects.add(role)
        if 'manifests' in pin:
            require(entry['digest'] == 'sha256:' + pin['manifests'][role], 'manifest identity')
        manifest = objects[ref(entry, 'manifest.v1+json')]
        require(len(manifest['layers']) == 1, 'layer count')
        layer = ref(manifest['layers'][0], 'layer.v1.tar')
        cfg = ref(manifest['config'], 'config.v1+json')
        config = objects[cfg]
        require(manifest['config']['digest'] == 'sha256:' + pin['images'][role] and
                config['rootfs']['diff_ids'] == [manifest['layers'][0]['digest']] and
                (config['os'], config['architecture']) == ('linux', 'amd64') and
                config['config']['User'] == ROLES[role][0], 'runtime identity')
        expected.append(dict(Config=cfg, RepoTags=[tag], Layers=[layer]))
    require(subjects == set(ROLES) and objects['manifest.json'] == expected and set(blobs) == used,
            'incomplete image set or alternate Docker selection')


def check_payload(stream, pin):
    files = set()
    with tarfile.open(fileobj=stream, mode='r|') as tar:
        for item in tar:
            name = item.name
            require(name not in files and len(files) < 128, 'duplicate or excessive input')
            files.add(name)
            if name == 'debs' and item.isdir():
                continue
            require(item.isfile() and 0 < item.size <= GIB, 'unexpected offline member type')
            if name == 'images.tar':
                check_oci(tar.extractfile(item), pin)
            else:
                require(re.fullmatch(r'debs/[A-Za-z0-9_+.%:~-]+\.deb', name), 'unexpected offline package')
    require('images.tar' in files and any(n.startswith('debs/docker.io_') for n in files)
            and any(n.startswith('debs/docker-compose-v2_') for n in files), 'missing guest inputs')
    return len(files) - 2


def compare(first, second, sha256):
    total = 0
    digest = hashlib.sha256()
    while True:
        chunk = first.read(1024**2)
        require(chunk == second.read(1024**2), 'different offline bytes')
        if not chunk:
            break
        digest.update(chunk)
        total += len(chunk)
        require(total < GIB, 'large input')
    require(total and digest.hexdigest() == sha256, 'bundle digest')
    return total


def review(directory, pin):
    require(pin['releaseApproved'] is False, 'diagnostic mode only')
    names = ['summary.json'] + [r + '-packages.json' for r in ROLES]
    with read_zip(directory / 'scan.zip', pin['scan'], names) as archive:
        date = check_report(archive, pin)
    with read_zip(directory / 'a.zip', pin['a'], ['lab.tar']) as a, \
            read_zip(directory / 'b.zip', pin['b'], ['lab.tar']) as b:
        with a.open('lab.tar') as first, b.open('lab.tar') as second:
            size = compare(first, second, pin['bundle'])
        with a.open('lab.tar') as stream:
            count = check_payload(stream, pin)
    return dict(bundleSha256=pin['bundle'], bytes=size, offlinePackages=count,
                applicationScanDatabase=date, releaseApproved=False, liveStateInspected=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    record = Path(__file__).with_name('fixtures') / 'portable-trial.json'
    print(json.dumps(review(args.directory, json.loads(record.read_bytes())), sort_keys=True))
