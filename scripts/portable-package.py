#!/usr/bin/env python3
"""Build a reproducible candidate as data. This program never signs or activates it."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import runpy
import subprocess
import tarfile

review = runpy.run_path(str(Path(__file__).with_name('portable-review.py')))
require = review['require']
sha = review['sha']
EPOCH = 1797408000


def source_tree(repo, ref):
    def git(*args):
        return subprocess.check_output(['git', '-C', repo, *args])
    require(git('rev-parse', 'HEAD').decode().strip() == ref, 'wrong application')
    names = {}
    for entry in git('ls-tree', '-r', '-z', ref).split(b'\0'):
        if not entry:
            continue
        meta, name = entry.split(b'\t', 1)
        mode, kind, oid = meta.decode().split()
        names[name.decode()] = (mode, kind, oid)
    chosen = ['install.sh', 'deploy/owner-plane/teleagent-owner-session.socket',
              'claude-api-server/owner-session-broker-service.js',
              'claude-api-server/package.json','claude-api-server/package-lock.json']
    chosen += [p for p in names if p.startswith(('deploy/portable/', 'portable/'))]
    files = {}
    while chosen:
        path = chosen.pop()
        if path in files:
            continue
        require(re.fullmatch(r'[\w./-]+',path) and '..' not in path and not path.startswith('/'), 'unsafe source')
        mode, kind, oid = names[path]
        require(mode in ('100644','100755') and kind=='blob', 'not a regular file')
        data = git('cat-file','blob',oid)
        require(len(data)<4*1024**2 and len(files)<240, 'excessive source')
        files[path] = (int(mode[-3:],8), data)
        if path.endswith('.js'):
            for part in re.findall(r"""require\(['"](\.[^'"]+)['"]\)""", data.decode()):
                target = Path(path).parent/part
                if not part.endswith('.js'):
                    target=target.with_suffix('.js')
                if target.parts[:2] == ('claude-api-server','..'):
                    target = Path(*target.parts[2:])
                require(target.parts[0] in ('lib','claude-api-server'), 'owner dependency outside closure')
                chosen.append(str(target))
    return files


def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()+b'\n'


def put(output, name, size, mode, stream):
    entry = tarfile.TarInfo(name)
    entry.size = size
    entry.mtime = EPOCH
    entry.mode = mode
    output.addfile(entry,stream)


def assemble(repo, folder, pin):
    require(pin['releaseApproved'] is False, 'diagnostic mode only')
    files = source_tree(repo,pin['application'])
    require(json.loads(files['deploy/portable/images.json'][1])==pin['images'], 'image configuration')
    require(json.loads(files['deploy/portable/oci.json'][1])==pin['manifests'], 'manifest selection')
    require(("BUNDLE = '"+pin['bundle']+"'").encode() in files['deploy/portable/setup.py'][1], 'installer digest')
    payload=folder/'lab.tar'
    require(0 < payload.stat().st_size < 1024**3, 'archive length')
    with payload.open('rb') as raw:
        require(hashlib.file_digest(raw,'sha256').hexdigest()==pin['bundle'], 'unexpected input')
        raw.seek(0)
        require(review['check_payload'](raw,pin)==24,'unexpected guest packages')
    manifest = dict(format=1, application=pin['application'], epoch=EPOCH, bundle=pin['bundle'],
                    images=pin['images'], manifests=pin['manifests'], releaseApproved=False,
                    files={name:dict(bytes=len(data),mode=mode,sha256=sha(data))
                           for name,(mode,data) in files.items()})
    record=canonical(manifest)
    (folder/'candidate.json').write_bytes(record)
    result=folder/'teleagent-candidate.tar'
    with tarfile.open(result,mode='x:',format=tarfile.USTAR_FORMAT) as out:
        put(out,'candidate.json',len(record),0o644,io.BytesIO(record))
        for name,(mode,body) in sorted(files.items()):
            put(out,name,len(body),mode,io.BytesIO(body))
        with payload.open('rb') as raw:
            put(out,'lab.tar',payload.stat().st_size,0o644,raw)
    with result.open('rb') as raw:
        receipt = dict(candidate=hashlib.file_digest(raw,'sha256').hexdigest(),
                       manifest=sha(record), bytes=result.stat().st_size, files=len(files),releaseApproved=False)
    (folder/'candidate-summary.json').write_bytes(canonical(receipt))
    print(canonical(receipt).decode(),end='')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('repository',type=Path)
    parser.add_argument('folder',type=Path)
    args=parser.parse_args()
    settings=Path(__file__).with_name('fixtures')/'portable-kubernetes.json'
    assemble(args.repository,args.folder,json.loads(settings.read_text()))
