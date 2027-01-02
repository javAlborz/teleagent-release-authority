#!/usr/bin/env python3
"""Verify one reviewed portable archive, hosted build identities and independent scan."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import argparse
import hashlib
import json
import os
import re
import runpy
import shutil
import stat
import subprocess
import tarfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
AUTHORITY = 'javAlborz/teleagent-release-authority'
APP = 'javAlborz/teleagent'
WORKFLOW = '.github/workflows/portable-decision.yml'
PREDICATE = 'https://github.com/' + AUTHORITY + '/attestations/portable-decision/v1'
SELECTED = 'bda2f73254f3b01c65650dfb2d8e1e5bec9109c4075aaf4943126876c40984f6'
CHECK = runpy.run_path(str(ROOT/'scripts/portable-review.py'))
require = CHECK['require']
sha = CHECK['sha']
ROLES = set(CHECK['ROLES'])
ARCHIVE = 'teleagent-candidate.tar'
SUBJECT = 'teleagent-release.tar'


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), 'duplicate JSON member')
    return result


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique)


def read(path, limit=4*1024**2):
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= limit, 'unexpected file')
    return path.read_bytes()


def file_digest(path, length):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size == length,
            'file type or size')
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def write(path, obj):
    with path.open('x') as out:
        json.dump(obj,out,separators=(',',':'),sort_keys=True)
        out.write('\n')


def inputs():
    raw = read(ROOT/'scripts/fixtures/portable-decision.json')
    require(sha(raw) == SELECTED, 'selection changed')
    selection = decode(raw)
    for name,digest in selection['policy'].items():
        require(sha(read(ROOT/name)) == digest, 'measured policy differs')
    pin = decode(read(ROOT/'scripts/fixtures/portable-kubernetes.json'))
    require(selection['application'] == pin['application'] and pin['releaseApproved'] is False
            and selection['candidate']['releaseApproved'] is False, 'unexpected source or state')
    return selection,pin


def api(path):
    return decode(subprocess.check_output(['gh','api','repos/'+path]))


def github_checks(sel, check_merge):
    repo = api(AUTHORITY)
    require(repo['id']==1383172221 and repo['full_name']==AUTHORITY and repo['default_branch']=='main',
            'wrong authority')
    source = api(APP)
    require(source['id']==1205004484 and source['full_name']==APP and source['default_branch']=='main',
            'wrong application')
    target = APP+'/git/commits/'
    require(api(target+sel['application'])['tree']['sha']==sel['tree'], 'source tree differs')
    path = AUTHORITY+'/actions/runs/'+str(sel['run'])
    run = api(path)
    require(run['head_sha']==sel['build'] and run['id']==sel['run'] and run['workflow_id']==sel['workflow']
            and run['path']=='.github/workflows/portable-qualification.yml'
            and run['repository']['id']==run['head_repository']['id']==1383172221
            and run['head_branch']=='ops/portable-docker-store' and run['event']=='push'
            and run['run_attempt']==1 and run['status']=='completed' and run['conclusion']=='success',
            'wrong qualification run')
    jobs = api(path+'/jobs')
    require(jobs['total_count']==len(jobs['jobs'])==3, 'missing qualification job')
    for job in jobs['jobs']:
        require(job['id']==sel['jobs'][job['name']] and job['conclusion']=='success'
                and job['run_id']==sel['run'] and job['run_attempt']==1 and job['head_sha']==sel['build']
                and job['runner_name'].startswith('GitHub Actions') and job['labels']==['ubuntu-24.04'],
                'wrong runner, job or revision')
    artifacts = api(path+'/artifacts')['artifacts']
    require(len(artifacts)==3 and {item['name'] for item in artifacts}==set(sel['artifacts']),
            'unexpected build evidence')
    for item in artifacts:
        chosen=sel['artifacts'][item['name']]
        require(not item['expired'] and all(item[key]==v for key,v in chosen.items()),'stale or different artifact')
    if not check_merge:
        return None
    pr = api(APP+'/pulls/164')
    require(pr['merged'] is True and pr['head']['sha']==sel['application']
            and pr['head']['repo']['id']==pr['base']['repo']['id']==1205004484
            and pr['base']['ref']=='main' and api(target+pr['merge_commit_sha'])['tree']['sha']==sel['tree'],
            'application merge not verified')
    return pr['merge_commit_sha']


def verify_tar(path, sel, pin, lab=None):
    info=sel['candidate']
    require(file_digest(path,info['bytes'])==info['candidate'],'archive digest')
    with tarfile.open(path,'r:') as tar:
        members=tar.getmembers()
        require(len(members)==info['files']+2 and all(m.isfile() for m in members),
                'invalid member type or count')
        record=tar.extractfile(members[0]).read(1048576)
        require(sha(record)==info['manifest'],'manifest drift')
        doc=decode(record)
        require(all(doc[k]==v for k,v in pin.items()) and doc['format']==1 and doc['epoch']==1797408000,
                'wrong archive or source')
        require([m.name for m in members]==['candidate.json',*sorted(doc['files']),'lab.tar'],
                'missing or unexpected member')
        for item in members[1:-1]:
            require(re.fullmatch(r'[\w./-]+',item.name) and not item.name.startswith('/') and
                    '..' not in item.name and item.mode in (0o644,0o755) and item.size<=4*1024**2,
                    'unsafe source member')
            require(doc['files'][item.name]==dict(bytes=item.size,mode=item.mode,
                    sha256=sha(tar.extractfile(item).read())), 'source bytes or mode differ')
        require(doc['files']['portable/audit-lab.sh']['sha256']==sel['audit'],'audit source drift')
        require(doc['files']['portable/scan.py']['sha256']==sel['scan'],'scanner verifier drift')
        inner=tar.extractfile(members[-1])
        require(hashlib.file_digest(inner,'sha256').hexdigest()==pin['bundle'],'inner subject')
        inner.seek(0)
        require(CHECK['check_payload'](inner,pin)==24,'dependency count')
        if lab is not None:
            inner.seek(0)
            with lab.open('xb') as f:
                shutil.copyfileobj(inner,f,1024**2)


def download(folder, name, sel, destination=None):
    meta=sel['artifacts'][name]
    path=folder/(name+'.zip')
    with path.open('xb') as f:
        subprocess.run(['gh','api','repos/'+AUTHORITY+'/actions/artifacts/'+str(meta['id'])+'/zip'],
                       stdout=f,check=True)
    require('sha256:'+file_digest(path,meta['size_in_bytes'])==meta['digest'],'wrong ZIP digest')
    with zipfile.ZipFile(path) as z:
        names=sorted([*sel['receipts'],*([ARCHIVE] if destination else [])])
        require(sorted(z.namelist())==names,'wrong ZIP members')
        for member,digest in sel['receipts'].items():
            require(z.getinfo(member).file_size<1048576 and sha(z.read(member))==digest,
                    'build receipt or inventory mismatch')
        if destination:
            require(z.getinfo(ARCHIVE).file_size==sel['candidate']['bytes'],'candidate size')
            with z.open(ARCHIVE) as data, destination.open('xb') as f:
                shutil.copyfileobj(data,f,1024**2)


def fetch(folder, sel, pin, for_scan):
    folder.mkdir(mode=0o700)
    github_checks(sel,False)
    first,second = folder/SUBJECT,folder/'second.tar'
    download(folder,'isolated-a',sel,first)
    download(folder,'isolated-b',sel,second)
    download(folder,'unsigned-qualification',sel)
    with first.open('rb') as a, second.open('rb') as b:
        CHECK['compare'](a,b,sel['candidate']['candidate'])
    verify_tar(first,sel,pin,folder/'lab.tar' if for_scan else None)
    if for_scan:
        with tarfile.open(first,'r:') as arch:
            for name, output, digest in [('audit-lab.sh','audit.sh',sel['audit']),('scan.py','scan.py',sel['scan'])]:
                data=arch.extractfile('portable/'+name).read()
                require(sha(data)==digest,'scanner code')
                (folder/output).write_bytes(data)
    print('Verified both hosted jobs, identical archives, receipts, dependencies and the three OCI targets.')


def timepoint(value):
    dt=datetime.fromisoformat(value.replace('Z','+00:00'))
    require(dt.tzinfo is not None, 'UTC required')
    return dt


def freshness(metadata, now, secondary=False):
    """Trivy times stay original even in fallback. Reserve one hour at each check."""
    updated=timepoint(metadata['UpdatedAt'])
    expires=timepoint(metadata['NextUpdate'])
    require(updated<=now and updated<expires, 'invalid scan database time')
    if not secondary:
        require(now-updated < timedelta(hours=24) and expires>now+timedelta(hours=1),
                'a fresh second scan is required')
    else:
        require(min(updated+timedelta(hours=72),expires+timedelta(hours=48))>now+timedelta(hours=1),
                'Trivy grace period over')


def verify_grype(report, image, now):
    """Independently verify Grype in the evidence job, signer and every consumer."""
    info=report['descriptor']
    db=info['db']['status']
    target=report['source']
    require(info['name']=='grype' and info['version']=='0.124.0' and
            target['type']=='image' and target['target']['imageID']==image and
            report['distro']['name']=='ubuntu' and report['distro']['version']=='24.04',
            'wrong secondary scanner or image')
    created=timepoint(info['timestamp'])
    built=timepoint(db['built'])
    require(db['valid'] is True and not db.get('error') and db['schemaVersion'].startswith('v6.') and
            built<=created<=now and now-built<timedelta(hours=23) and now-created<timedelta(hours=2),
            'secondary database or report too old, invalid or from the future')
    ubuntu=info['db']['providers']['ubuntu']
    captured=timepoint(ubuntu['captured'])
    require(captured<=built and now-captured<timedelta(hours=48) and ubuntu.get('input'), 'Ubuntu evidence')
    for records in (report['matches'],report.get('ignoredMatches',[])):
        require(type(records) is list,'secondary match data')
        for record in records:
            require(record['vulnerability']['severity'].lower() in ('negligible','low','medium','unknown'),
                    'secondary scanner finding')
    return db['built'],db['schemaVersion'],ubuntu['input']


def verify_reports(folder,sel,pin,now):
    metadata=decode(read(folder/'metadata.json'))
    require(set(metadata)=={'Version','UpdatedAt','NextUpdate','DownloadedAt'} and metadata['Version']==2 and
            timepoint(metadata['UpdatedAt'])<=timepoint(metadata['DownloadedAt'])<=now, 'database metadata')
    secondary=set()
    summary=decode(read(folder/'summary.json'))
    require(summary['releaseApproved'] is False and summary['sha256']==pin['bundle']
            and summary['dbUpdated']==metadata['UpdatedAt'] and set(summary['images'])==ROLES,
            'scan scope')
    receipts={}
    for role in sorted(ROLES):
        data=read(folder/(role+'.json'),8*1024**2)
        report=decode(data)
        expected=sel['inventories'][role]
        require(summary['images'][role]==dict(expected,secrets=0,findings=[]),
                role+' has findings or inventory drift')
        require(report['SchemaVersion']==2 and report['ArtifactType']=='container_image'
                and report['Trivy']['Version']=='0.72.0' and
                report['Metadata']['ImageID']==expected['digest']=='sha256:'+pin['images'][role]
                and report['Metadata']['OS']['Family']=='ubuntu',role+' scanner identity')
        secondary.add(verify_grype(report['Grype'],expected['digest'],now) if 'Grype' in report else None)
        created=timepoint(report['CreatedAt'])
        require(timepoint(metadata['UpdatedAt'])<=created<=now and now-created<timedelta(hours=2),
                'scan too old or produced in future')
        packages=set()
        found_os=False
        for result in report['Results']:
            require(not result.get('Vulnerabilities') and not result.get('Secrets'),
                    role+' scanner reported findings')
            if result.get('Class')=='os-pkgs' and result.get('Type')=='ubuntu':
                found_os=True
            for pkg in result.get('Packages',[]):
                epoch=str(pkg.get('Epoch') or 0)
                release=pkg.get('Release') or ''
                packages.add((pkg['Name'],(epoch+':' if epoch!='0' else '')+
                              pkg['Version']+('-'+release if release else '')))
        inventory=json.dumps(sorted(packages),separators=(',',':')).encode()
        require(found_os and len(packages)==expected['packages'] and
                sha(inventory)==expected['inventory'] and
                read(folder/(role+'-packages.json'))==inventory and
                {p for p in packages if p[0] in ('login','passwd')}==
                {(name,'1:4.13+dfsg1-4ubuntu3.4') for name in ('login','passwd')}, 'package evidence')
        receipts[role]=sha(data)
    require(len(secondary)==1,'incomplete secondary coverage or different databases')
    freshness(metadata,now,None not in secondary)
    return dict(reports=receipts,databaseUpdated=metadata['UpdatedAt'],
                databaseExpires=metadata['NextUpdate'],inventory=sel['inventories'])


def context(env,sel):
    values={'GITHUB_ACTIONS':'true','RUNNER_ENVIRONMENT':'github-hosted',
            'GITHUB_REPOSITORY':AUTHORITY,'GITHUB_REPOSITORY_ID':'1383172221',
            'GITHUB_REF':'refs/heads/main','GITHUB_REF_PROTECTED':'true',
            'GITHUB_EVENT_NAME':'workflow_dispatch','GITHUB_RUN_ATTEMPT':'1',
            'GITHUB_WORKFLOW_REF':AUTHORITY+'/'+WORKFLOW+'@refs/heads/main',
            'PORTABLE_REVIEW':sel['review']}
    require(all(env.get(k)==v for k,v in values.items()) and
            re.fullmatch('[a-f0-9]{40}',env.get('GITHUB_SHA','')) and
            re.fullmatch('[1-9][0-9]+',env.get('GITHUB_RUN_ID','')), 'not the selected protected workflow')
    return env['GITHUB_SHA'],env['GITHUB_RUN_ID']


def predicate(sel,pin,merge,scan,revision,run):
    return dict(schema='teleagent.portable-decision.v1',predicateType=PREDICATE,
                repository=AUTHORITY,authorityRevision=revision,authorityRun=run,
                sourceReview=sel['review'],selection=SELECTED,infrastructure=sel['infra'],
                application=sel['application'],applicationMerge=merge,buildRevision=sel['build'],
                buildRun=sel['run'],bundleSha256=sel['candidate']['candidate'],
                bundleBytes=sel['candidate']['bytes'],manifest=sel['candidate']['manifest'],
                offlineBundle=pin['bundle'],images=pin['images'],manifests=pin['manifests'],
                scan=scan,scanFindingCount=0,scanApproved=True,releaseApproved=True,
                signatureVerified=False,installed=False,hostAdmitted=False)


def consume(verified,decision,expected):
    require(type(verified) is list and len(verified)==1,'require exactly one signature')
    result=verified[0]['verificationResult']
    statement=result['statement']
    require(statement['predicateType']==PREDICATE and statement['subject']==[
                {'name':SUBJECT,'digest':{'sha256':expected['bundleSha256']}}]
            and type(result['signature']['certificate']) is dict and
            type(result['verifiedTimestamps']) is list and result['verifiedTimestamps']
            and statement['predicate']==decision==expected,'unexpected attestation')
    return dict(expected,signatureVerified=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['prepare','scan','sign','consume'])
    parser.add_argument('directory',type=Path)
    args=parser.parse_args()
    root=args.directory
    sel,pin=inputs()
    if args.action=='prepare':
        return fetch(root/'inputs',sel,pin,True)
    if args.action=='scan':
        verify_reports(root/'scan',sel,pin,datetime.now(timezone.utc))
        print('The fresh raw reports and three exact package inventories passed.')
        return
    revision,run=context(os.environ,sel)
    require(subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()==revision,
            'checkout identity')
    merge=github_checks(sel,True)
    accepted=root/'release'
    if args.action=='sign':
        fetch(root/'signing',sel,pin,False)
        accepted.mkdir(mode=0o700)
        (root/'signing'/SUBJECT).rename(accepted/SUBJECT)
    else:
        verify_tar(accepted/SUBJECT,sel,pin)
    scan=verify_reports(root/'scan',sel,pin,datetime.now(timezone.utc))
    decision=predicate(sel,pin,merge,scan,revision,run)
    if args.action=='sign':
        write(accepted/'decision.json',decision)
    else:
        approval=consume(decode(read(root/'verified.json')),decode(read(accepted/'decision.json')),decision)
        write(accepted/'verified.json',approval)


if __name__=='__main__':
    main()
