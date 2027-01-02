from datetime import datetime, timedelta, timezone
from pathlib import Path
import copy
import json
import runpy
import tempfile
import unittest

api=runpy.run_path(str(Path(__file__).with_name('portable-decision.py')))
sel,pin=api['inputs']()
revision='a'*40
decision=api['predicate'](sel,pin,'b'*40,{'reports':{}},revision,'19')


class Decision(unittest.TestCase):
    def test_refuse_non_authority(self):
        env={'GITHUB_ACTIONS':'true','RUNNER_ENVIRONMENT':'github-hosted',
             'GITHUB_REPOSITORY':api['AUTHORITY'],'GITHUB_REPOSITORY_ID':'1383172221',
             'GITHUB_REF':'refs/heads/main','GITHUB_REF_PROTECTED':'true',
             'GITHUB_EVENT_NAME':'workflow_dispatch','GITHUB_RUN_ATTEMPT':'1',
             'GITHUB_WORKFLOW_REF':api['AUTHORITY']+'/'+api['WORKFLOW']+'@refs/heads/main',
             'PORTABLE_REVIEW':sel['review'],'GITHUB_SHA':revision,'GITHUB_RUN_ID':'19'}
        self.assertEqual(api['context'](env,sel),(revision,'19'))
        for key in env:
            with self.subTest(key=key),self.assertRaises(ValueError):
                api['context']({**env,key:'invalid'},sel)

    def test_wrong_archive(self):
        with tempfile.TemporaryDirectory() as work:
            path=Path(work)/'bundle'
            path.write_bytes(b'wrong')
            with self.assertRaises(ValueError):
                api['verify_tar'](path,sel,pin)

    def test_stale_report(self):
        now=datetime.now(timezone.utc)
        check=lambda a,b: api['freshness'](dict(UpdatedAt=(now+timedelta(hours=a)).isoformat(),
                                               NextUpdate=(now+timedelta(hours=b)).isoformat()),now)
        check(-2,4)
        for pair in [(1,6),(-2,1),(-26,5),(-1,-1)]:
            with self.assertRaises(ValueError):
                check(*pair)

    def test_grace_has_two_deadlines(self):
        now=datetime.now(timezone.utc)
        def check(age,expired):
            api['freshness'](dict(UpdatedAt=(now-timedelta(hours=age)).isoformat(),
                                  NextUpdate=(now-timedelta(hours=expired)).isoformat()),now,True)
        check(55,31)
        for pair in [(71,46),(69,47),(72,48),(-1,-24),(7,8)]:
            with self.subTest(pair=pair), self.assertRaises(ValueError):
                check(*pair)

    def test_independent_scans(self):
        now=datetime.now(timezone.utc)
        stamp=lambda hours: (now+timedelta(hours=hours)).isoformat()
        def verify(folder, change=None, age=55):
            def write(path, obj):
                (folder/path).write_text(json.dumps(obj,separators=(',',':')))
            meta=dict(UpdatedAt=stamp(-age),NextUpdate=stamp(24-age),Version=2,DownloadedAt=stamp(-1))
            write('metadata.json',meta)
            images={role: str(i)*64 for i,role in enumerate(sorted(api['ROLES']))}
            inventories={}
            packages=[dict(Name=name,Version='4.13+dfsg1',Release='4ubuntu3.4',Epoch=1)
                      for name in ('login','passwd')]
            listing=[[p['Name'],'1:4.13+dfsg1-4ubuntu3.4'] for p in packages]
            for role,digest in images.items():
                image='sha256:'+digest
                name=role+'-packages.json'
                write(name,listing)
                inventories[role]=dict(packages=2,digest=image,inventory=api['sha']((folder/name).read_bytes()))
                grype=dict(descriptor=dict(name='grype',version='0.124.0',timestamp=stamp(-.1),
                                           db=dict(status=dict(valid=True,built=stamp(-6),schemaVersion='v6.1.11'),
                                                   providers=dict(ubuntu=dict(captured=stamp(-12),input='fixture')))),
                           source=dict(type='image',target=dict(imageID=image)),
                           distro=dict(name='ubuntu',version='24.04'),matches=[])
                result=dict(SchemaVersion=2,ArtifactType='container_image',Trivy=dict(Version='0.72.0'),
                            Metadata=dict(ImageID=image,OS=dict(Family='ubuntu',Name='24.04')),CreatedAt=stamp(-.1),
                            Results=[dict(Class='os-pkgs',Type='ubuntu',Packages=packages)],Grype=grype)
                if change:
                    change(result,role)
                write(role+'.json',result)
            write('summary.json',dict(dbUpdated=meta['UpdatedAt'],sha256='bundle',releaseApproved=False,
                  images={k:dict(v,secrets=0,findings=[]) for k,v in inventories.items()}))
            return api['verify_reports'](folder,dict(inventories=inventories),dict(bundle='bundle',images=images),now)

        with tempfile.TemporaryDirectory() as work:
            folder=Path(work)
            result=verify(folder)
            self.assertEqual(result['databaseExpires'],stamp(-31))
            self.assertEqual(set(result['reports']),api['ROLES'])
            remove=lambda r,role: r.pop('Grype')
            verify(folder,remove,age=6)
            for change in (remove,lambda r,role: r.pop('Grype') if role=='pbx' else None,
                           lambda r,role: r['Grype']['descriptor']['db']['status'].update(built=stamp(-23)),
                           lambda r,role: r['Grype']['descriptor']['db']['status'].update(built=stamp(-7)) if role=='voice' else None,
                           lambda r,role: r['Grype']['descriptor'].update(timestamp=stamp(-3)),
                           lambda r,role: r['Grype']['descriptor'].update(timestamp=stamp(1)),
                           lambda r,role: r['Grype']['source']['target'].update(imageID='wrong'),
                           lambda r,role: r['Grype'].update(ignoredMatches=[dict(vulnerability=dict(severity='High'))]),
                           lambda r,role: r['Grype'].update(matches=[dict(vulnerability=dict(severity='Critical'))]),
                           lambda r,role: r['Results'][0].update(Secrets=[{}]),
                           lambda r,role: r['Results'][0].update(Vulnerabilities=[{}])):
                with self.subTest(change=change), self.assertRaises(ValueError):
                    verify(folder,change)

    def test_decision_is_exact(self):
        proof=dict(verificationResult=dict(signature=dict(certificate={}),verifiedTimestamps=[{}],
                   statement=dict(subject=[dict(name=api['SUBJECT'],digest=dict(sha256=decision['bundleSha256']))],
                                  predicateType=api['PREDICATE'],predicate=decision)))
        consume=api['consume']
        approved=consume([proof],decision,decision)
        self.assertTrue(approved['signatureVerified'])
        self.assertFalse(approved['hostAdmitted'])
        self.assertFalse(approved['installed'])
        for bad in [[],[proof,proof]]:
            with self.assertRaises(ValueError):
                consume(bad,decision,decision)
        for key in decision:
            altered=copy.deepcopy(proof)
            changed={**decision,key:'substituted'}
            altered['verificationResult']['statement']['predicate']=changed
            with self.subTest(key=key),self.assertRaises(ValueError):
                consume([altered],changed,decision)
        for key in ('subject','predicateType','predicate'):
            altered=copy.deepcopy(proof)
            altered['verificationResult']['statement'][key]=[]
            with self.assertRaises(ValueError):
                consume([altered],decision,decision)

    def test_duplicate_evidence(self):
        with self.assertRaises(ValueError):
            api['decode']('{"x":0,"x":1}')


if __name__=='__main__':
    unittest.main()
