from datetime import datetime, timedelta, timezone
from pathlib import Path
import copy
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
