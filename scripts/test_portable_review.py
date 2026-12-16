#!/usr/bin/env python3
"""The pilot verifier consumes data only and has no path to a signing decision."""
import hashlib
import io
import json
from pathlib import Path
import runpy
import tarfile
import tempfile
import unittest
import zipfile

api = runpy.run_path(str(Path(__file__).with_name('portable-review.py')))


class PortableReview(unittest.TestCase):
    def test_replica_hash_and_trailing_bytes(self):
        data = b'fixture'
        digest = hashlib.sha256(data).hexdigest()
        self.assertEqual(api['compare'](io.BytesIO(data), io.BytesIO(data), digest), len(data))
        for right, pin in [(b'changed', digest), (data+b'x', digest), (data, 'a'*64)]:
            with self.assertRaises(ValueError):
                api['compare'](io.BytesIO(data), io.BytesIO(right), pin)

    def test_unexpected_member(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'a.zip'
            with zipfile.ZipFile(path, 'w') as archive:
                archive.writestr('lab.tar', b'fixture')
                archive.writestr('../other', b'fixture')
            with self.assertRaises(ValueError):
                api['read_zip'](path, api['sha'](path.read_bytes()), ['lab.tar'])

    def test_evidence_subject_and_findings(self):
        reports = {}
        pin = {'images': {}, 'bundle': '1'*64}
        data = {'releaseApproved': False, 'images': {}, 'sha256': pin['bundle'], 'dbUpdated': 'fixture'}
        for role, (_, required) in api['ROLES'].items():
            packages = [[str(i), '1'] for i in range(40)] + [[required, '1'], ['asterisk', '1']]
            body = json.dumps(packages).encode()
            reports[role + '-packages.json'] = body
            pin['images'][role] = api['sha'](role.encode())
            data['images'][role] = {'digest':'sha256:' + pin['images'][role], 'inventory':api['sha'](body),
                                    'packages': len(packages), 'findings': [], 'secrets': 0}

        class Archive:
            @staticmethod
            def read(name):
                return json.dumps(data).encode() if name == 'summary.json' else reports[name]

        self.assertEqual(api['check_report'](Archive(), pin), 'fixture')
        for field, value in [('digest', 'changed'), ('findings', ['HIGH']), ('secrets', 1),
                             ('inventory', 'changed'), ('packages', 100)]:
            entry = data['images']['pbx']
            original = entry[field]
            entry[field] = value
            with self.assertRaises(ValueError):
                api['check_report'](Archive(), pin)
            entry[field] = original

    def test_oci_and_docker_must_agree(self):
        types = 'application/vnd.oci.image.'
        payload = {}
        pin = {'images': {}}
        index, legacy = [], []

        def blob(data, media):
            raw = data if isinstance(data, bytes) else json.dumps(data).encode()
            digest = api['sha'](raw)
            name = 'blobs/sha256/' + digest
            payload[name] = raw
            return name, dict(mediaType=types + media, size=len(raw), digest='sha256:' + digest)

        for role, (user, _) in api['ROLES'].items():
            tag = 'teleagent-lab-' + role + ':1'
            layer_path, layer = blob(role.encode() * 400000, 'layer.v1.tar')
            config_path, config = blob(dict(os='linux', architecture='amd64', config={'User': user},
                                            rootfs={'diff_ids': [layer['digest']]}), 'config.v1+json')
            pin['images'][role] = config['digest'][7:]
            _, desc = blob(dict(layers=[layer], config=config), 'manifest.v1+json')
            desc['annotations'] = {'org.opencontainers.image.ref.name': tag,
                                   'io.containerd.image.name': 'docker.io/library/' + tag}
            index.append(desc)
            legacy.append(dict(Config=config_path, RepoTags=[tag], Layers=[layer_path]))

        def check():
            payload['index.json'] = json.dumps(dict(manifests=index)).encode()
            payload['manifest.json'] = json.dumps(legacy).encode()
            payload['oci-layout'] = b'{"imageLayoutVersion":"1.0.0"}'
            stream = io.BytesIO()
            with tarfile.open(fileobj=stream, mode='w') as archive:
                for name, body in payload.items():
                    info = tarfile.TarInfo(name)
                    info.size = len(body)
                    archive.addfile(info, io.BytesIO(body))
            stream.seek(0)
            api['check_oci'](stream, pin)

        check()
        original = legacy[0]['Config']
        legacy[0]['Config'] = legacy[1]['Config']
        with self.assertRaisesRegex(ValueError, 'alternate Docker'):
            check()
        legacy[0]['Config'] = original
        payload[layer_path] = b'X' + payload[layer_path][1:]
        with self.assertRaisesRegex(ValueError, 'content digest'):
            check()

    def test_only_diagnostic(self):
        pin = json.loads((Path(__file__).with_name('fixtures') / 'portable-trial.json').read_bytes())
        self.assertIs(pin['releaseApproved'], False)
        with self.assertRaisesRegex(ValueError, 'diagnostic mode'):
            api['review'](Path('.'), {'releaseApproved': True})
        self.assertEqual(set(pin['images']), {'pbx','voice','controller'})
        self.assertEqual(len(pin['application']), 40)
        self.assertEqual(len(pin['infrastructure']), 40)
        for key in ['a', 'b', 'scan', 'bundle']:
            self.assertRegex(pin[key], '^[0-9a-f]{64}$')


if __name__ == '__main__':
    unittest.main()
