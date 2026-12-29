#!/usr/bin/env python3
"""Exercise the PR revision gate with a disposable git repository."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
class RuleRevisionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='aegis-rule-review-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        shutil.copytree(ROOT / 'rules/community', self.root / 'rules/community')
        shutil.copy(ROOT / 'LICENSE', self.root / 'LICENSE')
        shutil.copytree(ROOT / 'third_party_licenses', self.root / 'third_party_licenses')
        (self.root / 'scripts').mkdir()
        for name in ('build-rule-feed.py', 'check-rule-revisions.py', 'rule-feed-channel.py'):
            shutil.copy(ROOT / 'scripts' / name, self.root / 'scripts' / name)
        self.git('init', '-q')
        self.git('-c', 'user.name=Rule test', '-c', 'user.email=rule-test@example.invalid', 'add', '.')
        self.git('-c', 'user.name=Rule test', '-c', 'user.email=rule-test@example.invalid', 'commit', '-qm', 'Reviewed base')
        self.rule = self.root / 'rules/community/node-brotli-request-guard.json'
        self.next_revision = json.loads(self.rule.read_text())['revision'] + 1
    def git(self, *args):
        return subprocess.run(['git', *args], cwd=self.root, check=True, capture_output=True, timeout=120)
    def check(self):
        return subprocess.run(['python3', 'scripts/check-rule-revisions.py', '--base-ref', 'HEAD'], cwd=self.root, capture_output=True, timeout=120).returncode
    def prcheck(self):
        return subprocess.run(['python3', 'scripts/check-rule-revisions.py', '--base-ref', 'HEAD', '--pr'], cwd=self.root, capture_output=True, timeout=120).returncode
    def build_check(self, *flags):
        return subprocess.run(['python3', 'scripts/build-rule-feed.py', '--check', *flags], cwd=self.root, capture_output=True, timeout=120).returncode
    def update(self, **fields):
        data = json.loads(self.rule.read_text()); data.update(fields)
        self.rule.write_text(json.dumps(data, indent=2) + '\n')
    def generate(self):
        subprocess.run(['python3', 'scripts/build-rule-feed.py'], cwd=self.root, check=True, capture_output=True, timeout=120)
    def signature(self):
        return {
            'algorithm': 'cosign-keyless-v1',
            'certificate': '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n',
            'value': 'AAAA',
            'integrated_time_ms': 1700000000000,
        }
    def channel(self, name):
        return self.root / 'rules/community' / name
    def write_json(self, path, document):
        path.write_text(json.dumps(document, indent=2) + '\n')
    def commit(self, message):
        self.git('-c', 'user.name=Rule test', '-c', 'user.email=rule-test@example.invalid', 'add', '.')
        self.git('-c', 'user.name=Rule test', '-c', 'user.email=rule-test@example.invalid', 'commit', '-qm', message)
    def check_text(self):
        result = subprocess.run(['python3', 'scripts/check-rule-revisions.py', '--base-ref', 'HEAD'], cwd=self.root, capture_output=True, text=True, timeout=120)
        return result.returncode, result.stdout + result.stderr
    def test_unchanged_passes(self):
        self.assertEqual(self.check(), 0)
    def test_same_revision_change_fails(self):
        self.update(description='Changed applicability without review revision')
        self.generate()
        self.assertNotEqual(self.check(), 0)
    def test_revision_without_release_bump_fails(self):
        self.update(revision=self.next_revision)
        self.assertNotEqual(self.check(), 0)
    def test_revision_with_release_passes(self):
        self.update(revision=self.next_revision, description='Updated applicability')
        self.generate()
        self.assertEqual(self.check(), 0)
    def test_stable_id_change_fails(self):
        self.update(id='different-id', revision=self.next_revision)
        self.assertNotEqual(self.check(), 0)
    def test_sources_flag_requires_check(self):
        bare = subprocess.run(['python3', 'scripts/build-rule-feed.py', '--sources'], cwd=self.root, capture_output=True, timeout=120)
        self.assertNotEqual(bare.returncode, 0)
    def test_source_only_rule_pr_passes_pr_mode(self):
        # A rule change committed without regenerating the artifacts (issue
        # #402): sources mode accepts it, the full freshness check rejects it,
        # and the release-revision requirement is deferred to the rebuild.
        self.update(revision=self.next_revision, description='Updated applicability')
        self.assertEqual(self.build_check('--sources'), 0)
        self.assertEqual(self.prcheck(), 0)
        self.assertNotEqual(self.build_check(), 0)
        self.assertNotEqual(self.check(), 0)
    def test_source_only_detection_pr_passes_pr_mode(self):
        conf = self.root / 'rules/community/detections/xss-method-invocation.conf'
        conf.write_text(conf.read_text() + '\n# tightened fixture\n')
        self.assertEqual(self.build_check('--sources'), 0)
        self.assertEqual(self.prcheck(), 0)
        self.assertNotEqual(self.build_check(), 0)
        self.assertNotEqual(self.check(), 0)
    def test_rebuild_pr_passes_full_checks(self):
        # The community feed rebuild PR regenerates both artifacts and passes
        # the full freshness check.
        self.update(revision=self.next_revision, description='Updated applicability')
        self.generate()
        self.assertEqual(self.build_check(), 0)
        self.assertEqual(self.check(), 0)
        self.assertEqual(self.prcheck(), 0)
    def test_release_cannot_build_from_stale_artifacts(self):
        self.update(revision=self.next_revision, description='Updated applicability')
        self.assertNotEqual(self.build_check(), 0)
    def build_message(self, *flags):
        result = subprocess.run(['python3', 'scripts/build-rule-feed.py', '--check', *flags], cwd=self.root, capture_output=True, text=True, timeout=120)
        return result.returncode, result.stdout + result.stderr
    def rule_path(self, rule_id):
        return self.root / f'rules/community/{rule_id}.json'
    def write_rule(self, rule_id, data):
        self.rule_path(rule_id).write_text(json.dumps(data, indent=2) + '\n')
    def new_rule_from(self, source_id, new_id):
        data = json.loads(self.rule_path(source_id).read_text())
        data['id'] = new_id
        data['revision'] = 1
        self.write_rule(new_id, data)
        return new_id
    def retire(self, old_id, new_id):
        old = json.loads(self.rule_path(old_id).read_text())
        old['schema_version'] = 2
        old['deprecated_by'] = new_id
        self.write_rule(old_id, old)
        successor = json.loads(self.rule_path(new_id).read_text())
        successor['schema_version'] = 2
        successor['supersedes'] = [old_id]
        self.write_rule(new_id, successor)
    def selection(self):
        return json.loads((self.root / 'rules/community/selection.json').read_text())
    def write_selection(self, document):
        (self.root / 'rules/community/selection.json').write_text(json.dumps(document, indent=2) + '\n')
    def test_over_cap_active_rules_fails_with_overflow_count(self):
        self.new_rule_from('kev-ahsay-fromservlet-bypass', 'extra-active-guard')
        code, text = self.build_message('--sources')
        self.assertNotEqual(code, 0)
        self.assertIn('1 over', text)
    def test_retirement_with_successor_keeps_selection_at_cap(self):
        new_id = self.new_rule_from('kev-artifactory-registry-join-containment', 'replacement-guard')
        self.retire('kev-artifactory-registry-join-containment', new_id)
        code, text = self.build_message('--sources')
        self.assertEqual(code, 0, text)
    def test_deprecated_by_missing_successor_fails(self):
        old = json.loads(self.rule_path('kev-artifactory-registry-join-containment').read_text())
        old['schema_version'] = 2
        old['deprecated_by'] = 'no-such-rule'
        self.write_rule('kev-artifactory-registry-join-containment', old)
        code, text = self.build_message('--sources')
        self.assertNotEqual(code, 0)
        self.assertIn('no-such-rule', text)
    def test_asymmetric_supersedes_fails(self):
        old = json.loads(self.rule_path('kev-artifactory-registry-join-containment').read_text())
        old['schema_version'] = 2
        old['deprecated_by'] = 'kev-gitlab-ci-lint-containment'
        self.write_rule('kev-artifactory-registry-join-containment', old)
        code, text = self.build_message('--sources')
        self.assertNotEqual(code, 0)
        self.assertIn('mismatch', text)
    def test_retirement_chain_fails(self):
        first, middle, last = 'kev-artifactory-registry-join-containment', 'kev-gitlab-ci-lint-containment', 'kev-grafana-plugin-traversal'
        self.retire(first, middle)
        self.retire(middle, last)
        code, text = self.build_message('--sources')
        self.assertNotEqual(code, 0)
        self.assertIn('chain', text)
    def test_retirement_requires_rule_schema_2(self):
        old = json.loads(self.rule_path('kev-artifactory-registry-join-containment').read_text())
        old['deprecated_by'] = 'kev-gitlab-ci-lint-containment'
        self.write_rule('kev-artifactory-registry-join-containment', old)
        code, text = self.build_message('--sources')
        self.assertNotEqual(code, 0)
        self.assertIn('schema_version 2', text)
    def test_recommended_selection_over_cap_fails(self):
        document = self.selection()
        document['recommended'] = [f'rule-{n}' for n in range(101)]
        self.write_selection(document)
        code, text = self.build_message('--sources')
        self.assertNotEqual(code, 0)
        self.assertIn('1 over', text)
    def test_recommended_selection_rejects_unknown_id(self):
        document = self.selection()
        document['recommended'].append('no-such-rule')
        self.write_selection(document)
        code, text = self.build_message('--sources')
        self.assertNotEqual(code, 0)
        self.assertIn('no-such-rule', text)
    def test_recommended_selection_rejects_retired_rule(self):
        old_id = self.selection()['recommended'][0]
        new_id = self.new_rule_from(old_id, 'replacement-guard')
        self.retire(old_id, new_id)
        code, text = self.build_message('--sources')
        self.assertNotEqual(code, 0)
        self.assertIn('retired', text)
    def test_package_carries_the_signed_selection_document(self):
        self.generate()
        with zipfile.ZipFile(self.root / 'rules/community/community-rules-v5.zip') as archive:
            packaged = json.loads(archive.read('selection.json'))
        self.assertEqual(packaged, self.selection())
        release = json.loads((self.root / 'rules/community/release-v5.json').read_text())
        self.assertEqual(release['selection'], packaged)
    def test_signing_new_channel_same_revision_passes(self):
        document = json.loads(self.channel('release-v5.json').read_text())
        document['signature'] = self.signature()
        self.write_json(self.channel('release-v5.json'), document)
        code, text = self.check_text()
        self.assertEqual(code, 0, text)
        self.assertEqual(self.build_check(), 0)
    def test_resigning_old_channel_same_revision_passes(self):
        document = json.loads(self.channel('release.json').read_text())
        document['signature'] = self.signature()
        self.write_json(self.channel('release.json'), document)
        code, text = self.check_text()
        self.assertEqual(code, 0, text)
    def test_signed_new_channel_content_change_same_revision_fails(self):
        document = json.loads(self.channel('release-v5.json').read_text())
        document['name'] = 'Changed without a release revision'
        document['signature'] = self.signature()
        self.write_json(self.channel('release-v5.json'), document)
        code, text = self.check_text()
        self.assertNotEqual(code, 0)
        self.assertIn('higher release revision', text)
    def test_signed_old_channel_change_passes(self):
        document = json.loads(self.channel('release.json').read_text())
        document['revision'] += 1
        document['signature'] = self.signature()
        self.write_json(self.channel('release.json'), document)
        code, text = self.check_text()
        self.assertEqual(code, 0, text)
    def test_unsigned_old_channel_change_fails(self):
        document = json.loads(self.channel('release.json').read_text())
        document.pop('signature', None)
        document['revision'] += 1
        self.write_json(self.channel('release.json'), document)
        code, text = self.check_text()
        self.assertNotEqual(code, 0)
        self.assertIn('unsigned', text)
    def test_old_channel_schema_change_fails(self):
        document = json.loads(self.channel('release.json').read_text())
        document['schema_version'] = 5
        document['signature'] = self.signature()
        self.write_json(self.channel('release.json'), document)
        code, text = self.check_text()
        self.assertNotEqual(code, 0)
        self.assertIn('schema', text)
    def test_new_channel_schema_change_fails(self):
        document = json.loads(self.channel('release-v5.json').read_text())
        document['schema_version'] = 4
        self.write_json(self.channel('release-v5.json'), document)
        code, text = self.check_text()
        self.assertNotEqual(code, 0)
        self.assertIn('schema', text)
    def test_old_channel_package_change_fails(self):
        package = self.channel('community-rules.zip')
        package.write_bytes(package.read_bytes() + b'\n')
        code, text = self.check_text()
        self.assertNotEqual(code, 0)
        self.assertIn('package', text)
    def test_signed_new_channel_cannot_lose_signature_for_same_package(self):
        document = json.loads(self.channel('release-v5.json').read_text())
        document['signature'] = self.signature()
        self.write_json(self.channel('release-v5.json'), document)
        self.commit('Signed new channel')
        del document['signature']
        self.write_json(self.channel('release-v5.json'), document)
        code, text = self.check_text()
        self.assertNotEqual(code, 0)
        self.assertIn('signature', text)
    def test_rebuild_leaves_both_channels_unchanged(self):
        names = ('release.json', 'community-rules.zip', 'release-v5.json', 'community-rules-v5.zip')
        before = {name: self.channel(name).read_bytes() for name in names}
        self.generate()
        self.assertEqual(before, {name: self.channel(name).read_bytes() for name in names})
    def test_rule_rebuild_leaves_published_old_channel_unchanged(self):
        old_before = {name: self.channel(name).read_bytes() for name in ('release.json', 'community-rules.zip')}
        new_before = self.channel('release-v5.json').read_bytes()
        self.update(revision=self.next_revision, description='Updated applicability')
        self.generate()
        self.assertEqual(old_before, {name: self.channel(name).read_bytes() for name in ('release.json', 'community-rules.zip')})
        self.assertNotEqual(new_before, self.channel('release-v5.json').read_bytes())
    def test_channel_resolver_selects_by_schema(self):
        output = self.root / 'output.txt'
        result = subprocess.run(['python3', 'scripts/rule-feed-channel.py', '--write-output', str(output)], cwd=self.root, capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('descriptor=rules/community/release-v5.json\npackage=rules/community/community-rules-v5.zip\nschema=5\n', output.read_text())
        self.channel('release-v5.json').unlink()
        output.unlink()
        result = subprocess.run(['python3', 'scripts/rule-feed-channel.py', '--write-output', str(output)], cwd=self.root, capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('descriptor=rules/community/release.json\npackage=rules/community/community-rules.zip\nschema=4\n', output.read_text())

if __name__ == '__main__': unittest.main()
