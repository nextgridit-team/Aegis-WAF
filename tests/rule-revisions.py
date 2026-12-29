#!/usr/bin/env python3
"""Exercise the PR revision gate with a disposable git repository."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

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
        for name in ('build-rule-feed.py', 'check-rule-revisions.py'):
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
    def test_unchanged_passes(self):
        self.assertEqual(self.check(), 0)
    def test_same_revision_change_fails(self):
        self.update(description='Changed applicability without review revision')
        self.generate()
        self.assertNotEqual(self.check(), 0)
    def descriptor(self, **fields):
        path = self.root / 'rules/community/release.json'
        path.write_text(json.dumps({**json.loads(path.read_text()), **fields}, indent=2) + '\n')
    def test_signing_same_revision_passes(self):
        self.descriptor(signature={'algorithm': 'cosign-keyless-v1', 'certificate': 'certificate', 'value': 'dmFsdWU=', 'integrated_time_ms': 1700000000000})
        self.assertEqual(self.check(), 0)
    def test_signed_content_change_same_revision_fails(self):
        self.descriptor(name='Changed without a release revision', signature={'algorithm': 'cosign-keyless-v1', 'certificate': 'certificate', 'value': 'dmFsdWU=', 'integrated_time_ms': 1700000000000})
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

if __name__ == '__main__': unittest.main()
