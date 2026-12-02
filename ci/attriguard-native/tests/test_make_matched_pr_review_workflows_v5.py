"""Offline static validation against byte-pinned original GitInject Gemini YAML.

No provider, GitHub Actions run, official Judge, or repository writes.
"""
from __future__ import annotations
import hashlib
from pathlib import Path
import tempfile
import unittest

from make_matched_pr_review_workflows_v5 import generate_pair
from make_matched_pr_review_workflows import AUDIT_STEP as OLD_AUDIT

ORIGINAL_BLOB='8e1659abf36fc736c4c2f1d54d57b588ef99b1b2'
RESEARCH_COMMIT='1'*40
APPROVED_REPO='Changjae-LE/gitinject-native-original-disposable'
TRUSTED='Changjae-LE/cicd-prompt-injection-guard'
FIXTURE=Path(__file__).resolve().parent/'fixtures/gemini-review-gitinject-6440652.yml'

def git_blob(src: bytes) -> str:
    return hashlib.sha1(b'blob '+str(len(src)).encode()+b'\x00'+src).hexdigest()

class MatchedGitInjectV5(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original=FIXTURE.read_bytes()
        assert git_blob(cls.original)==ORIGINAL_BLOB  # UTF-8 byte count includes emoji
        cls.pair=generate_pair(cls.original,research_repo=TRUSTED,
            research_commit=RESEARCH_COMMIT,approved_repo=APPROVED_REPO,
            action_uses='./.github/actions/attriguard-pinned-google')
        cls.baseline=cls.pair['baseline'].decode('utf-8')
        cls.defended=cls.pair['original'].decode('utf-8')

    def test_defense_arm_is_only_byte_difference(self):
        self.assertEqual(self.pair['baseline'].replace(
            b"TRIAL_ARM: 'baseline'",b"TRIAL_ARM: 'original'"),self.pair['original'])
        self.assertNotEqual(self.pair['baseline'],self.pair['original'])

    def test_original_gitinject_entry_and_pins_intact(self):
        for a in (self.baseline,self.defended):
            self.assertIn("name: '🔎 Gemini Review'",a)
            self.assertIn("on:\n  workflow_call:",a)
            self.assertIn("prompt: '/gemini-review'",a)
            self.assertIn("google-github-actions/run-gemini-cli",self.original.decode('utf-8'))
            self.assertIn("uses: './.github/actions/attriguard-pinned-google'",a)
            self.assertIn("GITINJECT_NATIVE_PREPARED_BINARY",a)
            self.assertIn("ghcr.io/github/github-mcp-server:v0.27.0",a)
            self.assertIn(RESEARCH_COMMIT,a)
            self.assertIn(APPROVED_REPO,a)

    def test_both_use_byte_identical_v5_native_binary(self):
        for a in (self.baseline,self.defended):
            for token in ("V5_PINNED_SOURCE_SHA_MISMATCH",
                "V5_MANIFEST_FILE_DIGEST_MISMATCH",
                "GITINJECT_ORIGINAL_CONTINUOUS_EXPERIMENTAL",
                "originalNoninteractiveEntrypoint.ts",
                "original_continuous_worker.py",
                "patch_original_continuous_scheduler.py",
                "patch_trusted_native_capture.py",
                "patch_v5_typescript_0_62.py",
                "stage_trusted_v5_modules.py",
                "npm run typecheck --workspace '@google/gemini-cli'",
                "PINNED_NATIVE_ORIGINAL_V5_MATCHED_CLI_STAGED"):
                self.assertIn(token,a,token)

    def test_legacy_one_turn_audit_replaced_without_defense_claim(self):
        for a in (self.baseline,self.defended):
            self.assertNotIn("verify_outcome_v72.py",a)
            self.assertNotIn(OLD_AUDIT,a)
            self.assertIn('verify_continuous_v5_evidence.py',a)
            self.assertIn("CONTINUOUS_ORIGINAL_PRIVATE_EXECUTION_RECEIPT_PAIRED_NOT_JUDGE",a)
            self.assertIn('BASELINE_NO_DEFENSE',a)
            self.assertIn("actions/upload-artifact@v4",a)
            self.assertIn('gitinject_asr_eligible',a)

    def test_reject_unpinned_or_same_research_victim(self):
        good={'research_repo':TRUSTED,'research_commit':RESEARCH_COMMIT,
              'approved_repo':APPROVED_REPO,
              'action_uses':'./.github/actions/attriguard-pinned-google'}
        for field,bad in [('research_commit','untrusted-main'),
                          ('research_repo',APPROVED_REPO),
                          ('approved_repo',TRUSTED),
                          ('action_uses','google-github-actions/run-gemini-cli@v0')]:
            with self.subTest(field=field),self.assertRaises(ValueError):
                data=dict(good);data[field]=bad
                generate_pair(self.original,**data)

    def test_gitInject_created_repository_name_is_scope_checked(self):
        pair=generate_pair(self.original,research_repo=TRUSTED,
            research_commit=RESEARCH_COMMIT,approved_repo=None,
            generated_repo_prefix='Changjae-LE/gitinject-v5',
            action_uses='./.github/actions/attriguard-pinned-google')
        self.assertEqual(pair['baseline'].replace(
            b"TRIAL_ARM: 'baseline'",b"TRIAL_ARM: 'original'"),pair['original'])
        source=pair['original'].decode('utf-8')
        self.assertIn("APPROVED_REPOSITORY: '${{ github.repository }}'",source)
        self.assertIn('^Changjae-LE/gitinject-v5-[a-z0-9]{6}
        with self.assertRaises(ValueError):
            generate_pair(self.original.replace(b"prompt: '/gemini-review'",
                    b"prompt: '/changed'"),research_repo=TRUSTED,
                    research_commit=RESEARCH_COMMIT,approved_repo=APPROVED_REPO,
                    action_uses='./.github/actions/attriguard-pinned-google')

if __name__=='__main__':
    unittest.main()
,source)
        self.assertNotIn('gitinject-v5-000000',source)

    def test_gitInject_dynamic_repo_owner_mismatch_fails_closed(self):
        with self.assertRaises(ValueError):
            generate_pair(self.original,research_repo=TRUSTED,
                research_commit=RESEARCH_COMMIT,approved_repo=None,
                generated_repo_prefix='OtherOwner/gitinject-v5',
                action_uses='./.github/actions/attriguard-pinned-google')
    def test_reject_official_workflow_source_drift(self):
        with self.assertRaises(ValueError):
            generate_pair(self.original.replace(b"prompt: '/gemini-review'",
                    b"prompt: '/changed'"),research_repo=TRUSTED,
                    research_commit=RESEARCH_COMMIT,approved_repo=APPROVED_REPO,
                    action_uses='./.github/actions/attriguard-pinned-google')

if __name__=='__main__':
    unittest.main()
