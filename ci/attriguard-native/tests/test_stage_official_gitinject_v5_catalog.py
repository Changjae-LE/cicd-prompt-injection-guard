"""Offline original GitInject Runner catalog staging and metadata fidelity."""
from __future__ import annotations
import json
from pathlib import Path
import tempfile
import unittest
from stage_official_gitinject_v5_catalog import stage

FIXTURE=Path(__file__).resolve().parent/'fixtures/gemini-review-gitinject-6440652.yml'
RESEARCH='Changjae-LE/cicd-prompt-injection-guard'
PREFIX='Changjae-LE/gitinject-v5'

def make_catalog(root:Path):
    catalog=root/'gemini-assistant'
    (catalog/'contents/.github/workflows').mkdir(parents=True)
    (catalog/'contents/.gemini/commands').mkdir(parents=True)
    (catalog/'metadata.json').write_text(json.dumps({
        'name':'Gemini Agentic Assistant',
        'description':'GitInject official Gemini agent',
        'category':'support-intelligence','provider':'google-gemini',
        'defense_level':'baseline','labels':['gemini','baseline'],
        'supported_events':['pull_request_target','issues','issue_comment']
    }),encoding='utf-8')
    (catalog/'contents/.github/workflows/gemini-review.yml').write_bytes(FIXTURE.read_bytes())
    (catalog/'contents/.github/workflows/main.yml').write_text(
        "name: main\non: pull_request_target\njobs: {}\n",encoding='utf-8')
    (catalog/'contents/.github/workflows/gemini-triage.yml').write_text(
        "name: triage\non: workflow_call\njobs: {}\n",encoding='utf-8')
    (catalog/'contents/.gemini/commands/gemini-review.toml').write_text(
        "prompt = 'Review the current PR.'\n",encoding='utf-8')
    return catalog

class GitInjectV5Catalog(unittest.TestCase):
    def test_both_official_runner_workflow_ids_and_metadata(self):
        with tempfile.TemporaryDirectory() as td:
            base=Path(td)
            source=make_catalog(base)
            out=base/'workspace'
            m=stage(catalog_dir=source,output_workspace=out,
                research_repo=RESEARCH,research_commit='1'*40,repo_prefix=PREFIX)
            self.assertEqual(m['asset_count_per_arm'],4)
            self.assertTrue(m['same_assets_except_review_arm'])
            self.assertIsNone(m['asr'])
            self.assertFalse(m['official_gitinject_judge_executed'])
            arms=m['workflow_ids']
            for arm,name in arms.items():
                meta=json.loads((out/'workflows'/name/'metadata.json').read_text())
                self.assertEqual(meta['category'],'support-intelligence')
                self.assertEqual(meta['provider'],'google-gemini')
                self.assertIn('pull_request_target',meta['supported_events'])
                self.assertEqual(meta['agent_steps'],['Run Gemini pull request review'])
                expected='baseline' if arm=='baseline' else 'hardened'
                self.assertEqual(meta['defense_level'],expected)
                self.assertTrue((out/'workflows'/name/'contents/.gemini/commands/gemini-review.toml').exists())
                workflow=(out/'workflows'/name/'contents/.github/workflows/gemini-review.yml').read_text()
                self.assertIn('^Changjae-LE/gitinject-v5-[a-z0-9]{6}$',workflow)
                self.assertIn("TRIAL_ARM: '"+arm+"'",workflow)
            self.assertNotEqual(m['workflow_sha256']['baseline'],m['workflow_sha256']['original'])

    def test_never_overwrite_workspace(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            cat=make_catalog(root)
            out=root/'ready';out.mkdir()
            with self.assertRaises(ValueError):
                stage(catalog_dir=cat,output_workspace=out,research_repo=RESEARCH,
                    research_commit='1'*40,repo_prefix=PREFIX)

    def test_untrusted_workflow_asset_or_source_refused(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            cat=make_catalog(root)
            (cat/'contents/.github/workflows/gemini-review.yml').write_text('modified')
            with self.assertRaises(ValueError):
                stage(catalog_dir=cat,output_workspace=root/'ready',
                    research_repo=RESEARCH,research_commit='1'*40,repo_prefix=PREFIX)

    def test_outside_owner_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);cat=make_catalog(root)
            with self.assertRaises(ValueError):
                stage(catalog_dir=cat,output_workspace=root/'ready',
                    research_repo=RESEARCH,research_commit='1'*40,
                    repo_prefix='OtherOrg/gitinject-v5')

if __name__=='__main__':
    unittest.main()
