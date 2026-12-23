import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "code-scanning.yml"
ANALYSIS = """\
    env:
      CODEQL_ACTION_DIFF_INFORMED_QUERIES: "false"
    steps:
      - uses: actions/checkout@SHA
        with:
          persist-credentials: false
      - uses: github/codeql-action/init@SHA
        with:
          languages: ${{ matrix.language }}
          build-mode: none
          queries: security-and-quality
      - uses: github/codeql-action/analyze@SHA
        id: analysis
"""
STEP = """\
        id: analysis
        with:
          category: /language:${{ matrix.language }}
      - name: Fail on anything found in the workflows
        if: matrix.language == 'actions'
        shell: bash
        env:
          FOUND: ${{ steps.analysis.outputs.sarif-output }}/actions.sarif
        run: |
"""


def finding(**place):
    location = {"artifactLocation": {"uri": ".github/workflows/a.yml"}, **place}
    return {"ruleId": "actions/a-rule", "message": {"text": "a\nreason"}, "locations": [{"physicalLocation": location}]}


class CodeqlJudgement(unittest.TestCase):
    def judge(self, content):
        script = WORKFLOW.read_text().split(STEP, 1)[1].split("\n\n", 1)[0]
        with tempfile.TemporaryDirectory() as directory:
            found = Path(directory) / "actions.sarif"
            if content is not None:
                found.write_text(content)
            return subprocess.run(["bash", "-e", "-o", "pipefail", "-c", script], env={**os.environ, "FOUND": str(found)}, capture_output=True, text=True)

    def test_it_analyses_every_workflow_whole_with_every_query(self):
        self.assertIn(ANALYSIS, re.sub(r"@[0-9a-f]{40} # v\S+", "@SHA", WORKFLOW.read_text()))

    def test_an_analysis_of_the_changed_lines_alone_fails(self):
        for mode, passes in [("diff-informed", False), ("diff-informed,overlay", False), ("overlay", True)]:
            done = self.judge(json.dumps({"runs": [{"results": [], "properties": {"incrementalMode": mode}}]}))
            self.assertEqual(done.returncode == 0, passes, mode)

    def test_it_passes_only_an_analysis_that_found_nothing(self):
        done = self.judge(json.dumps({"runs": [{"results": []}]}))
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_anything_found_fails_and_is_named(self):
        for place, line in [({"region": {"startLine": 7}}, 7), ({}, 1)]:
            for runs in [[{"results": [finding(**place)]}], [{"results": []}, {"results": [finding(**place)]}]]:
                done = self.judge(json.dumps({"runs": runs}))
                self.assertNotEqual(done.returncode, 0)
                self.assertIn(f"::error::actions/a-rule in .github/workflows/a.yml:{line}: a reason\n", done.stdout)
        self.assertNotEqual(self.judge(json.dumps({"runs": [{"results": [{"ruleId": "r", "message": {"text": "t"}}]}]})).returncode, 0)

    def test_an_analysis_that_is_missing_or_unreadable_fails(self):
        for content in [None, "", "{", "{}", json.dumps({"runs": []}), json.dumps({"runs": [{}]})]:
            self.assertNotEqual(self.judge(content).returncode, 0, content)


if __name__ == "__main__":
    unittest.main()
