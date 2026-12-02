"""Exercise the actual trusted workflow selector against disposable Git histories."""
import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]


def workflow_body():
    source = (ROOT / '.github/workflows/readme-scope.yml').read_text()
    return textwrap.dedent(source.split("          python3 -I - <<'PY'\n", 1)[1].split('          PY\n', 1)[0])


class ReadmeScopeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.git('init', '-q')
        self.git('config', 'user.name', 'Test')
        self.git('config', 'user.email', 'test@example.invalid')
        self.write('README.md', 'before\n')
        self.write('src/app.py', 'value = 1\n')
        self.write('docs/README.md', 'before\n')
        self.write('data/README.md', 'source input\n')
        self.base = self.commit()
        self.namespace = {'__name__': 'scope_test'}
        exec(compile(workflow_body(), 'readme-scope.yml', 'exec'), self.namespace)

    def git(self, *args):
        return subprocess.check_output(['git', *args], cwd=self.root, stderr=subprocess.DEVNULL).decode().strip()

    def write(self, name, content):
        p = self.root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)

    def commit(self):
        self.git('add', '--all')
        self.git('commit', '-qm', 'fixture')
        return self.git('rev-parse', 'HEAD')

    def full(self, event='pull_request', base=None, head=None):
        previous = Path.cwd()
        try:
            os.chdir(self.root)
            return self.namespace['select_full'](event, base or self.base, head or self.git('rev-parse', 'HEAD'))
        finally:
            os.chdir(previous)

    def test_readme_edit_skips_for_push_and_pr(self):
        self.write('README.md', 'after\n'); self.commit()
        self.assertFalse(self.full())
        self.assertFalse(self.full('push'))

    def test_nested_documentation_readme_edit_skips(self):
        self.write('docs/README.md', 'after\n'); self.commit()
        self.assertFalse(self.full())

    def test_code_or_mixed_change_runs(self):
        self.write('README.md', 'after\n')
        self.write('src/app.py', 'value = 2\n'); self.commit()
        self.assertTrue(self.full())

    def test_non_readme_markdown_runs(self):
        self.write('SECURITY.md', 'policy\n'); self.commit()
        self.assertTrue(self.full())

    def test_source_input_readme_runs(self):
        self.write('data/README.md', 'changed source input\n'); self.commit()
        self.assertTrue(self.full())

    def test_readme_deletion_runs(self):
        (self.root/'README.md').unlink(); self.commit()
        self.assertTrue(self.full())

    def test_readme_addition_runs(self):
        self.write('new/README.md', 'new input\n'); self.commit()
        self.assertTrue(self.full())

    def test_rename_to_readme_runs(self):
        self.git('mv', 'src/app.py', 'src/README.md'); self.commit()
        self.assertTrue(self.full())

    def test_executable_mode_runs(self):
        (self.root/'README.md').chmod(0o755); self.commit()
        self.assertTrue(self.full())

    def test_symlink_runs(self):
        (self.root/'README.md').unlink()
        (self.root/'README.md').symlink_to('src/app.py'); self.commit()
        self.assertTrue(self.full())

    def test_empty_diff_runs(self):
        self.assertTrue(self.full())

    def test_missing_malformed_zero_or_unknown_refs_run(self):
        for ref in ['missing', '0'*40, 'f'*40, '--help']:
            with self.subTest(ref=ref):
                self.assertTrue(self.full(base=ref))

    def test_manual_scheduled_and_unknown_events_run(self):
        self.write('README.md', 'after\n'); self.commit()
        for event in ['workflow_dispatch', 'schedule', 'workflow_run', 'merge_group']:
            self.assertTrue(self.full(event))

    def test_diverged_pr_uses_merge_base(self):
        self.git('branch', 'topic')
        self.write('src/app.py', 'base changed\n'); base = self.commit()
        self.git('checkout', '-q', 'topic')
        self.write('README.md', 'PR docs\n'); self.commit()
        self.assertFalse(self.full(base=base))

    def test_more_than_api_file_limit_cannot_hide_code_change(self):
        for n in range(305):
            self.write(f'docs/{n}/README.md', 'added\n')
        self.write('zz_code.py', 'changed = True\n'); self.commit()
        self.assertTrue(self.full())

    def test_scope_never_executes_caller_script(self):
        self.write('README.md', 'after\n'); self.commit()
        self.write('sitecustomize.py', 'raise AssertionError("caller code executed")\n')
        self.assertFalse(self.full())

    def test_security_scans_are_not_conditioned_on_readme_input(self):
        source = (ROOT/'.github/workflows/quality.yml').read_text()
        for name in ['Install verified secret scanner', 'Scan tracked snapshot for secrets']:
            step = source.split('      - name: '+name+'\n', 1)[1].split('\n      - name:', 1)[0]
            self.assertNotIn('readme-only', step)
        for name in ['Set up Python', 'Python correctness lint', 'Install configured Python dependencies',
                     'Run configured Python type checks', 'Run configured offline Python tests',
                     'Set up Node', 'Run available Node checks']:
            step = source.split('      - name: '+name+'\n', 1)[1].split('\n      - name:', 1)[0]
            self.assertIn('if: inputs.readme-only != true && (', step)


if __name__ == '__main__':
    unittest.main()
