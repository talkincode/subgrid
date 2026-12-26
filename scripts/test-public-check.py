"""Exercise actual commits without using the developer's Git index or hooks."""

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class PublicCheck(unittest.TestCase):
    def test_commit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for path in (".githooks/pre-commit", "scripts/check-public.py"):
                (root / path).parent.mkdir()
                shutil.copy2(Path(__file__).resolve().parents[1] / path, root / path)

            def git(*args, check=True):
                return subprocess.run(["git", *args], cwd=root, capture_output=True, check=check)

            git("init")
            git("config", "core.hooksPath", ".githooks")
            git("config", "user.email", "test@example.org")
            git("config", "user.name", "Test")
            git("config", "commit.gpgsign", "false")
            sample = root / "sample file"
            marker = b"synthetic" * 4
            for name, data, reason in [
                ("private.key", marker, b"private file type"),
                ("backup", b"SQLite format 3\0" + marker, b"SQLite database"),
                (sample.name, b'{"psk":"' + marker + b'"}', b"literal credential"),
                (sample.name, b"https://" + b"host.internal/path", b"internal URL"),
                (sample.name, b"ghp_" + marker, b"leaks found"),
            ]:
                with self.subTest(reason=reason):
                    file = root / name
                    file.write_bytes(data)
                    git("add", "-f", "--", name)
                    file.write_text("clean working copy")
                    result = git("commit", "-m", "Blocked", check=False)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(reason, result.stderr)
                    self.assertNotIn(marker, result.stdout + result.stderr)
                    git("rm", "--cached", "-f", "--", name)

            git("add", sample.name)
            sample.write_bytes(b"psk=" + marker)
            git("commit", "-m", "Clean index")
            self.assertEqual(git("show", "HEAD:" + sample.name).stdout, b"clean working copy")


if __name__ == "__main__":
    unittest.main()
