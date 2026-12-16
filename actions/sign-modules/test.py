import io
from pathlib import Path
import os
import subprocess
import yaml
import tempfile
import unittest
from zipfile import BadZipFile, ZipFile

from prepare import modules


def build(path, target, extra=None, jar=None):
    with ZipFile(path, "w") as archive:
        archive.writestr("module.xml", f"""<modules><module><id>test</id>
            <requiredIgnitionVersion>{target}</requiredIgnitionVersion>
            <jar>gateway.jar</jar></module></modules>""")
        if jar is None:
            data = io.BytesIO()
            with ZipFile(data, "w") as nested:
                nested.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
            jar = data.getvalue()
        archive.writestr("gateway.jar", jar)
        if extra:
            archive.writestr(extra, "unexpected")


class TestModules(unittest.TestCase):
    def test_denied(self):
        for extra in ("signatures.properties", "certificates.p7b", "extra.exe", "extra.jar"):
            with self.subTest(extra=extra), tempfile.TemporaryDirectory() as d:
                build(Path(d) / "a.unsigned.modl", "8.3", extra)
                with self.assertRaises(ValueError):
                    modules(Path(d), 1)

    def test_invalid_jar(self):
        for content in (b"example", b"PK\x05\x06" + bytes(18)):
            with self.subTest(content=content), tempfile.TemporaryDirectory() as d:
                build(Path(d) / "a.unsigned.modl", "8.3", jar=content)
                with self.assertRaises((BadZipFile, ValueError)):
                    modules(Path(d), 1)

    def test_empty_jar_entries(self):
        for name in ("META-INF/", "empty.txt"):
            data = io.BytesIO()
            with ZipFile(data, "w") as nested:
                nested.writestr(name, b"")
            with self.subTest(name=name), tempfile.TemporaryDirectory() as d:
                build(Path(d) / "a.unsigned.modl", "8.3", jar=data.getvalue())
                with self.assertRaises(ValueError):
                    modules(Path(d), 1)

    def test_missing_retry_artifacts(self):
        action = Path(__file__).resolve().parent
        steps = yaml.safe_load((action / "action.yml").read_text())["runs"]["steps"]
        for listing in ("", "signing-attempt-modules", "verified-modules"):
            with self.subTest(listing=listing), tempfile.TemporaryDirectory() as d:
                build(Path(d) / "a.unsigned.modl", "8.3")
                env = dict(os.environ, TARGET="modules", DIRECTORY=".", COUNT="1", RUNNER_TEMP=d,
                           GITHUB_ACTION_PATH=str(action), GITHUB_WORKSPACE=d, GITHUB_RUN_ATTEMPT="2",
                           GITHUB_REPOSITORY="example/modules", GITHUB_RUN_ID="1",
                           GITHUB_OUTPUT=d + "/out", GITHUB_REF="refs/tags/v1.0", GITHUB_EVENT_NAME="push",
                           LISTING=listing)
                result = subprocess.run(["bash", "-c", 'gh() { echo "$LISTING"; }\n' + steps[0]["run"]],
                                        env=env, text=True, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Refusing to sign on a rerun", result.stdout)

    def test_duplicate(self):
        with tempfile.TemporaryDirectory() as d:
            for name in ("a", "b"):
                build(Path(d) / f"{name}.unsigned.modl", "8.3")
            for count in (1, 2):
                with self.assertRaises(ValueError):
                    modules(Path(d), count)

    def test_variants(self):
        Path("unrelated.exe").touch()
        for target in ("8.1", "8.3"):
            build(f"test-{target}.unsigned.modl", target)
        self.assertEqual(len(modules(Path.cwd(), 2)), 2)


if __name__ == "__main__":
    unittest.main()
