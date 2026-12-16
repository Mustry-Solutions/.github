from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile

from prepare import modules


def build(path, target, extra=None):
    with ZipFile(path, "w") as archive:
        archive.writestr("module.xml", f"""<modules><module><id>test</id>
            <requiredIgnitionVersion>{target}</requiredIgnitionVersion>
            <jar>gateway.jar</jar></module></modules>""")
        archive.writestr("gateway.jar", "example")
        if extra:
            archive.writestr(extra, "unexpected")


class TestModules(unittest.TestCase):
    def test_denied(self):
        for extra in ("signatures.properties", "certificates.p7b", "extra.exe", "extra.jar"):
            with self.subTest(extra=extra), tempfile.TemporaryDirectory() as d:
                build(Path(d) / "a.unsigned.modl", "8.3", extra)
                with self.assertRaises(ValueError):
                    modules(Path(d), 1)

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
