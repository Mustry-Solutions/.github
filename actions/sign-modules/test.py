import io
from pathlib import Path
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
