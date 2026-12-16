"""Validate the entire set before allowing a single KeyLocker operation."""
import io
import os
import re
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path


def modules(directory, count):
    paths = sorted(directory.glob("*.modl"))
    if count not in (1, 2) or len(paths) != count:
        raise ValueError(f"Expected {count} unsigned modules in {directory}, found {len(paths)}")
    targets = set()
    for path in paths:
        if path.is_symlink() or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._+-]*\.unsigned\.modl", path.name):
            raise ValueError(f"Unexpected module input {path}")
        with zipfile.ZipFile(path) as archive:
            names = [e.filename for e in archive.infolist() if not e.is_dir()]
            module = ET.fromstring(archive.read("module.xml")).find("module")
            jars = {jar.text for jar in module.findall("jar")}
            if not jars or not all(re.fullmatch(r"[\w.+-]+\.jar", jar) for jar in jars):
                raise ValueError("Expected module jars")
            allowed = jars | {"module.xml"}
            license_file = module.findtext("license")
            if license_file:
                if license_file not in ("license.html", "LICENSE-MIT"):
                    raise ValueError("Unexpected module licence")
                allowed.add(license_file)
            if set(names) != allowed or len(names) != len(allowed) or archive.testzip():
                raise ValueError(f"Unexpected, duplicated or corrupt payload in {path}")
            for jar in jars:
                with archive.open(jar) as data:
                    with zipfile.ZipFile(io.BytesIO(data.read())) as nested:
                        has_content = any(not e.is_dir() and e.file_size > 0 for e in nested.infolist())
                        if not has_content or nested.testzip():
                            raise ValueError(f"Empty or corrupt JAR {jar}")
            target = (module.findtext("id"), module.findtext("requiredIgnitionVersion"))
            if not all(target) or target in targets:
                raise ValueError(f"Missing or duplicate module target {target}")
            targets.add(target)
    return paths


if __name__ == "__main__":
    if os.environ["GITHUB_EVENT_NAME"] != "push" or not re.fullmatch(
        r"refs/tags/(?:[a-z0-9-]+/)?v[0-9][a-zA-Z0-9.+-]*", os.environ["GITHUB_REF"]
    ):
        sys.exit("DigiCert signing requires a pushed release tag")
    directory = Path(sys.argv[1]).resolve()
    directory.relative_to(Path(os.environ["GITHUB_WORKSPACE"]).resolve())
    for module in modules(directory, int(sys.argv[2])):
        print(module)
