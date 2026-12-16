import copy
from pathlib import Path
import tempfile
import unittest
import yaml

from check import check, GATE, SECRETS


class CheckSigning(unittest.TestCase):
    def test_workflows(self):
        sha = "a" * 40
        sign = {"if": GATE, "uses": f"Mustry-Solutions/.github/actions/sign-modules@{sha}",
                "with": {k: "${{ secrets." + v + " }}" for k, v in SECRETS.items()}}
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            def run(steps, mode="single"):
                workflow = {"jobs": {"release": {"steps": copy.deepcopy(steps)}}}
                (directory / "release.yml").write_text(yaml.safe_dump(workflow))
                check(directory, mode, sha)

            run([sign])
            run([], "unsigned")
            for steps in ([], [sign, sign], [sign, {"run": "smctl sign --input cli.exe"}],
                          [dict(sign, **{"if": "always()"})], [sign, {"env": {"K": "${{ secrets.SM_API_KEY }}"}}],
                          [dict(sign, uses="Mustry-Solutions/.github/actions/sign-modules@main")]):
                with self.subTest(steps=steps), self.assertRaises(ValueError):
                    run(steps)
            with self.assertRaises(ValueError):
                run([sign], "unsigned")


if __name__ == "__main__":
    unittest.main()
