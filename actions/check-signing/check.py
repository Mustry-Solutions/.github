"""Reject accidental extra paid signing paths in GitHub Actions."""
import copy
import json
from pathlib import Path
import re
import sys

import yaml


SECRETS = {
    "host": "SM_HOST", "api-key": "SM_API_KEY", "alias": "SM_KEYPAIR_ALIAS",
    "client-cert": "SM_CLIENT_CERT_FILE_B64", "client-password": "SM_CLIENT_CERT_PASSWORD",
}
PAID = re.compile(r"\bSM_(?:HOST|API_KEY|CLIENT_CERT\w*|KEYPAIR_ALIAS)\b|digicert/|"
                  r"\bsmctl\b|pkcs11CfgFile|simple-signing-mode|/actions/sign-modules@", re.I)
GATE = "github.event_name == 'push' && startsWith(github.ref, 'refs/tags/')"


def check(directory, mode, revision):
    if mode not in ("single", "dual", "matrix", "unsigned") or not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError("Invalid signing policy or unpinned action")
    calls = 0
    for path in directory.iterdir():
        if path.suffix not in (".yml", ".yaml"):
            continue
        workflow = yaml.safe_load(path.read_text())
        for job in workflow["jobs"].values():
            for i, step in enumerate(job.get("steps", [])):
                if step.get("uses") != f"Mustry-Solutions/.github/actions/sign-modules@{revision}":
                    continue
                calls += 1
                step = job["steps"][i] = copy.deepcopy(step)
                args = step.get("with", {})
                if path.stem != "release" or step.get("if") != GATE or "continue-on-error" in step:
                    raise ValueError(f"{path}: signing must fail closed on release tag pushes only")
                for key, secret in SECRETS.items():
                    if args.get(key) != "${{ secrets." + secret + " }}":
                        raise ValueError(f"{path}: expected {secret}")
                if str(args.get("count", 1)) != ("2" if mode == "dual" else "1"):
                    raise ValueError(f"{path}: wrong number of modules")
                if mode == "matrix":
                    matrix = job["strategy"]["matrix"]
                    if (list(matrix) != ["include"] or args.get("target") != "${{ matrix.target }}"
                            or sorted(item["target"] for item in matrix["include"]) != ["2027", "8.3"]):
                        raise ValueError(f"{path}: expected one build per Ignition line")
                elif "strategy" in job:
                    raise ValueError(f"{path}: unexpected signing matrix")
                del step["uses"]
                for key in SECRETS:
                    del args[key]
        if PAID.search(json.dumps(workflow, default=str)):
            raise ValueError(f"{path}: DigiCert is allowed only in the pinned module signing step")
    if calls != (0 if mode == "unsigned" else 1):
        raise ValueError(f"Unexpected number of signing steps: {calls}")


if __name__ == "__main__":
    check(Path(".github/workflows"), *sys.argv[1:])
