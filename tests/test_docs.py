"""Keep docs/rules.md in step with the rules in the code."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def source_rule_ids():
    ids = set()
    for name in ("rules.py", "scan.py"):
        text = (ROOT / "src" / "tweakaudit" / name).read_text(encoding="utf-8")
        ids.update(re.findall(r'(?:Finding|_rule)\(\s*"([a-z0-9-]+)"', text))
        ids.update(re.findall(r'\(\s*"([a-z0-9-]+)",\s*"(?:critical|high|medium|low)"', text))
    ids.update({"value-set", "policy-set"})
    ids -= {"critical", "high", "medium", "low", "info"}
    return ids


def test_every_rule_is_documented():
    documented = set(re.findall(r"^\| `([a-z0-9-]+)` \|", (ROOT / "docs" / "rules.md").read_text(), re.M))
    assert source_rule_ids() - documented == set()
    assert documented - source_rule_ids() == set()
