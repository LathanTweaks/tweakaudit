# Contributing to TweakAudit

Thanks for helping. The most useful contributions are:

1. **Missed changes.** A script line that TweakAudit ignores or describes wrongly.
2. **New rules** for settings that weaken Windows, with a link to Microsoft's
   documentation of the setting.
3. **False alarms.** Anything rated higher than it should be.

## Set up

```bash
git clone https://github.com/LathanTweaks/tweakaudit
cd tweakaudit
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e . pytest ruff mypy
```

## Before you open a pull request

```bash
ruff check .
ruff format --check .
mypy
mypy --platform win32
pytest
```

All of these run in CI, with the tests on Linux, Windows and macOS.

## Writing rules

- Registry rules live in `src/tweakaudit/rules.py`; command rules in
  `src/tweakaudit/scan.py`.
- Describe the effect in plain English for someone who is not an IT
  professional: what changes, and what they lose.
- Do not overstate. If Windows ignores a setting in some versions, say so.
- Add the rule id to `docs/rules.md` (a test checks this) and a test case.
- Never add sample scripts that you do not have the right to share. Write a
  minimal example instead.

## Releases

Maintainers bump `__version__` in `src/tweakaudit/__init__.py`, move the
changelog entries under the new version, and push a `vX.Y.Z` tag. The release
workflow builds the package and creates the GitHub release.
