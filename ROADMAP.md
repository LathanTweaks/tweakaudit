# Roadmap

Plans, not promises. Open an issue to discuss any of these before working on it.

## Next

- Check rules against a set of real, publicly shared tweak packs, with each
  pack's license respected, and turn misses into tests.
- `undo` for scripts: a restore script for the registry and service changes a
  PowerShell or batch file makes.
- A `--baseline` option for `undo`, to build the undo file from an exported
  .reg backup when the live registry is not available.

## Later

- Publish to PyPI and to the GitHub Marketplace.
- Translations of the finding text.
- A small offline web page that runs the scanner in the browser.

## Not planned

- Applying tweaks. TweakAudit explains changes; it does not make them.
- Judging whether a tweak improves performance. Measure that with a frame-time
  tool instead.
