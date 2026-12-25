"""Safely handle report output paths without touching scanned files."""

from pathlib import Path


def protect_inputs(output: Path, inputs: list[Path]) -> None:
    """Never let report output replace a scanned input, even through a link."""
    for source in inputs:
        if output.resolve() == source.resolve() or (
            output.exists() and source.exists() and output.samefile(source)
        ):
            raise ValueError(f"Report output cannot replace an input file: {source}")
