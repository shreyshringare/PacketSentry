#!/usr/bin/env python3
"""Download NSL-KDD dataset from public mirror.

Usage:
    python scripts/download_nslkdd.py --output data/nslkdd/
"""
from __future__ import annotations

import urllib.request
from pathlib import Path

import typer

app = typer.Typer()

_MIRROR = "https://iscxdownloads.cs.unb.ca/iscxdownloads/NSL-KDD/"
_FILES = {
    "KDDTrain+.txt": "KDDTrain+.txt",
    "KDDTest+.txt": "KDDTest+.txt",
}


@app.command()
def download(
    output: Path = typer.Option(Path("data/nslkdd"), "--output", "-o"),
) -> None:
    """Download NSL-KDD training and test files."""
    output.mkdir(parents=True, exist_ok=True)

    for filename, remote_name in _FILES.items():
        dest = output / filename
        if dest.exists():
            typer.echo(f"[SKIP] {filename} already exists")
            continue

        url = _MIRROR + remote_name
        typer.echo(f"[DL]   {filename} from {url}")
        try:
            urllib.request.urlretrieve(url, dest)
            size_kb = dest.stat().st_size // 1024
            typer.echo(f"[OK]   {filename} ({size_kb} KB)")
        except Exception as exc:
            typer.echo(
                f"[FAIL] Could not download {filename}: {exc}\n"
                f"       Download manually from https://www.unb.ca/cic/datasets/nsl.html\n"
                f"       and place in {output}/",
                err=True,
            )
            raise typer.Exit(1)

    typer.echo(f"\n[OK] NSL-KDD ready at {output}/")


if __name__ == "__main__":
    app()
