"""Command line interface: analyse one .eml file and print/write a worksheet."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .analyser import analyse_file
from .report import render_markdown


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="phishing-email-analyser",
        description="Offline analysis of a .eml file. No URL is fetched and "
                    "no attachment is executed.",
    )
    parser.add_argument("eml", help="Path to the .eml file to analyse")
    parser.add_argument("-o", "--output", help="Write the Markdown worksheet to this file instead of stdout")
    args = parser.parse_args(argv)

    path = Path(args.eml)
    if not path.is_file():
        print(f"error: no such file: {path}", file=sys.stderr)
        return 2

    worksheet = render_markdown(analyse_file(path), source_name=path.name)
    if args.output:
        Path(args.output).write_text(worksheet, encoding="utf-8")
        print(f"Wrote {args.output}")
    else:
        print(worksheet)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
