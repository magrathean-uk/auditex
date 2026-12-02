#!/usr/bin/env python3
"""Write src/auditex/report_assets/magra-v1.css from src/auditex/report_assets/magra-v1.json.

The JSON is the one store of every raw design value used by the HTML report and the run explorer
(a pinned subset of the magra-v1 design system). The CSS is its deterministic derivation and is
committed and shipped. Run after changing a token:

    python3 scripts/generate-report-tokens.py           # rewrite the CSS if it differs
    python3 scripts/generate-report-tokens.py --check   # exit 1 if the committed CSS is stale

Both print the derived file's SHA-256, so a rerun shows the same digest when nothing changed.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from auditex.report_tokens import CSS_FILE, TOKENS_FILE, derive_css  # noqa: E402
from azure_tenant_audit.argument_parser import build_argument_parser  # noqa: E402

ASSETS = ROOT / "src" / "auditex" / "report_assets"


def _label(path: Path) -> str:
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return path.name


def main(argv: list[str] | None = None) -> int:
    parser = build_argument_parser(description=__doc__.splitlines()[0], allow_abbrev=False)
    parser.add_argument("--tokens", type=Path, default=ASSETS / TOKENS_FILE, help="token input JSON")
    parser.add_argument("--output", type=Path, default=ASSETS / CSS_FILE, help="derived CSS to write or check")
    parser.add_argument("--check", action="store_true", help="exit 1 when the output differs from a fresh derivation")
    args = parser.parse_args(argv)

    try:
        css = derive_css(json.loads(args.tokens.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        print("generate-report-tokens: unable to read or parse token input", file=sys.stderr)
        return 2
    digest = hashlib.sha256(css.encode("utf-8")).hexdigest()
    try:
        current = args.output.read_text(encoding="utf-8") if args.output.is_file() else None
    except OSError:
        print("generate-report-tokens: unable to read output", file=sys.stderr)
        return 2
    if current == css:
        state = "unchanged"
    elif args.check:
        print(f"{_label(args.output)} sha256 {digest} stale; run scripts/generate-report-tokens.py")
        return 1
    else:
        try:
            args.output.write_text(css, encoding="utf-8")
        except OSError:
            print("generate-report-tokens: unable to write output", file=sys.stderr)
            return 2
        state = "written"
    print(f"{_label(args.output)} sha256 {digest} {state}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
