"""Report and export renderers over a mutated normalised bundle.

Entry points: `auditex.reporting.render_report` (json, md, csv, html, sarif, oscal; written to a file in the sandbox, as the
built-in exporters in `auditex.exporters` do) and `auditex.reporting.preview_report` under the shareable and customer-pack
redaction profiles. Two template bundles (a Microsoft 365 replay of the known-bad sample and a Google Workspace one) are built
once per process. Each input is an edit stream applied to a fresh copy: marker strings planted in the string values of the findings and the
report pack (and, at random, other JSON files of the bundle), with an occasional structure-aware edit; csv and html are always
rendered, other formats at random.

Markers: an HTML tag, an attribute breakout, CSV formula prefixes (`= + - @ TAB`) and the sandbox run root as a host path.
Expected exceptions: `ValueError`, `UnsafeRunFileError` (a run file the reader refuses), `RedactionError` (the output boundary failing closed on a run it
cannot read). Oracles: any other exception, a hang, a write outside the sandbox, a network attempt, and on a rendered report:
- html: no planted tag or attribute breakout appears unescaped;
- csv: no cell that holds a planted formula marker starts with a formula prefix;
- every format: the run root path planted in the input does not appear in shareable or customer-pack output;
- json, sarif, oscal: the text parses as JSON without NaN or Infinity.
"""
from __future__ import annotations

import csv
import io
import json
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any

from fuzz import common

common.bootstrap()

from auditex.reporting import (  # noqa: E402
    FORMAT_EXTENSIONS,
    load_section_registry,
    preview_report,
    render_report,
)
from azure_tenant_audit.guarded_io import UnsafeRunFileError  # noqa: E402
from azure_tenant_audit.output_redaction import (  # noqa: E402
    PROFILE_CUSTOMER_PACK,
    PROFILE_SHAREABLE,
    RedactionError,
)
from fuzz import seeds  # noqa: E402
from fuzz.targets import offline_replay  # noqa: E402

NAME = "report_render"
EXPECTED: tuple[type[BaseException], ...] = (ValueError, RedactionError, UnsafeRunFileError)
TIMEOUT = 120
_FORMATS = tuple(FORMAT_EXTENSIONS)
_PROFILES = (PROFILE_SHAREABLE, PROFILE_SHAREABLE, PROFILE_CUSTOMER_PACK)
_MARKERS = (
    "<fzmark>x</fzmark>", "\"><img src=x onerror=fz()>", "'><fzmark onclick=fz()>", "=FZCMD()", "+FZCMD()", "-FZCMD()",
    "@FZCMD()", "\t=FZCMD()", "{path}", "{path}/raw/x.json", "see {path} for detail", "FZPLAIN", "=HYPERLINK(\"{path}\")",
)
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")
_UNSAFE_HTML = re.compile(r"<\s*(fzmark|img\s+src=x\s+onerror)", re.IGNORECASE)
_PRIORITY = ("findings/findings.json", "reports/action-plan.json", "reports/report-pack.json", "summary.json",
             "run-manifest.json", "api-inventory.json")  # files the renderers read their text from
_TEXT_KEYS = frozenset({"title", "description", "summary", "remediation", "impact", "expected_value", "name", "message",
                       "why_it_matters", "owner", "notes", "reason", "label"})  # the keys the csv columns and html tables show
_templates: list[Path] = []
_names: list[list[str]] = []
_sections: list[str] = []


class OracleFailure(AssertionError):
    """A rendered report broke an output rule; `signature` is what the runner deduplicates on."""

    def __init__(self, message: str, signature: str | None = None) -> None:
        super().__init__(message)
        self.signature = signature


def setup() -> None:
    """Build the two template bundles (once) in a directory that lives until the process ends."""
    global _sections
    if _templates:
        return
    holder = Path(tempfile.mkdtemp(prefix="auditex-fuzz-render-", dir=None)).resolve()
    holder.chmod(0o700)
    for index, sample in enumerate((seeds.m365_documents()[7], seeds.gws_documents()[0])):
        folder = holder / str(index)
        folder.mkdir(mode=0o700)
        path = folder / "sample.json"
        path.write_text(json.dumps(sample), encoding="utf-8")
        path.chmod(0o600)
        code = offline_replay.replay(sample, path, folder / "runs")
        run = folder / "runs" / f"{offline_replay.TENANT}-{offline_replay.RUN_NAME}"
        if code not in (0, 1) or not run.is_dir():
            raise RuntimeError(f"template replay {index} failed with exit code {code}")
        _templates.append(run)
        _names.append(sorted(str(item.relative_to(run)) for item in run.rglob("*.json")
                             if item.is_file() and item.name != "bundle-hashes.json"))
    _sections = [str(row.get("id") or row.get("name")) for row in load_section_registry() if isinstance(row, dict)]


def _strings(node: Any, found: list[tuple[Any, Any]], limit: int = 4000) -> None:
    stack = [node]
    while stack and len(found) < limit:
        item = stack.pop()
        pairs = item.items() if isinstance(item, dict) else enumerate(item) if isinstance(item, list) else ()
        for key, child in pairs:
            if isinstance(child, str):
                found.append((item, key))
            elif isinstance(child, (dict, list)):
                stack.append(child)


def _edit_file(prov: common.Provider, run: Path, name: str) -> None:
    path = run / name
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    if prov.below(4) == 0:
        common.mutate_tree(document, prov, 1 + prov.below(3))
    spots: list[tuple[Any, Any]] = []
    rows = document.get("findings") if isinstance(document, dict) else None
    _strings(rows if isinstance(rows, list) and prov.below(4) else document, spots)  # mostly the finding rows themselves
    texty = [spot for spot in spots if spot[1] in _TEXT_KEYS]
    for _ in range(1 + prov.below(5) if spots else 0):
        container, key = prov.choice(texty if texty and prov.below(8) else spots)
        container[key] = prov.choice(_MARKERS).replace("{path}", str(run))
    try:
        path.write_text(json.dumps(document), encoding="utf-8")
    except (TypeError, ValueError):
        return


def _check(format_name: str, content: str, run: Path, profile: str) -> None:
    where = f"{format_name}/{profile}"
    if _UNSAFE_HTML.search(content) and format_name == "html":
        raise OracleFailure(f"{where}: a planted tag or attribute breakout is not escaped", f"{format_name}:unescaped-html")
    if str(run) in content:
        raise OracleFailure(f"{where}: the run root path appears in the output", f"{format_name}:run-root-leak")
    if format_name == "csv":
        for row in csv.reader(io.StringIO(content)):
            for cell in row:
                if "FZCMD" in cell and cell.startswith(_FORMULA_START):
                    raise OracleFailure(f"{where}: a cell starts with a formula prefix: {cell[:60]!r}", "csv:formula-prefix")
    elif format_name in {"json", "sarif", "oscal"}:
        def refuse(value: str) -> Any:
            raise OracleFailure(f"{where}: bare constant {value} in JSON output", f"{format_name}:bare-constant")

        try:
            json.loads(content, parse_constant=refuse)
        except ValueError as exc:
            raise OracleFailure(f"{where}: output is not valid JSON: {exc}", f"{format_name}:invalid-json") from exc


def TestOneInput(data: bytes) -> None:  # noqa: N802 - the name Atheris and libFuzzer expect
    if not _templates:
        setup()
    prov = common.Provider(data)
    which = prov.below(len(_templates))
    with common.sandbox() as root:
        run = root / "run"
        shutil.copytree(_templates[which], run, symlinks=True)
        for name in ("findings/findings.json", "reports/report-pack.json"):  # where csv, html and the rest read finding text
            _edit_file(prov, run, name)
        for _ in range(prov.below(3)):
            name = prov.choice(_PRIORITY) if prov.below(2) else prov.choice(_names[which])
            if name in _names[which]:
                _edit_file(prov, run, name)
        profile = prov.choice(_PROFILES)
        include = None
        if prov.below(3) == 0 and _sections:
            include = [prov.choice(_sections) for _ in range(1 + prov.below(4))]
        formats = {"csv", "html", *(prov.choice(_FORMATS) for _ in range(prov.below(3)))}
        for format_name in sorted(formats):
            try:
                if prov.flag():
                    content = preview_report(run_dir=str(run), format_name=format_name, include_sections=include,
                                             profile=profile)["content"]
                else:
                    target = root / f"report-{format_name}{FORMAT_EXTENSIONS[format_name]}"
                    result = render_report(run_dir=str(run), format_name=format_name, include_sections=include,
                                           output_path=str(target), profile=profile)
                    if Path(result["output_path"]) != target:
                        raise OracleFailure("the report was written somewhere other than the requested path", "output-path")
                    content = target.read_text(encoding="utf-8")
            except EXPECTED:
                continue
            _check(format_name, content, run, profile)
