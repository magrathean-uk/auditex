"""Explorer layout, print composition and incremental updates (#222, #223, #225).

The shipped ``explorer.js`` runs under Node with the interactive DOM stub ``explorer_live_harness.js`` (clicks, typing,
timers, widths, element counts). No browser, no network, synthetic data only: the Halcyon demo tenant, inflated to a large
run where a test needs one. Stylesheet rules are checked as text. Real wrapping and pagination are not measured here:
that needs a browser, so these tests pin the decisions the code makes (which layout, which elements, which rules).
"""
from __future__ import annotations

import copy
import json
import re
import shutil
import subprocess
import textwrap
from collections import Counter
from importlib import resources
from pathlib import Path
from typing import Any

import pytest

from auditex.demo import DEMO_AS_OF
from auditex.explorer import build_explorer_bundle
from azure_tenant_audit.cli import run_offline

REPO_ROOT = Path(__file__).resolve().parents[1]
DEMO_DIR = REPO_ROOT / "examples" / "demo_tenant"
HARNESS = Path(__file__).with_name("explorer_live_harness.js")
SCRIPT = REPO_ROOT / "src" / "auditex" / "explorer_assets" / "explorer.js"
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="Node is not installed")
SEVERITIES = ["critical", "high", "medium", "low", "info"]


def _asset(name: str) -> str:
    return resources.files("auditex").joinpath(f"explorer_assets/{name}").read_text(encoding="utf-8")


def _rules() -> dict[str, str]:
    css = re.sub(r"/\*.*?\*/", "", _asset("explorer.css"), flags=re.S)
    flat = {}
    for selector, body in re.findall(r"([^{}]+)\{([^{}]*)\}", css):
        flat[" ".join(selector.split())] = body.strip()
    return flat


def _print_css() -> str:
    css = _asset("explorer.css")
    start = css.index("@media print {")
    return css[start:css.index("/* Forced colours", start)]


@pytest.fixture(scope="module")
def runs(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    root = tmp_path_factory.mktemp("layout")
    assert run_offline(DEMO_DIR / "demo_tenant.json", root, "halcyon", "before", as_of=DEMO_AS_OF) == 0
    assert run_offline(DEMO_DIR / "demo_tenant_remediated.json", root, "halcyon", "after", as_of=DEMO_AS_OF) == 0
    return {name: root / f"halcyon-{name}" for name in ("before", "after")}


def _roundtrip(bundle: dict[str, Any]) -> dict[str, Any]:
    return json.loads(json.dumps(bundle, default=str))


@pytest.fixture(scope="module")
def single(runs: dict[str, Path]) -> dict[str, Any]:
    return _roundtrip(build_explorer_bundle([runs["before"]]))


@pytest.fixture(scope="module")
def pair(runs: dict[str, Path]) -> dict[str, Any]:
    return _roundtrip(build_explorer_bundle([runs["before"], runs["after"]]))


def _inflate(bundle: dict[str, Any], count: int) -> dict[str, Any]:
    """The same run with ``count`` findings, ordered by severity as the Explorer orders them, each with one evidence record."""
    big = copy.deepcopy(bundle)
    run = big["runs"][0]
    seed = run["findings"][0]
    rows = []
    for index in range(count):
        row = copy.deepcopy(seed)
        severity = SEVERITIES[index % 3 if index % 7 else 3]
        row.update(id=f"SYN-{index:04d}", severity=severity, status="open", acceptance=None, proof="supported",
                   title=f"Synthetic finding {index:04d} {severity}", object=f"object-{index:04d}", affected_objects=[f"object-{index:04d}"],
                   rule_id="synthetic.rule", evidence_refs=[{"artifact_path": "synthetic/evidence.json", "record_key": f"key-{index:04d}", "collector": "synthetic"}])
        rows.append(row)
    rows.sort(key=lambda r: (SEVERITIES.index(r["severity"]), r["title"]))
    for number, row in enumerate(rows, start=1):
        row["n"], row["ordinal"] = f"F-{number:04d}", number
    run["findings"] = rows
    run["counts"] = {sev: sum(1 for r in rows if r["severity"] == sev) for sev in SEVERITIES}
    run["open_counts"] = dict(run["counts"])
    run["accepted_counts"] = dict.fromkeys(SEVERITIES, 0)
    run["open_count"], run["accepted_count"] = len(rows), 0
    run["evidence"] = {f"synthetic/evidence.json#key-{i:04d}": {"field": "value", "id": i} for i in range(count)}
    return big


def test_inflated_finding_counts_and_ordinals_follow_the_rows(single: dict[str, Any]) -> None:
    run = _inflate(single, 45)["runs"][0]
    rows = run["findings"]
    for field, status in (("counts", None), ("open_counts", "open"), ("accepted_counts", "accepted")):
        counts = Counter(row["severity"] for row in rows if status is None or row["status"] == status)
        assert run[field] == {severity: counts[severity] for severity in SEVERITIES}
    assert run["open_count"] == sum(row["status"] == "open" for row in rows) == 45
    assert run["accepted_count"] == sum(row["status"] == "accepted" for row in rows) == 0
    assert [(row["n"], row["ordinal"]) for row in rows] == [(f"F-{i:04d}", i) for i in range(1, 46)]


def _route(hops: int) -> dict[str, Any]:
    names = ["alice@example.test", "Helpdesk group", "Ops group", "Global Administrator"][: hops + 1]
    hop_rows = [{"from": names[i], "from_type": "user" if i == 0 else "group", "rel": "member of", "to": names[i + 1],
                 "to_type": "directory_role" if i == hops - 1 else "group", "technique": f"T10{i}", "technique_name": f"Technique {i}",
                 "eligible": False, "evidence": {"artifact": "synthetic/graph.json", "key": f"edge-{i}", "collector": "graph"}} for i in range(hops)]
    return {"id": "route-1", "kind": "route", "severity": "high", "headline": "Synthetic route", "summary": "A synthetic route.",
            "foothold": "ordinary_user", "foothold_label": "Ordinary user", "source": names[0], "target": names[-1], "hops": hop_rows,
            "break_index": hops - 1, "fix": "Remove the membership", "fix_detail": "", "also": []}


def _run_js(tmp_path: Path, bundle: dict[str, Any], body: str) -> Any:
    data = tmp_path / "bundle.json"
    data.write_text(json.dumps(bundle, default=str), encoding="utf-8")
    program = tmp_path / "scenario.js"
    program.write_text(textwrap.dedent(f"""
        'use strict';
        const boot = require({json.dumps(str(HARNESS))});
        const bundle = require('fs').readFileSync({json.dumps(str(data))}, 'utf8');
        const script = {json.dumps(str(SCRIPT))};
        (async () => {{
        {textwrap.indent(textwrap.dedent(body), '        ')}
        }})().then((out) => process.stdout.write(JSON.stringify(out)), (e) => {{ console.error(e && e.stack || e); process.exit(1); }});
    """), encoding="utf-8")
    done = subprocess.run([str(NODE), str(program)], capture_output=True, text=True, timeout=120, check=False, cwd=tmp_path)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


# ------------------------------------------------------------------------------------------------ #225 incremental updates


@needs_node
def test_showing_twenty_more_adds_only_the_new_cards(single: dict[str, Any], tmp_path: Path) -> None:
    out = _run_js(tmp_path, _inflate(single, 1000), """
        const a = boot({ bundle, script, view: 'findings' });
        const first = a.all(a.get('view-findings'), 'article')[0];
        const before = a.state.created.article;
        a.click(a.button(a.get('view-findings'), 'Show 20 more'));
        return { before, after: a.state.created.article, shown: a.cards(), firstKept: first.parentNode !== null && a.all(a.get('view-findings'), 'article')[0] === first,
                 live: a.text(a.get('view-findings').querySelector('[role="status"]')) };
    """)

    assert out["before"] == 20 and out["after"] == 40, "the next batch is appended; the earlier 20 are not rebuilt (a full rebuild would make 60)"
    assert out["shown"] == 40 and out["firstKept"] is True
    assert out["live"] == "Showing 40 of 1000 findings"


@needs_node
def test_loading_a_thousand_results_in_steps_builds_each_card_once(single: dict[str, Any], tmp_path: Path) -> None:
    out = _run_js(tmp_path, _inflate(single, 1000), """
        const a = boot({ bundle, script, view: 'findings' });
        for (let i = 0; i < 49; i++) a.click(a.button(a.get('view-findings'), 'Show'));
        return { built: a.state.created.article, shown: a.cards(), more: !!a.button(a.get('view-findings'), 'Show') };
    """)

    assert out["shown"] == 1000 and out["built"] == 1000 and out["more"] is False, "25,500 cards were built by this path before the change"


@needs_node
def test_sorted_batches_reuse_the_order_and_print_restores_it(single: dict[str, Any], tmp_path: Path) -> None:
    big = _inflate(single, 1000)
    rows = big["runs"][0]["findings"]
    for i, row in enumerate(rows):
        row["object"] = "" if i % 79 == 0 else f"Cacheprobe-{i % 127:03d}"
    out = _run_js(tmp_path, big, """
        const a = boot({ bundle, script, view: 'findings' });
        const root = a.get('view-findings');
        const ids = () => root.querySelectorAll('.ax-card').map((b) => b.getAttribute('data-fid'));
        const sort = a.button(root, 'Object');
        const more = () => { let btn; while ((btn = a.button(root, 'Show '))) a.click(btn); };
        const lower = String.prototype.toLowerCase;
        let objectComparisons = 0;
        String.prototype.toLowerCase = function () {
          if (this.startsWith('Cacheprobe-')) objectComparisons++;
          return lower.call(this);
        };
        try {
          a.click(sort);
          const initialComparisons = objectComparisons;
          more();
          const ascending = ids(), pageComparisons = objectComparisons - initialComparisons;
          a.click(sort); more();
          const descending = ids();
          a.click(a.get('ax-print'));
          const paper = ids();
          a.win.listeners.afterprint.forEach((f) => f());
          return { initialComparisons, pageComparisons, ascending, descending, paper, restored: ids() };
        } finally { String.prototype.toLowerCase = lower; }
    """)

    with_objects = [row for row in rows if row["object"]]
    empty = [row["id"] for row in rows if not row["object"]]
    assert out["initialComparisons"] > 0 and out["pageComparisons"] == 0
    assert out["ascending"] == [row["id"] for row in sorted(with_objects, key=lambda row: row["object"].lower())] + empty
    assert out["descending"] == [row["id"] for row in sorted(with_objects, key=lambda row: row["object"].lower(), reverse=True)] + empty
    assert out["paper"] == [row["id"] for row in rows]
    assert out["restored"] == out["descending"]


@needs_node
@pytest.mark.parametrize("view", ["overview", "paths", "findings"])
@pytest.mark.parametrize("cancelled", [False, True])
def test_full_redraw_releases_the_print_findings(single: dict[str, Any], tmp_path: Path, view: str, cancelled: bool) -> None:
    out = _run_js(tmp_path, _inflate(single, 1000), f"""
        const fs = require('fs');
        const source = fs.readFileSync(script, 'utf8');
        const marker = '  // Resize bursts';
        if (!source.includes(marker)) throw Error('missing probe location');
        const instrumented = 'instrumented.js';
        fs.writeFileSync(instrumented, source.replace(marker,
          'window.findingReferences = () => [Object.keys(CARDS).length, !!findingsHook, !!findingsLayout];\\n' + marker));
        const view = {json.dumps(view)}, cancelled = {json.dumps(cancelled)};
        const a = boot({{ bundle, script: instrumented, view }});
        const root = a.get('view-' + view);
        a.click(a.get('ax-theme'));
        if (view === 'findings') {{
          a.input(root.querySelector('input'), 'Synthetic finding 000');
          a.runTimers();
          a.click(root.querySelector('.ax-card-btn'));
        }}
        const before = [a.text(root), a.win.findingReferences(), a.cards()];
        let printing;
        a.win.print = () => {{
          printing = [a.win.findingReferences(), a.cards(), document.documentElement.getAttribute('data-theme')];
          if (cancelled) throw Error('cancelled');
        }};
        a.click(a.get('ax-print'));
        if (!cancelled) a.win.listeners.afterprint.forEach((f) => f());
        return {{ before, printing, after: [a.text(root), a.win.findingReferences(), a.cards()],
                  theme: document.documentElement.getAttribute('data-theme') }};
    """)

    assert out["printing"] == [[1000, True, True], 1000, "light"]
    assert out["after"] == out["before"] and out["theme"] == "dark"
    expected = [10, True, True] if view == "findings" else [0, False, False]
    assert out["after"][1] == expected


@needs_node
def test_rapid_typing_rebuilds_once_and_clear_filters_restores_the_list(single: dict[str, Any], tmp_path: Path) -> None:
    out = _run_js(tmp_path, _inflate(single, 1000), """
        const a = boot({ bundle, script, view: 'findings' });
        const root = a.get('view-findings');
        const search = a.all(root, 'input')[0];
        const built = a.state.created.article;
        for (const v of ['S', 'Sy', 'Synthetic finding 05', 'Synthetic finding 0503']) a.input(search, v);
        const during = a.state.created.article;
        a.runTimers();
        const one = { built: a.state.created.article - built, during: during - built, cards: a.cards(), live: a.text(root.querySelector('[role="status"]')) };
        const crit = root.querySelectorAll('.sevchip').map((c) => a.text(c));
        const note = a.text(root.querySelectorAll('.ax-muted').filter((e) => /Severity counts/.test(e.textContent))[0]);
        a.click(a.button(root, 'Clear filters'));
        return { one, crit, note, after: a.cards(), live: a.text(root.querySelector('[role="status"]')),
                 noteAfter: a.text(root.querySelectorAll('.ax-muted').filter((e) => /Severity counts/.test(e.textContent))[0]), search: search.value };
    """)

    assert out["one"]["during"] == 0, "nothing is rebuilt while keys are still arriving"
    assert out["one"]["built"] == 1 and out["one"]["cards"] == 1 and "(1 match)" in out["one"]["live"]
    assert any(text.startswith("Critical") or text.startswith("High") or text.startswith("Medium") for text in out["crit"])
    assert "follow the search" in out["note"]
    assert out["after"] == 20 and "Showing 20 of 1000 findings" in out["live"] and "match" not in out["live"]
    assert "whole run" in out["noteAfter"] and out["search"] == ""


@needs_node
def test_changing_the_run_drops_the_way_back_to_the_other_runs_filters(pair: dict[str, Any], tmp_path: Path) -> None:
    out = _run_js(tmp_path, pair, """
        const api = boot({ script, bundle, view: 'overview' });
        api.click(api.all(api.get('view-overview'), 'button').find((b) => b.className.includes('ax-fix-row')));
        const view = api.get('view-findings');
        const opened = !!api.button(view, 'Back to');
        const other = api.get('ax-run').value === '0' ? '1' : '0';
        api.change(api.get('ax-run'), other);
        return { opened, after: !!api.button(view, 'Back to') };
    """)
    assert out == {"opened": True, "after": False}


@needs_node
def test_severity_counts_say_whether_they_are_the_run_or_the_matches(single: dict[str, Any], tmp_path: Path) -> None:
    big = _inflate(single, 300)
    out = _run_js(tmp_path, big, """
        const a = boot({ bundle, script, view: 'findings' });
        const root = a.get('view-findings');
        const counts = () => Object.fromEntries(root.querySelectorAll('.sevchip').map((c) => [c.attributes.class.match(/sev-(\\w+)/)[1], Number(a.text(c.querySelector('.cnt')))]));
        const whole = counts();
        a.input(root.querySelectorAll('input')[0], 'Synthetic finding 00');
        a.runTimers();
        return { whole, scoped: counts() };
    """)

    findings = big["runs"][0]["findings"]
    counts = Counter(row["severity"] for row in findings)
    shown = {severity for severity in SEVERITIES if counts[severity] or severity not in {"info", "unknown"}}
    matched = Counter(row["severity"] for row in findings if row["title"].startswith("Synthetic finding 00"))
    assert out["whole"] == {severity: counts[severity] for severity in shown}
    assert out["scoped"] == {severity: matched[severity] for severity in shown}


# Keys and widths for the details beside the list.
_PANE = """
    const root = a.get('view-findings');
    const pane = () => root.querySelector('.ax-detail');
    const title = () => pane().hidden ? null : a.text(pane().querySelector('.ax-pane-title'));
    const rows = () => root.querySelectorAll('.ax-card-btn');
    const open = () => rows().filter((b) => b.attributes['aria-expanded'] === 'true').length;
    const press = (el, key) => { let up = el, stopped = false; while (up) { (up.listeners.keydown || []).forEach((f) => f({ key, target: el, preventDefault() { stopped = true; } })); up = up.parentNode; } return stopped; };
"""


def test_the_run_checks_are_in_a_named_region() -> None:
    page = _asset("explorer.html")
    _, start, rest = page.partition('<section class="ax-status" aria-label="Run status">')
    checks, end, _ = rest.partition("</section>")
    assert start and end and 'id="ax-banners"' in checks and 'id="ax-guarantees"' in checks


@needs_node
def test_finding_subheadings_follow_the_title_in_each_layout(single: dict[str, Any], tmp_path: Path) -> None:
    out = _run_js(tmp_path, single, """
        let width = 1440;
        const a = boot({ bundle, script, view: 'findings', widths: () => width });
        """ + _PANE + """
        a.click(rows()[0]);
        const levels = (el) => Array.from(new Set(el.querySelectorAll('.ax-h4').map(n => n.tagName)));
        const wide = [pane().tagName, pane().attributes['aria-label'], pane().querySelector('.ax-pane-title').tagName, levels(pane())];
        width = 375; a.fireResize();
        const card = root.querySelector('.ax-card-panel').parentNode;
        return { wide, inline: [card.querySelector('h3').tagName, levels(card)] };
    """)
    assert out["wide"] == ["section", "Finding details", "h2", ["h3"]]
    assert out["inline"] == ["h3", ["h4"]]


@needs_node
def test_a_finding_opens_beside_the_list_and_the_keys_move_through_it(single: dict[str, Any], tmp_path: Path) -> None:
    big = _inflate(single, 100)
    out = _run_js(tmp_path, big, """
        const a = boot({ bundle, script, view: 'findings' });
        """ + _PANE + """
        const rec = { start: title(), built: a.state.created.article };
        a.click(rows()[0]);
        rec.first = title(); rec.open = open(); rec.rebuilt = a.state.created.article - rec.built; rec.under = root.querySelectorAll('.ax-card-panel').length;
        rec.controls = rows()[0].attributes['aria-controls'] === pane().attributes.id;
        rec.stopped = press(rows()[0], 'ArrowDown'); rec.second = title(); rec.focus = a.state.focused === rows()[1];
        const tool = (label) => pane().querySelectorAll('button').find((b) => b.attributes['aria-label'] === label);
        a.click(tool('Next finding')); rec.third = title();
        a.click(tool('Previous finding')); a.click(tool('Previous finding')); rec.back = title(); rec.prevDisabled = tool('Previous finding').disabled;
        press(pane(), 'Escape'); rec.closed = title(); rec.openAfter = open(); rec.focusBack = a.state.focused === rows()[0];
        rec.edge = press(rows()[0], 'ArrowUp');
        a.click(rows()[3]); a.click(tool('Close details')); rec.closedByButton = title();
        return rec;
    """)

    titles = [row["title"] for row in big["runs"][0]["findings"]]
    assert out["start"] is None and out["first"] == titles[0] and out["open"] == 1 and out["under"] == 0
    assert out["rebuilt"] == 1, "one row is redrawn, the list is not rebuilt"
    assert out["controls"] and out["stopped"] and out["focus"], "the row names the region it opens, and the page does not scroll as well"
    assert [out["second"], out["third"], out["back"]] == [titles[1], titles[2], titles[0]] and out["prevDisabled"] is True
    assert out["closed"] is None and out["openAfter"] == 0 and out["focusBack"] is True, "Escape gives the keyboard back to the row"
    assert out["edge"] is False and out["closedByButton"] is None


@needs_node
def test_the_details_never_show_a_finding_that_the_list_does_not(single: dict[str, Any], tmp_path: Path) -> None:
    out = _run_js(tmp_path, _inflate(single, 100), """
        const a = boot({ bundle, script, view: 'findings' });
        """ + _PANE + """
        a.click(rows()[0]);
        const rec = { before: title() };
        a.click(root.querySelectorAll('.sevchip')[0]);
        a.input(root.querySelectorAll('input')[0], 'no such finding');
        a.runTimers();
        rec.after = title(); rec.empty = a.text(root).includes('No findings match these filters');
        const chips = root.querySelectorAll('.sevchip');
        rec.pressedEnabled = chips[0].attributes['aria-pressed'] === 'true' && !chips[0].disabled;
        rec.othersDisabled = chips.slice(1).every((c) => c.disabled);
        a.click(a.button(root, 'Clear filters'));
        rec.stays = title();
        return rec;
    """)

    assert out["before"] and out["after"] is None and out["empty"] is True and out["stays"] is None
    assert out["pressedEnabled"] is True and out["othersDisabled"] is True, "a pressed chip stays usable, the others have nothing to add"


@needs_node
def test_a_narrow_screen_and_paper_open_a_finding_under_its_row(single: dict[str, Any], tmp_path: Path) -> None:
    out = _run_js(tmp_path, _inflate(single, 30), """
        let width = 1200;
        const a = boot({ bundle, script, view: 'findings', widths: () => width });
        """ + _PANE + """
        const at = () => [title() !== null, root.querySelectorAll('.ax-card-panel').length];
        a.click(rows()[0]);
        const rec = { wide: at() };
        width = 768; a.fireResize(); rec.tablet = at();
        rec.columnHeadings = !a.get('ax-root').classList.contains('ax-narrow');
        width = 500; a.fireResize(); rec.narrow = at();
        width = 1200; a.fireResize(); rec.again = at();
        width = 500; a.fireResize();
        const narrow = () => a.get('ax-root').classList.contains('ax-narrow');
        rec.before = narrow();
        a.win.listeners.beforeprint.forEach((f) => f());
        rec.paper = root.querySelectorAll('.ax-card-panel').length; rec.pane = pane().hidden; rec.narrowPaper = narrow();
        a.win.listeners.afterprint.forEach((f) => f());
        rec.after = [narrow()].concat(at());
        return rec;
    """)

    detailed = sum(1 for row in _inflate(single, 30)["runs"][0]["findings"] if row["severity"] in ("critical", "high"))
    assert out["wide"] == [True, 0] and out["narrow"] == [False, 1] and out["again"] == [True, 0]
    assert out["tablet"] == [False, 1] and out["columnHeadings"], "keep the list full width and sortable on tablets"
    assert out["paper"] == detailed and out["pane"] is True
    # The width of the window says nothing about the paper: the narrow rules would hide the reference of every finding.
    assert (out["before"], out["narrowPaper"]) == (True, False)
    assert out["after"] == [True, False, 1], "the screen comes back as it was"


@needs_node
def test_column_headings_sort_the_list_and_print_keeps_the_order_of_the_run(single: dict[str, Any], tmp_path: Path) -> None:
    bundle = copy.deepcopy(single)
    findings = bundle["runs"][0]["findings"]
    findings[5]["proof"], findings[6]["object"] = "missing", ""
    out = _run_js(tmp_path, bundle, """
        const a = boot({ bundle, script, view: 'findings' });
        const root = a.get('view-findings');
        const col = (c) => root.querySelectorAll('.ax-card-btn').map((b) => a.text(b.querySelector(c)));
        const by = (label) => root.querySelectorAll('.ax-sort').find((b) => a.text(b).startsWith(label));
        const all = () => { let more; while ((more = a.button(root, 'Show '))) a.click(more); };
        const rec = { refs: col('.c-ref') };
        a.click(by('Object')); all(); rec.objects = col('.c-obj'); rec.said = a.text(by('Object')); rec.live = a.text(root.querySelector('[role="status"]'));
        a.click(by('Object')); all(); rec.reversed = col('.c-obj');
        a.click(by('Proof')); rec.weakest = col('.c-ref')[0];
        a.click(a.get('ax-print')); rec.paper = col('.c-ref');
        return rec;
    """)

    filled = sorted(str(row["object"]).lower() for row in findings if row["object"])
    empty = len(findings) - len(filled)
    assert out["refs"] == [row["n"] for row in findings[:20]], "severity first, as the run lists them"
    assert [text.lower() for text in out["objects"]] == filled + [""] * empty
    assert [text.lower() for text in out["reversed"]] == filled[::-1] + [""] * empty, "a finding without a value stays last"
    assert "sorted" in out["said"] and f"of {len(findings)} findings" in out["live"]
    assert out["weakest"] == findings[5]["n"], "the first press on Proof brings the weakest proof to the top"
    assert out["paper"] == [row["n"] for row in findings]


@needs_node
def test_omitted_objects_and_references_keep_their_source_directions(single: dict[str, Any], tmp_path: Path) -> None:
    big = _inflate(single, 20)
    for row in big["runs"][0]["findings"][:1]:
        row["affected_objects"] = [f"o-{i}" for i in range(65)]
        row["evidence_refs"] = [{"artifact_path": "synthetic/evidence.json", "record_key": f"key-{i:04d}", "collector": "synthetic"} for i in range(5)]
    out = _run_js(tmp_path, big, """
        const a = boot({ bundle, script, view: 'findings' });
        const root = a.get('view-findings');
        a.click(root.querySelectorAll('.ax-card-btn')[0]);
        return a.text(root);
    """)

    assert "+ 5 more in findings.json" in out and "2 more evidence references in findings.json." in out


@needs_node
@pytest.mark.parametrize(("clipboard", "exec_result", "shown"), [("ok", False, "Copied"), ("reject", True, "Copied"), ("reject", False, "Not copied"), ("none", "throw", "Not copied")])
def test_copied_is_shown_only_after_a_confirmed_copy(single: dict[str, Any], tmp_path: Path, clipboard: str, exec_result: Any, shown: str) -> None:
    big = _inflate(single, 20)
    key = big["runs"][0]["findings"][0]["evidence_refs"][0]["record_key"]
    out = _run_js(tmp_path, big, f"""
        const a = boot({{ bundle, script, view: 'findings', clipboard: {json.dumps(clipboard)}, exec: {json.dumps(exec_result)} }});
        const root = a.get('view-findings');
        a.click(root.querySelectorAll('.ax-card-btn')[0]);
        const copy = root.querySelector('.ax-copy');
        a.click(copy);
        for (let i = 0; i < 5; i++) await Promise.resolve();
        const manual = root.querySelector('.ax-ev-manual');
        return {{ label: a.text(copy), manual: manual ? {{ readonly: 'readonly' in manual.attributes, value: manual.value, selected: !!manual.selected }} : null }};
    """)

    assert out["label"] == shown
    if shown == "Not copied":
        assert out["manual"]["readonly"] and out["manual"]["selected"] and f'"record_key": "{key}"' in out["manual"]["value"]
    else:
        assert out["manual"] is None


@needs_node
def test_changing_a_hop_leaves_the_diagram_and_other_content_in_place(single: dict[str, Any], tmp_path: Path) -> None:
    bundle = copy.deepcopy(single)
    bundle["runs"][0]["attack_paths"] = [_route(3)]
    bundle["runs"][0]["route_evaluation"] = {"state": "routes"}
    out = _run_js(tmp_path, bundle, """
        const a = boot({ bundle, script, view: 'paths' });
        const root = a.get('view-paths');
        const flow = root.querySelector('.ax-flow'), brk = root.querySelector('.ax-breakit');
        const built = Object.assign({}, a.state.created);
        const chips = root.querySelectorAll('.ax-tech');
        a.click(chips[0]);
        return { sameFlow: root.querySelector('.ax-flow') === flow, sameBreak: root.querySelector('.ax-breakit') === brk,
                 sameChips: root.querySelectorAll('.ax-tech')[0] === chips[0], flowsBuilt: a.state.created.ol - built.ol,
                 pressed: root.querySelectorAll('.ax-tech').map((c) => c.attributes['aria-pressed']), text: a.text(root).includes('Hop 1 of 3') };
    """)

    assert out["sameFlow"] and out["sameBreak"] and out["sameChips"] and out["flowsBuilt"] == 0
    assert out["pressed"] == ["true", "false", "false"] and out["text"] is True


@needs_node
def test_expanding_one_framework_leaves_the_others_alone(single: dict[str, Any], tmp_path: Path) -> None:
    out = _run_js(tmp_path, single, """
        const a = boot({ bundle, script, view: 'baselines' });
        const root = a.get('view-baselines');
        const cards = () => root.children.filter((c) => c.tagName === 'section');
        const before = cards();
        const toggle = a.all(before[0], 'button').filter((b) => /^View/.test(a.text(b)))[0];
        a.click(toggle);
        const after = cards();
        return { count: [before.length, after.length], first: before[0] === after[0], rest: before.slice(1).every((c, i) => c === after[i + 1]),
                 open: a.text(after[0]).includes('Control'), hide: !!a.all(after[0], 'button').filter((b) => /Hide controls/.test(a.text(b)))[0] };
    """)

    assert out["count"][0] == out["count"][1] and out["first"] is False and out["rest"] is True and out["hide"] is True


@needs_node
def test_resize_events_are_measured_once_per_frame(single: dict[str, Any], tmp_path: Path) -> None:
    out = _run_js(tmp_path, single, """
        let reads = 0;
        const a = boot({ bundle, script, view: 'access', frames: true, widths: (el) => { if (el.attributes.id === 'ax-root') reads++; return 1200; } });
        a.runFrames();
        const base = reads;
        for (let i = 0; i < 6; i++) a.fireResize();
        const queued = a.state.frames.length;
        a.runFrames();
        return { queued, reads: reads - base };
    """)

    assert out == {"queued": 1, "reads": 1}


# --------------------------------------------------------------------------------------------------- #223 usable interior


_WIDTHS = """
    const pick = (W) => (el) => (el.attributes['data-wide-need'] || /ax-flow-wrap/.test(el.attributes.class || '')) ? W : 1200;
"""


@needs_node
@pytest.mark.parametrize("panel", [362, 500, 900, 1150])
def test_tables_show_their_heading_row_only_where_the_rows_fit(single: dict[str, Any], tmp_path: Path, panel: int) -> None:
    out = _run_js(tmp_path, single, _WIDTHS + f"""
        const a = boot({{ bundle, script, view: 'access', widths: pick({panel}) }});
        const t = a.get('view-access').querySelector('.ax-table');
        const cells = t.querySelectorAll('li').flatMap((li) => li.children.filter((c) => c.tagName === 'span'));
        return {{ need: Number(t.attributes['data-wide-need']), wide: t.classList.contains('wide'),
                 labelled: cells.length > 0 && cells.every((c) => !!c.attributes['data-label']),
                 heads: t.querySelector('.ax-thead').children.map((c) => a.text(c)), labels: [...new Set(cells.map((c) => c.attributes['data-label']))] }};
    """)

    assert out["need"] == 170 + 200 + 280 + 240 + 3 * 14 + 2 * 14 + 2, "the row bases, three gaps, both paddings and the border"
    assert out["wide"] is (panel >= out["need"])
    assert out["labelled"] is True, "when the heading row is not shown every value carries its own label"
    assert out["heads"] == ["Collector", "Status", "Read permissions", "What it reads"] == out["labels"]


@needs_node
def test_secure_score_and_framework_tables_share_columns_between_heading_and_rows(single: dict[str, Any], tmp_path: Path) -> None:
    out = _run_js(tmp_path, single, _WIDTHS + """
        const a = boot({ bundle, script, view: 'baselines', widths: pick(700) });
        const root = a.get('view-baselines');
        a.click(a.all(root, 'button').filter((b) => /^View/.test(a.text(b)))[0]);
        const tables = root.querySelectorAll('.ax-table');
        return tables.map((t) => ({ need: Number(t.attributes['data-wide-need']), heads: t.querySelector('.ax-thead') ? t.querySelector('.ax-thead').children.length : 0,
                 labels: [...new Set(t.querySelectorAll('li').flatMap((li) => li.children.map((c) => c.attributes['data-label'] || '')))] }));
    """)

    assert out, "a framework table is open"
    for table in out:
        assert table["heads"] == len([label for label in table["labels"] if label]) == 4
        assert table["need"] >= 800, "includes the 42px of gaps and the horizontal padding"


@needs_node
@pytest.mark.parametrize(("panel", "vertical"), [(300, True), (821, True), (822, False), (1150, False)])
def test_a_two_hop_diagram_allows_for_its_nodes_edges_and_padding(single: dict[str, Any], tmp_path: Path, panel: int, vertical: bool) -> None:
    bundle = copy.deepcopy(single)
    bundle["runs"][0]["attack_paths"] = [_route(2)]
    bundle["runs"][0]["route_evaluation"] = {"state": "routes"}
    out = _run_js(tmp_path, bundle, _WIDTHS + f"""
        const a = boot({{ bundle, script, view: 'paths', widths: pick({panel}) }});
        const f = a.get('view-paths').querySelector('.ax-flow');
        return {{ need: Number(f.attributes['data-need']), vertical: f.classList.contains('vertical') }};
    """)

    assert out["need"] == 3 * 170 + 2 * 150 + 12
    assert out["vertical"] is vertical


@needs_node
def test_diagram_orientation_follows_a_resize(single: dict[str, Any], tmp_path: Path) -> None:
    bundle = copy.deepcopy(single)
    bundle["runs"][0]["attack_paths"] = [_route(2)]
    bundle["runs"][0]["route_evaluation"] = {"state": "routes"}
    out = _run_js(tmp_path, bundle, """
        let panel = 1150;
        const a = boot({ bundle, script, view: 'paths', widths: (el) => (/ax-flow-wrap/.test(el.attributes.class || '') ? panel : 1200) });
        const f = a.get('view-paths').querySelector('.ax-flow');
        const seen = [f.classList.contains('vertical')];
        panel = 600; a.fireResize(); seen.push(f.classList.contains('vertical'));
        panel = 1000; a.fireResize(); seen.push(f.classList.contains('vertical'));
        return seen;
    """)

    assert out == [False, True, False]


@needs_node
@pytest.mark.parametrize(("panel", "wide"), [(362, False), (500, False), (900, True), (1150, True)])
def test_compare_movements_stay_labelled_when_the_table_stacks(pair: dict[str, Any], tmp_path: Path, panel: int, wide: bool) -> None:
    out = _run_js(tmp_path, pair, _WIDTHS + f"""
        const a = boot({{ bundle, script, view: 'compare', widths: pick({panel}) }});
        const t = a.get('view-compare').querySelector('.ax-cmp-table');
        const rows = t.querySelectorAll('.ax-cmp-row').filter((r) => !/head/.test(r.attributes.class));
        return {{ wide: t.classList.contains('wide'), need: Number(t.attributes['data-wide-need']), n: Number(/--cmp-n:(\\d+)/.exec(t.style.cssText)[1]),
                 heads: t.querySelector('.head').children.map((c) => a.text(c)).slice(1, -1),
                 perRow: rows.map((r) => r.children.map((c) => c.attributes['data-label'] || '').filter(Boolean)), values: rows.map((r) => r.children.map((c) => a.text(c))) }};
    """)

    assert out["wide"] is wide
    assert out["need"] <= 900, "the eight-movement table fits a 900px panel"
    assert out["perRow"] and all(labels == out["heads"] and len(labels) == out["n"] for labels in out["perRow"]), "every movement has its label"
    assert all(len(row) == out["n"] + 2 for row in out["values"]), "every value is present in every row"


def test_long_finding_titles_record_keys_and_comparison_reasons_wrap_inside_their_columns() -> None:
    rules = _rules()
    for selector in (".ax-card-title", ".ax-path-sum", ".ax-breakit", "#view-compare li"):
        assert "overflow-wrap: anywhere" in rules[selector], selector


def test_the_stylesheet_hides_labels_beside_a_heading_row_and_stacks_compare_rows() -> None:
    rules = _rules()

    assert rules[".ax-table.wide .ax-thead"] == "display: flex;"
    assert "content: attr(data-label)" in rules[".ax-table [data-label]::before"]
    assert rules[".ax-table.wide [data-label]::before"] == "display: none;"
    assert "repeat(auto-fill, minmax(112px, 1fr))" in rules[".ax-cmp-table:not(.wide) .ax-cmp-row"]
    assert rules[".ax-cmp-table:not(.wide) .ax-cmp-row > :first-child"] == "grid-column: 1 / -1;"
    assert "repeat(var(--cmp-n, 4), minmax(0, 1fr))" in rules[".ax-cmp-table.wide .ax-cmp-row"]
    assert ".ax-table-wide .ax-thead" not in rules and ".ax-narrow .ax-cmp-row" not in rules, "the global 900px switch is gone"
    assert "overflow-wrap: anywhere" in rules[".ax-perm"] and "overflow-wrap: anywhere" in rules[".ax-tile .val .v"]


@needs_node
def test_a_single_run_shows_compact_metadata_and_several_runs_keep_the_selector(single: dict[str, Any], pair: dict[str, Any], tmp_path: Path) -> None:
    one = _run_js(tmp_path, single, """
        const a = boot({ bundle, script, view: 'overview' });
        return { label: a.get('ax-run-label').hidden, one: a.get('ax-run-one').hidden, text: a.text(a.get('ax-run-one')), select: a.get('ax-run').disabled };
    """)
    many = _run_js(tmp_path, pair, """
        const a = boot({ bundle, script, view: 'overview' });
        return { label: a.get('ax-run-label').hidden, one: a.get('ax-run-one').hidden, options: a.get('ax-run').children.map((o) => a.text(o)), select: a.get('ax-run').disabled };
    """)

    assert one["label"] is True and one["one"] is False and one["select"] is True
    assert one["text"].startswith("Run ") and "created" in one["text"]
    assert many["label"] is False and many["one"] is True and many["select"] is False
    assert len(many["options"]) == 2 and len(set(many["options"])) == 2 and all("created" in text for text in many["options"])


# ------------------------------------------------------------------------------------------------------ #222 print layout


def test_print_keeps_fill_only_marks_and_never_prints_a_colour_in_transition() -> None:
    rule = next(line for line in _print_css().splitlines() if "; print-color-adjust: exact" in line)
    for mark in (".ax-area-row .bar", ".ax-sw", ".ax-meter-bar span", ".ax-scale-bands .mark", ".ax-pair .a", ".ax-ss-bar span", ".ax-signals span", ".bars i"):
        assert mark in rule, mark
    assert "#ax-root, #ax-root * { transition: none !important; }" in _print_css()
    assert _rules()["#ax-root.ax-printing, #ax-root.ax-printing *"] == "transition: none !important;"


@needs_node
def test_transitions_are_off_before_the_print_theme_is_applied(single: dict[str, Any], tmp_path: Path) -> None:
    out = _run_js(tmp_path, single, """
        const api = boot({ script, bundle });
        const root = api.get('ax-root'), html = global.document.documentElement, seen = [];
        const set = html.setAttribute.bind(html);
        html.setAttribute = (k, v) => { if (k === 'data-theme') seen.push([v, root.classList.contains('ax-printing')]); set(k, v); };
        api.click(api.get('ax-theme'));
        api.win.listeners.beforeprint.forEach((f) => f());
        api.win.listeners.afterprint.forEach((f) => f());
        return { seen, after: root.classList.contains('ax-printing') };
    """)
    assert out == {"seen": [["dark", False], ["light", True], ["dark", True]], "after": False}


def test_print_sections_flow_without_forced_starts_or_oversized_gaps() -> None:
    html, css = _asset("explorer.html"), _print_css()

    assert "data-print-break" not in html and "break-before" not in _asset("explorer.css")
    assert re.search(r"\.ax-main \{ padding: 12px 0 0; gap: var\(--s6\); \}", css), "the 56px screen gap and 64px bottom padding do not apply on paper"
    assert "min-height: 0" in css, "the viewport-height root does not add a page"
    assert "[data-noprint] { display: none !important; }" in css
    assert "--bg" in css and "var(--text)" in css, "light print palette"
    assert "break-after: avoid" in css and "break-inside: avoid" in css


def test_long_content_may_split_between_rows_but_not_inside_one() -> None:
    js = _asset("explorer.js")
    css = _print_css()

    # whole evidence blocks, finding cards, frameworks and routes no longer ask to stay in one piece
    assert js.count("'data-avoid-break'") == 2, "only the small detection and sequence cards keep the request"
    avoid = css[css.index("[data-avoid-break]"):css.index("{", css.index("[data-avoid-break]"))]
    for row in (".ax-ev-row", ".ax-ctrl", ".ax-ss-row", ".ax-coll", ".ax-list-row", ".ax-card-btn", ".ax-cmp-row", ".ax-flow"):
        assert row in avoid
    for article in (".ax-card ", ".ax-ev ", "section"):
        assert article not in avoid.replace(".ax-card-btn", "")


def test_long_tables_and_records_repeat_their_labels_on_paper() -> None:
    css = _print_css()

    assert ".ax-table:not(.ax-cmp-table) > .ax-thead { display: table-header-group;" in css
    assert ".ax-table:not(.ax-cmp-table) > ul > li { display: table-row; }" in css
    assert 'span[data-fw]::after { content: " · " attr(data-fw);' in css, "a continued framework names itself in its repeated heading"
    assert ".ax-ev-ctx { display: table-header-group; }" in css and "content: attr(data-ctx)" in css and "content: attr(data-ctx2)" in css
    assert ".ax-ev-row { display: table-row;" in css
    assert "overflow-wrap: anywhere" in css and ".ax-flow { overflow: visible; }" in css


@needs_node
def test_a_record_carries_its_identifying_context_for_a_continued_page(single: dict[str, Any], tmp_path: Path) -> None:
    big = _inflate(single, 20)
    key = big["runs"][0]["findings"][0]["evidence_refs"][0]["record_key"]
    out = _run_js(tmp_path, big, """
        const a = boot({ bundle, script, view: 'findings' });
        const root = a.get('view-findings');
        a.click(root.querySelectorAll('.ax-card-btn')[0]);
        const ctx = root.querySelector('.ax-ev-ctx');
        return { ctx: ctx.attributes['data-ctx'], ctx2: ctx.attributes['data-ctx2'], hidden: ctx.attributes['aria-hidden'], text: a.text(ctx) };
    """)

    assert out["ctx"] == f"Continued · {key}" and out["ctx2"] == "synthetic/evidence.json" and out["hidden"] == "true"
    assert out["text"] == "", "drawn by the print stylesheet only, so the page text carries no duplicate"


@needs_node
def test_a_single_run_print_has_no_comparison_page_and_keeps_every_finding(single: dict[str, Any], tmp_path: Path) -> None:
    bundle = _inflate(single, 45)
    out = _run_js(tmp_path, bundle, """
        const a = boot({ bundle, script, view: 'findings' });
        a.click(a.get('ax-print'));
        const sections = ['overview', 'findings', 'paths', 'detection', 'baselines', 'access', 'compare'].map((v) => [v, a.get('view-' + v).hidden, a.text(a.get('view-' + v))]);
        const root = a.get('view-findings');
        const expanded = root.querySelectorAll('.ax-card').filter((card) => card.querySelector('.ax-card-btn').getAttribute('aria-expanded') === 'true');
        const evidence = root.querySelectorAll('.ax-ev-table').map((table) => table.getAttribute('aria-label'));
        return { sections, cards: a.cards(), expanded: expanded.map((card) => card.getAttribute('data-fid')), evidence };
    """)

    compare = next(row for row in out["sections"] if row[0] == "compare")
    assert compare[1] is True and compare[2] == "", "no page for instructions about adding a second run"
    assert not any(hidden for name, hidden, _ in out["sections"] if name in ("overview", "findings"))
    assert all(text for _, hidden, text in out["sections"] if not hidden), "no visible section is empty"
    assert out["cards"] == 45, "print lists every finding, not the first twenty"
    expanded = [row for row in bundle["runs"][0]["findings"] if row["severity"] in {"critical", "high"}]
    assert expanded and out["expanded"] == [row["id"] for row in expanded]
    assert out["evidence"] == [f"Evidence record {row['evidence_refs'][0]['record_key']}" for row in expanded]


@needs_node
def test_two_run_print_keeps_the_comparison(pair: dict[str, Any], tmp_path: Path) -> None:
    out = _run_js(tmp_path, pair, """
        const a = boot({ bundle, script, view: 'compare' });
        a.click(a.get('ax-print'));
        return { hidden: a.get('view-compare').hidden, text: a.text(a.get('view-compare')) };
    """)

    assert out["hidden"] is False and "Comparison of two runs" in out["text"]


@needs_node
def test_printed_route_diagrams_stack_and_print_tables_are_not_measured_for_the_screen(single: dict[str, Any], tmp_path: Path) -> None:
    bundle = copy.deepcopy(single)
    bundle["runs"][0]["attack_paths"] = [_route(2)]
    bundle["runs"][0]["route_evaluation"] = {"state": "routes"}
    out = _run_js(tmp_path, bundle, """
        const a = boot({ bundle, script, view: 'paths' });
        a.click(a.get('ax-print'));
        return { vertical: a.get('view-paths').querySelector('.ax-flow').classList.contains('vertical'), wide: a.get('view-access').querySelectorAll('.ax-table').some((t) => t.classList.contains('wide')) };
    """)

    assert out == {"vertical": True, "wide": False}


# ----------------------------------------------------------------------------------------- #224 preparation and opening


def _old_evidence_records(run_dir: Path, refs: list[tuple[str, str]]) -> dict[str, dict[str, Any]]:
    """The implementation before the ordered-set change, kept here as the reference for what must not change."""
    from auditex import explorer as ex

    wanted: dict[str, list[str]] = {}
    for artifact, key in refs:
        keys = wanted.setdefault(artifact, [])
        if key not in keys:
            keys.append(key)
    records: dict[str, dict[str, Any]] = {}
    for artifact, keys in wanted.items():
        index = {row.get("key"): row for row in ex._records(ex._read_json(run_dir / Path(artifact), {}))}
        for key in keys:
            if key in index and len(records) < ex._EVIDENCE_LIMIT:
                records[f"{artifact}#{key}"] = index[key]
    return records


def _write_artifacts(run: Path, artifacts: int, per: int) -> None:
    (run / "raw").mkdir(parents=True)
    for a in range(artifacts):
        rows = [{"key": f"k{a}-{i}", "n": i} for i in range(per)] + [{"key": f"k{a}-0", "n": "later duplicate"}]
        (run / "raw" / f"a{a}.json").write_text(json.dumps({"records": rows}), encoding="utf-8")


def test_evidence_selection_is_the_same_ordered_first_500_with_the_later_duplicate_winning(tmp_path: Path) -> None:
    from auditex import explorer as ex

    run = tmp_path / "run"
    _write_artifacts(run, 4, 300)
    refs = [(f"raw/a{a}.json", f"k{a}-{i}") for a in range(4) for i in range(0, 300, 2)] * 2 + [("raw/missing.json", "k"), ("raw/a0.json", "absent")]

    new = ex._evidence_records(run, refs)

    assert new == _old_evidence_records(run, refs)
    assert list(new) == list(_old_evidence_records(run, refs)), "the selection order is the order references were first seen"
    assert len(new) == ex._EVIDENCE_LIMIT == 500
    assert list(new)[:2] == ["raw/a0.json#k0-0", "raw/a0.json#k0-2"] and new["raw/a0.json#k0-0"]["n"] == "later duplicate"
    assert ex._evidence_records(run, refs) == new, "deterministic across calls"


def test_a_reference_past_the_cap_still_names_its_source_record(single: dict[str, Any], tmp_path: Path) -> None:
    bundle = _inflate(single, 20)
    run = bundle["runs"][0]
    first = run["findings"][0]["evidence_refs"][0]["record_key"]
    run["evidence"].pop(f"synthetic/evidence.json#{first}")
    if not shutil.which("node"):
        pytest.skip("Node is not installed")
    out = _run_js(tmp_path, bundle, """
        const a = boot({ bundle, script, view: 'findings' });
        const root = a.get('view-findings');
        a.click(root.querySelectorAll('.ax-card-btn')[0]);
        return a.text(root.querySelector('.ax-ev'));
    """)

    assert f"record key · {first}" in out and "synthetic/evidence.json" in out
    assert "Not embedded in this page. Open synthetic/evidence.json in the run folder." in out


def test_an_unsafe_artifact_past_the_cap_is_still_refused(tmp_path: Path) -> None:
    from auditex import explorer as ex
    from azure_tenant_audit.guarded_io import UnsafeRunFileError

    run = tmp_path / "run"
    _write_artifacts(run, 3, 300)
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps({"records": [{"key": "k"}]}), encoding="utf-8")
    (run / "raw" / "link.json").symlink_to(outside)
    refs = [(f"raw/a{a}.json", f"k{a}-{i}") for a in range(3) for i in range(300)] + [("raw/link.json", "k")]

    with pytest.raises(UnsafeRunFileError):
        ex._evidence_records(run, refs)
    with pytest.raises(UnsafeRunFileError):
        ex._evidence_records(run, [("../escape.json", "k")])


def test_search_text_and_framework_tags_are_built_on_first_use_only() -> None:
    js = _asset("explorer.js")

    assert len(re.findall(r"f\._hay = \[", js)) == 1 and js.count("f._tags = ") == 1 and "return (f._tags = tags)" in js
    assert re.search(r"function M\(\) \{.*?findings\.forEach\(function \(f\) \{\s*var fm = f\.framework_mappings", js, flags=re.S)
    assert "f._hay.indexOf" not in js, "the filter goes through hayOf"


@needs_node
def test_opening_overview_does_not_touch_the_runs_that_are_not_open(pair: dict[str, Any], tmp_path: Path) -> None:
    poisoned = copy.deepcopy(pair)
    poisoned["runs"][1]["findings"] = "not a list: any attempt to index this run throws"
    out = _run_js(tmp_path, poisoned, """
        const a = boot({ bundle, script, view: 'overview', run: 0 });
        return { overview: a.text(a.get('view-overview')).length > 0, findingsHidden: a.get('view-findings').hidden, children: a.get('view-findings').children.length,
                 loading: a.get('ax-loading').hidden };
    """)

    assert out["overview"] is True and out["findingsHidden"] is True and out["children"] == 0, "only the open view is built"
    assert out["loading"] is True, "the loading note goes once the first view is drawn"


@needs_node
def test_a_failed_start_says_what_happened_and_where_the_same_evidence_is(single: dict[str, Any], tmp_path: Path) -> None:
    out = _run_js(tmp_path, single, """
        const broken = boot({ bundle: '{"runs": [ not json with private-value-123', script, view: 'overview' });
        const main = broken.get('ax-main');
        const bad = broken.state.created.section ? broken.text(main) : '';
        const crash = boot({ bundle: JSON.stringify({ runs: [{ findings: [{ id: 'x', framework_mappings: 5 }], coverage: null, meta: null }] }), script, view: 'findings' });
        return { bad, crash: crash.text(crash.get('ax-main')), loading: broken.get('ax-loading').hidden };
    """)

    for text in (out["bad"], out["crash"]):
        assert "could not open the run data" in text and "findings/findings.json" in text and "reports/report-pack.json" in text
        assert "auditex report explorer" in text and "private-value-123" not in text, "the cause is the error's name, never run data"
    assert "Cause: SyntaxError" in out["bad"] and out["loading"] is True


def test_the_page_has_a_loading_note_that_scriptless_readers_do_not_see() -> None:
    html = _asset("explorer.html")

    assert 'id="ax-loading"' in html and "<noscript><style>#ax-loading{display:none}</style></noscript>" in html
    assert "https://" not in html and "http://" not in html


# ------------------------------------------------------------------------------------- #226 type, status and dead decoration


def test_explorer_sizes_come_from_the_shared_roles() -> None:
    css, js = _asset("explorer.css"), _asset("explorer.js")
    sizes = re.findall(r"font-size:\s?([^;'\"}]+)", css) + re.findall(r"font-size:\s?([^;'\"}]+)", js)

    assert sizes
    allowed = ("var(--fs-caption)", "var(--fs-body)", "var(--fs-metric)", "var(--fs-read)", "var(--fs-lead)", "clamp(", "inherit")
    assert [size for size in sizes if not size.startswith(allowed)] == [], "ordinary content uses caption, body and metric; reading size and lead figure are named"
    assert not re.search(r"font-size:\s?[0-9.]+px", css + js)
    root = _rules()[":root"]
    assert "--fs-read: 15px;" in root and "--fs-lead: 2rem;" in root
    assert "--fs-caption" not in root and "--fs-body" not in root, "the shared roles are not redefined here"
    assert ".ax-sub { font-size: var(--fs-body); color: var(--color-neutral-700); max-width: 70ch; }" in " ".join(_asset("explorer.css").split()), "the readable measure stays"


def test_confirmed_dead_decoration_is_gone_and_live_pieces_remain() -> None:
    css, js = _asset("explorer.css"), _asset("explorer.js")

    for dead in (".corner", "corners()", ".ax-sev.filled", " filled'", ".ax-plate.stacked", "S.tableWide", "S.compact", "tableWide:", "compact: false", "'rule'", ".ax-group-h .rule"):
        assert dead not in css and dead not in js, dead
    # live responsive classes, dynamic icons, the SVG namespace element, the sheet rule and the licence stay
    assert "ax-narrow" in js and ".ax-narrow .ax-plate > .cell + .cell" in css and "'ax-compact'" in js and ".ax-compact .ax-det-sig" in css
    icons = set(re.findall(r"^    '?([\w-]+)'?: \[\[", js, flags=re.M))
    used = set(re.findall(r"icon\('([\w-]+)'", js))
    node_icons = set(re.findall(r"NODE_ICON = \{([^}]*)\}", js)[0].replace("'", "").replace(" ", "").replace(",", ":").split(":")[1::2])
    assert (used | node_icons) <= icons and {"sun", "moon", "user", "guest", "key-round", "log-in", "app-window", "shield", "users"} <= icons
    assert "ax-svgns" in _asset("explorer.html") and "createElementNS(SVGNS" in js
    assert "ISC License" in js and "LICENSE-lucide.txt" in js and resources.files("auditex").joinpath("explorer_assets/LICENSE-lucide.txt").is_file()
    assert ".blueprint { position: relative; border: 0; border-top: var(--rule-w) solid var(--rule); }" in " ".join(css.split())
    assert ".btn, .input, .ax-chip, .ax-copy, .ax-icon-btn, .ax-print-btn, .ax-run-select, .ax-skip, .ax-nav-list button, .ax-tech { min-height: var(--hit); }" in " ".join(css.split())


@needs_node
def test_cards_no_longer_carry_hidden_corner_elements(single: dict[str, Any], tmp_path: Path) -> None:
    out = _run_js(tmp_path, single, """
        const a = boot({ bundle, script, view: 'baselines' });
        return { corners: a.get('view-baselines').querySelectorAll('.corner').length, frames: a.get('view-baselines').querySelectorAll('.blueprint').length };
    """)

    assert out["corners"] == 0 and out["frames"] > 0


def test_proof_words_are_toned_alike_in_the_report_and_the_explorer() -> None:
    from auditex.report_html import _status_word

    js = _asset("explorer.js")

    assert 'status-success">supported' in _status_word("supported")
    assert "supported: ['check', 'ok', 'Evidence']" in js, "the Explorer shows the same word as met/ok"
    assert 'status-warning">partial' in _status_word("partial") and "partial: ['half', 'warn'" in js
    assert 'status-neutral">low' in _status_word("low", severity=True), "reserved severity tones are unchanged"


def test_generated_tokens_stay_derived_from_their_source() -> None:
    from auditex import report_tokens

    tokens = json.loads(resources.files("auditex").joinpath("report_assets/magra-v1.json").read_text(encoding="utf-8"))

    assert report_tokens.derive_css(tokens) == resources.files("auditex").joinpath("report_assets/magra-v1.css").read_text(encoding="utf-8")


# ------------------------------------------------------------- operator view: short pages that still say what limits them


def _limited(bundle: dict[str, Any]) -> dict[str, Any]:
    """The demo run with every kind of notice, a refused call and one finding in each state of proof."""
    limited = copy.deepcopy(bundle)
    run = limited["runs"][0]
    run["banners"] = [
        {"kind": "integrity", "title": "Bundle changed since it was finalized", "text": "2 artifact(s) differ."},
        {"kind": "partial", "title": "Partial run", "text": "They are never counted as passed or failed."},
    ]
    run["data_handling"]["read_only"] = False
    for row, state in zip(run["findings"], ("supported", "partial", "unresolved", "missing"), strict=False):
        row["proof"] = state
    return limited


@needs_node
def test_the_status_line_keeps_the_words_that_limit_each_fact(single: dict[str, Any], tmp_path: Path) -> None:
    out = _run_js(tmp_path, single, """
        const a = boot({ bundle, script, view: 'overview' });
        const doubt = JSON.parse(bundle); doubt.runs[0].data_handling.read_only = false;
        const b = boot({ bundle: JSON.stringify(doubt), script, view: 'overview' });
        return { line: a.text(a.get('ax-guarantees')), doubt: b.text(b.get('ax-guarantees')) };
    """)

    # A declaration is not an observation, and verified collectors are not all collectors: neither may be shortened away.
    assert "No writes (declared)" in out["line"] and "No content read (declared)" in out["line"]
    assert "Collectors 24/24, 10 not selected" in out["line"]
    assert "Read-only not confirmed" in out["doubt"] and "No writes" not in out["doubt"]


@needs_node
def test_an_integrity_notice_is_never_folded_and_print_opens_every_fold(single: dict[str, Any], tmp_path: Path) -> None:
    out = _run_js(tmp_path, _limited(single), """
        const a = boot({ bundle, script, view: 'overview' });
        const notices = () => a.get('ax-banners').children.map((e) => [e.attributes['data-kind'], e.tagName, e.attributes.role || '', 'open' in e.attributes]);
        const views = ['overview', 'findings', 'paths', 'detection', 'baselines', 'access'];
        const folds = () => views.flatMap((v) => a.get('view-' + v).querySelectorAll('details').map((e) => 'open' in e.attributes));
        const screen = { notices: notices(), folds: folds() };
        a.click(a.get('ax-print'));
        return { screen, paper: { notices: notices(), folds: folds() } };
    """)

    assert out["screen"]["notices"] == [["integrity", "div", "alert", False], ["partial", "details", "", False]]
    assert out["screen"]["folds"] and not any(out["screen"]["folds"])
    assert out["paper"]["notices"][1] == ["partial", "details", "", True]
    assert len(out["paper"]["folds"]) > 10 and all(out["paper"]["folds"]), "nothing can be opened on paper"


@needs_node
def test_only_full_proof_is_a_bare_tick_and_every_other_state_is_a_word(single: dict[str, Any], tmp_path: Path) -> None:
    out = _run_js(tmp_path, _limited(single), """
        const a = boot({ bundle, script, view: 'findings' });
        const root = a.get('view-findings');
        const cells = () => root.querySelectorAll('.c-proof').slice(0, 4).map((c) => [a.text(c), c.querySelectorAll('.ax-sr').length]);
        const id = JSON.parse(bundle).runs[0].findings[0].id;
        const rec = { screen: cells(), closed: a.text(root).includes(id), wide: /ax-proof-wide/.test(root.attributes.class) };
        a.click(root.querySelectorAll('.ax-card-btn')[0]);
        rec.opened = a.text(root.querySelector('.ax-detail')).includes(id);
        a.click(a.get('ax-print'));
        rec.paper = cells(); rec.ids = JSON.parse(bundle).runs[0].findings.every((f) => a.text(root).includes(f.id));
        return rec;
    """)

    assert out["screen"] == [["Evidence", 1], ["Mixed proof", 0], ["Unresolved reference", 0], ["No proof recorded", 0]]
    assert out["paper"][0] == ["Evidence", 0], "on paper the word is printed"
    assert out["wide"] is True, "the longer words widen the column of every row, so the columns stay in line"
    assert (out["closed"], out["opened"], out["ids"]) == (False, True, True), "the ID is one press away and always on paper"


@needs_node
def test_the_overview_leads_with_the_conclusion_and_keeps_the_scope_with_the_evidence(single: dict[str, Any], tmp_path: Path) -> None:
    run = single["runs"][0]
    out = _run_js(tmp_path, single, """
        const a = boot({ bundle, script, view: 'overview' });
        const root = a.get('view-overview');
        return { lead: a.text(root.querySelector('.verdict')), action: a.text(root.querySelector('.ax-lead')), basis: a.text(root.querySelector('.ax-basis')) };
    """)

    scope = run["verdict"][len(out["lead"]):].strip()
    assert out["lead"] and run["verdict"].startswith(out["lead"]) and "collectors" not in out["lead"]
    assert scope.startswith("24 of 34 collectors were selected") and "directory_relationships" in scope
    assert scope in out["basis"], "the page script and the wording of _scope_line agree on where the scope starts"
    assert "before treating this as tenant-wide" in out["action"], "the limit on the conclusion stays beside it"


@needs_node
def test_a_severity_figure_opens_exactly_the_findings_it_counts(single: dict[str, Any], tmp_path: Path) -> None:
    bundle = copy.deepcopy(single)
    run = bundle["runs"][0]
    high = [row for row in run["findings"] if row["severity"] == "high"]
    high[0]["status"] = "accepted"
    run["accepted_count"], run["accepted_counts"], run["open_counts"] = 1, {"high": 1}, {**run["counts"], "high": len(high) - 1}
    out = _run_js(tmp_path, bundle, """
        const a = boot({ bundle, script, view: 'overview' });
        const fig = a.all(a.get('view-overview'), 'button').find((b) => /High$/.test(a.text(b)));
        const shown = Number(fig.querySelector('.v').textContent);
        a.click(fig);
        return { shown, live: a.text(a.get('view-findings').querySelector('[role="status"]')) };
    """)

    assert out["shown"] == len(high) - 1 and f"({len(high) - 1} match)" in out["live"]


@needs_node
def test_the_two_scores_say_which_way_they_run(single: dict[str, Any], tmp_path: Path) -> None:
    out = _run_js(tmp_path, single, """
        const text = (b) => { const a = boot({ bundle: JSON.stringify(b), script, view: 'overview' }); return a.text(a.get('view-overview').querySelector('.ax-figs')); };
        const without = JSON.parse(bundle); without.runs[0].baselines.secure = null;
        return { both: text(JSON.parse(bundle)), without: text(without) };
    """)

    # 97 of 100 is a very bad risk score, and would be a very good Secure Score.
    assert "Risk Critical , higher is worse" in out["both"] and "Secure Score, higher is better" in out["both"]
    assert "Secure Score" not in out["without"] and "higher is worse" in out["without"], "a score that was not read is left out, not shown as zero"


@needs_node
@pytest.mark.parametrize(("recorded", "reason"), [
    ({"refused_calls": 2}, "a call was refused"),
    ({"log_incomplete": True}, "the audit log could not be read in full"),
    ({}, "the run does not state that it was read-only"),
])
def test_an_unconfirmed_read_only_run_gives_the_recorded_reason(
    single: dict[str, Any], tmp_path: Path, recorded: dict[str, Any], reason: str,
) -> None:
    bundle = copy.deepcopy(single)
    bundle["runs"][0]["data_handling"].update({"read_only": False, "write_actions": False, "refused_calls": 0, "log_incomplete": False, **recorded})
    title = _run_js(tmp_path, bundle, """
        const a = boot({ bundle, script, view: 'overview' });
        return a.get('ax-guarantees').children[0].attributes.title;
    """)

    assert title == f"No write was recorded, but {reason}."
