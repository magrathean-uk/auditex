"""The sweep (plan D7, D9): generate a shard of tenants, judge each with our rules and with upstream, and keep counts.

For every tenant of a shard: build the model from ``(seed, index)``, render its views, run our assessor, run upstream in
batches (ScubaGear Rego through batched OPA for Microsoft 365, ScubaGoggles' own provider code and Rego for Google
Workspace), classify every (tenant, policy) judgement with ``compare.classify`` and, on a schedule, run lane B (our other
path on the same tenant). Agreeing judgements are only counted; every other non-agreement, lane B difference and
harness failure is a row. A crash anywhere (generator, renderer, our rules, upstream, lane B) is a ``harness`` row and
never stops the shard; a batch that upstream cannot take is halved until the tenant that breaks it stands alone.

Everything runs through a :class:`Backends`, so tests drive the whole machine with small fakes; :func:`real_backends`
wires the in-process assessors (``assess``), batched OPA and the ScubaGoggles driver.
"""
from __future__ import annotations

import contextlib
import copy
import dataclasses
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tempfile
import time
import traceback
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_SCRIPTS = Path(__file__).resolve().parents[1]
for _path in (_SCRIPTS, _SCRIPTS.parent / "src"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from synth_tenants.parity import model as pmodel  # noqa: E402
from synth_tenants.parity.model import TenantModel  # noqa: E402
from synth_tenants.parity.pools import Pools, load_pools  # noqa: E402
from synth_tenants.parity.shard import shard_range  # noqa: E402
from synth_tenants.spec import ParitySpec  # noqa: E402

from scuba_parity import compare, conditions  # noqa: E402
from scuba_parity.cisa_class import cisa_class  # noqa: E402
from scuba_parity.cluster import error_shape  # noqa: E402
from scuba_parity.cluster import signature as row_signature  # noqa: E402
from scuba_parity.summary import DOCUMENTED, NOT_EXPRESSIBLE, add_cell, new_aggregate  # noqa: E402

Verdicts = dict[str, dict[str, str]]
M365_PACKAGES = {"aad": "AADConfig", "exo": "EXOConfig", "sharepoint": "SharepointConfig", "teams": "TeamsConfig",
                 "securitysuite": "SecuritySuiteConfig", "powerplatform": "PowerPlatformConfig",
                 "powerbi": "PowerBIConfig"}
MISSING_LITERAL = "Error - Test results missing"
SHARD_FILES = ("rows.jsonl", "timings.json", "aggregate.json")
SKIPPED = ("agree", "neither_decided", "manual")  # counted, never a row
_QUOTED = re.compile(r"\"[^\"]*\"|'[^']*'")
_TAGS = re.compile(r"<[^>]*>")
_NUMBERS = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}|\d+")


# ---------------------------------------------------------------------------------------------------------------
# Types


@dataclass
class Views:
    """The renderings of one tenant: our offline sample, the ScubaGear export (Microsoft 365 only) and, for the
    Google Workspace replay, the domain to run it under."""

    sample: dict[str, Any] | None = None
    export: dict[str, Any] | None = None
    domain: str = "example.com"
    # Model sections the sample cannot hold the way the other view does (a shape no collector returns): lane B
    # differences on a policy citing one are classified not_expressible, never counted as differences.
    export_only: frozenset[str] = frozenset()


@dataclass(frozen=True)
class Theirs:
    """Upstream's answer for one policy: the reporter's Result literal, our class for it, the ReportDetails template
    hash and (for reproducers only) the details text."""

    result: str
    klass: str
    template: str
    details: str = ""


@dataclass(frozen=True)
class Failure:
    """A tenant upstream could not judge (a driver error, or the tenant that broke a batch)."""

    error: str


@dataclass
class Backends:
    provider: str
    policies: tuple[str, ...]
    render: Callable[[TenantModel], Views]
    ours: Callable[[TenantModel, Views], Verdicts]
    upstream: Callable[[list[Views]], list[dict[str, Theirs] | Failure]]
    other_path: Callable[[TenantModel, Views], Verdicts] | None = None
    cited: Callable[[str], list[str]] = lambda policy: []
    needs: str = "export"  # the view upstream reads: "export" (M365) or "sample" (GWS)
    context: Callable[[], contextlib.AbstractContextManager] = contextlib.nullcontext


def template_hash(details: str) -> str:
    """A hash of ReportDetails with the tenant's own text taken out (markup, quoted names, numbers, and everything
    after the first colon), so tenants that read the same way share one template."""
    text = _TAGS.sub("", details or "").split(": ", 1)[0]
    text = _NUMBERS.sub("#", _QUOTED.sub("S", text)).strip()
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def _failed_prerequisite(row: dict[str, Any], failed_calls: frozenset[str]) -> bool:
    """ScubaGoggles' reporter shows Error for a test whose API prerequisite upstream recorded as an unsuccessful call
    (SG:scubagoggles/reporter/reporter.py:355-379 and 580-597). Only the recorded failures are read here; the
    reporter's other clauses (a call never made, a missing policy section) are not applied by the sweep."""
    prerequisites = row.get("Prerequisites")
    return isinstance(prerequisites, list) and any(
        isinstance(item, str) and not item.startswith("policy/") and item in failed_calls for item in prerequisites)


def theirs_from_rows(rows: Iterable[dict[str, Any]], provider: str,
                     failed_calls: frozenset[str] = frozenset()) -> dict[str, Theirs]:
    """Upstream Rego rows to one :class:`Theirs` per policy: the reporters' Result mapped by ``cisa_class``; two rows of
    one policy that disagree are ``conflicting_rows``, as the parity tool reads a ScubaGoggles result."""
    tool = "scubagear" if provider == "m365" else "scubagoggles"
    found: dict[str, list[Theirs]] = {}
    for row in rows:
        try:
            literal = "Error" if _failed_prerequisite(row, failed_calls) else cisa_class(row, provider=tool)
        except (ValueError, KeyError, AttributeError, TypeError):
            literal = "Error"
        details = str(row.get("ReportDetails", ""))
        found.setdefault(str(row.get("PolicyId")), []).append(
            Theirs(literal, compare.CISA_RESULTS[literal], template_hash(details), details[:300]))
    out: dict[str, Theirs] = {}
    for policy, items in found.items():
        if len({item.klass for item in items}) > 1:
            out[policy] = Theirs("conflicting rows", "conflicting_rows", items[0].template, items[0].details)
        else:
            out[policy] = items[0]
    return out


def cell_of(row: dict[str, str]) -> str:
    return f"{row['verdict']}/{row['reason_code']}"


def _where(exc: BaseException) -> str:
    frames = traceback.extract_tb(exc.__traceback__)
    return f"{Path(frames[-1].filename).name}:{frames[-1].lineno}" if frames else ""


def error_text(exc: BaseException) -> str:
    return f"{type(exc).__name__}: {str(exc)[:160]} @ {_where(exc)}"


def bisect(call: Callable[[list[Any]], list[Any]], items: list[Any]) -> list[Any]:
    """``call(items)``, and when it raises, each half on its own, down to the one item that breaks it (a Failure)."""
    if not items:
        return []
    try:
        results = call(items)
        if len(results) != len(items):
            raise ValueError("upstream returned the wrong number of results")
        return results
    except Exception as exc:  # noqa: BLE001 - any batch fault is a harness finding on whichever tenant causes it
        if len(items) == 1:
            return [Failure(error_text(exc))]
    middle = len(items) // 2
    return bisect(call, items[:middle]) + bisect(call, items[middle:])


# ---------------------------------------------------------------------------------------------------------------
# One shard


def _row_base(model_or_ref: TenantModel, kind: str, provider: str) -> dict[str, Any]:
    return {"kind": kind, "provider": provider, "seed": model_or_ref.seed, "index": model_or_ref.index}


def _harness(provider: str, seed: int, index: int, stage: str, exc_or_text: BaseException | str) -> dict[str, Any]:
    text = error_text(exc_or_text) if isinstance(exc_or_text, BaseException) else str(exc_or_text)
    return {"kind": "harness", "provider": provider, "seed": seed, "index": index, "stage": stage, "error": text}


_UPSTREAM_ERROR = re.compile(r"OPA eval failed: .*?(\w+\.rego):(\d+): (\w+)")


def upstream_class(text: str) -> tuple[str, str] | None:
    """(error class, Rego file:line) when ``text`` is an OPA evaluation fault on this tenant's input, else None.
    An OPA failure that names no Rego line (a binary that does not start, a bad flag) judged nothing: it is None too.

    Upstream Rego can raise on inputs it never expected (two rows of one key, for instance the same-instant events of
    ScubaGoggles' GetLastEvent, Utils.rego:230); that is upstream's answer for the tenant, not a harness defect.
    """
    if "OPA eval failed" not in text:
        return None
    found = _UPSTREAM_ERROR.search(text)
    return (found.group(3), f"{found.group(1)}:{found.group(2)}") if found else None


def _bundle_row(provider: str, seed: int, index: int, issue: str) -> dict[str, Any]:
    code, _, where = issue.partition(" ")
    return {"kind": "bundle_invalid", "provider": provider, "seed": seed, "index": index, "stage": "offline_replay",
            "issue": code, "finding": where}


def _upstream_row(provider: str, seed: int, index: int, klass: str, rego: str) -> dict[str, Any]:
    return {"kind": "upstream_error", "provider": provider, "seed": seed, "index": index, "stage": "upstream",
            "class": klass, "rego": rego}


def _kind_of(ids: list[str], kinds: dict[str, str]) -> str:
    found = {kinds.get(i, compare.DEFAULT_KIND) for i in ids}
    for kind in (NOT_EXPRESSIBLE, "upstream_bug", "intended"):
        if kind in found:
            return kind
    return compare.DEFAULT_KIND


def judge(model: TenantModel, backends: Backends, ours: Verdicts, theirs: dict[str, Theirs],
          entries: list[dict[str, Any]], kinds: dict[str, str], aggregate: dict[str, Any],
          export: dict[str, Any] | None = None, *,
          by_policy: dict[str, list[dict[str, Any]]] | None = None) -> list[dict[str, Any]]:
    """Classify every policy of one tenant; counts go into ``aggregate`` and the rows to keep are returned. A
    divergence entry with a condition applies only when this tenant (its model or its ``export``) meets it. A sweep
    passes ``by_policy``, the index of ``entries`` (``compare.divergences_by_policy``), so no judgement scans them all."""
    rows = []

    def holds(condition: str, policy_id: str) -> bool:
        return conditions.holds(condition, policy_id, model.sections, export)

    for policy in backends.policies:
        mine = ours.get(policy) or {"verdict": "not_assessed", "reason_code": "no_answer"}
        their = theirs.get(policy) or Theirs(MISSING_LITERAL, "error", "-")
        cell = cell_of(mine)
        if their.klass == "manual":
            category, ids = "manual", []
        else:
            category, ids = compare.classify(policy, their.klass, mine["verdict"], mine["reason_code"],
                                             entries if by_policy is None else by_policy.get(policy, []), holds=holds)
        counted = category
        if category == DOCUMENTED:
            counted = f"{DOCUMENTED}:{_kind_of(ids, kinds)}"
        add_cell(aggregate, policy, cell, their.klass, counted)
        if category not in SKIPPED:
            rows.append({**_row_base(model, "judgement", backends.provider), "policy": policy, "category": category,
                         "divergences": ids, "divergence_kinds": {i: kinds.get(i, compare.DEFAULT_KIND) for i in ids},
                         "cell": cell, "ours": {"verdict": mine["verdict"], "reason": mine["reason_code"]},
                         "cited": backends.cited(policy),
                         "theirs": {"result": their.result, "class": their.klass, "template": their.template}})
    for policy in sorted(set(theirs) - set(backends.policies)):  # a control upstream answers and we have no rule for
        extra = theirs[policy]
        if extra.klass == "manual":  # 3rd Party and Not-Implemented controls: listed, not scored
            add_cell(aggregate, policy, "-", extra.klass, "manual")
            continue
        add_cell(aggregate, policy, "-", extra.klass, "cisa_only")
        rows.append({**_row_base(model, "judgement", backends.provider), "policy": policy, "category": "cisa_only",
                     "divergences": [], "divergence_kinds": {}, "cell": "-", "ours": {"verdict": "-", "reason": "-"},
                     "cited": [], "theirs": {"result": extra.result, "class": extra.klass, "template": extra.template}})
    return rows


def compare_paths(model: TenantModel, backends: Backends, ours: Verdicts, other: Verdicts,
                  aggregate: dict[str, Any], export_only: frozenset[str] = frozenset()) -> list[dict[str, Any]]:
    """Lane B: the two paths must agree on verdict and reason for every policy of the tenant. A difference on a policy
    that cites a section only one view can carry (``export_only``) is a ``not_expressible`` row: the two paths did not
    read the same tenant, so it is classified, not counted as a difference."""
    aggregate["lane_b_checked"] += 1
    rows = []
    for policy in backends.policies:
        a, b = ours.get(policy), other.get(policy)
        if a == b or (a and b and cell_of(a) == cell_of(b)):
            continue
        held = sorted(set(backends.cited(policy)) & export_only)
        if held:
            aggregate["lane_b_not_expressible"] = aggregate.get("lane_b_not_expressible", 0) + 1
            by_policy = aggregate.setdefault("lane_b_ne", {})
            by_policy[policy] = by_policy.get(policy, 0) + 1
            rows.append({**_row_base(model, NOT_EXPRESSIBLE, backends.provider), "policy": policy,
                         "cell": cell_of(a) if a else "-", "other_cell": cell_of(b) if b else "-", "sections": held})
            continue
        aggregate["lane_b_differences"] += 1
        aggregate["lane_b"][policy] = aggregate["lane_b"].get(policy, 0) + 1
        rows.append({**_row_base(model, "lane_b", backends.provider), "policy": policy,
                     "cell": cell_of(a) if a else "-", "other_cell": cell_of(b) if b else "-"})
    return rows


class Timer:
    def __init__(self) -> None:
        self.seconds: dict[str, float] = {}

    @contextlib.contextmanager
    def stage(self, name: str) -> Iterator[None]:
        start = time.perf_counter()
        try:
            yield
        finally:
            self.seconds[name] = self.seconds.get(name, 0.0) + time.perf_counter() - start


def run_indexes(spec: ParitySpec, indexes: Iterable[int], backends: Backends, *, entries: list[dict[str, Any]],
                pools: Pools | None = None, batch: int = 200, other_every: int = 1,
                registry: pmodel.Registry = pmodel.REGISTRY) -> tuple[dict[str, Any], list[dict[str, Any]], Timer]:
    """Judge the given tenant indexes. Returns the aggregate, the rows to keep and the stage timings."""
    pools = pools or load_pools(spec.provider)
    kinds, by_policy = compare.divergence_kinds(entries), compare.divergences_by_policy(entries)
    aggregate, rows, timer = new_aggregate(), [], Timer()
    pending = list(indexes)
    with backends.context():
        for start in range(0, len(pending), batch):
            chunk = pending[start:start + batch]
            staged: list[tuple[TenantModel, Views, Verdicts]] = []
            for index in chunk:
                aggregate["tenants"] += 1
                try:
                    with timer.stage("generate"):
                        model = pmodel.build_model(spec, index, pools, registry)
                except Exception as exc:  # noqa: BLE001
                    aggregate["harness"] += 1
                    rows.append(_harness(backends.provider, spec.seed, index, "generate", exc))
                    continue
                try:
                    with timer.stage("render"):
                        views = backends.render(model)
                except Exception as exc:  # noqa: BLE001
                    aggregate["harness"] += 1
                    rows.append(_harness(backends.provider, spec.seed, index, "render", exc))
                    continue
                if getattr(views, backends.needs) is None:
                    aggregate["unrenderable"] += 1
                    continue
                try:
                    with timer.stage("ours"):
                        ours = backends.ours(model, views)
                except Exception as exc:  # noqa: BLE001
                    aggregate["harness"] += 1
                    rows.append(_harness(backends.provider, spec.seed, index, "ours", exc))
                    continue
                staged.append((model, views, ours))
            with timer.stage("upstream"):
                results = bisect(backends.upstream, [views for _, views, _ in staged])
            for (model, views, ours), result in zip(staged, results, strict=True):
                if isinstance(result, Failure):
                    fault = upstream_class(result.error)
                    if fault:
                        aggregate["upstream_errors"] += 1
                        rows.append(_upstream_row(backends.provider, model.seed, model.index, *fault))
                    else:
                        aggregate["harness"] += 1
                        rows.append(_harness(backends.provider, model.seed, model.index, "upstream", result.error))
                    continue
                aggregate["rendered"] += 1
                rows.extend(judge(model, backends, ours, result, entries, kinds, aggregate, views.export,
                                  by_policy=by_policy))
                if backends.other_path is not None and model.index % max(other_every, 1) == 0:
                    BUNDLE_ISSUES.clear()
                    try:
                        with timer.stage("lane_b"):
                            other = backends.other_path(model, views)
                        if BUNDLE_ISSUES:
                            aggregate["invalid_bundles"] += 1
                            rows.append(_bundle_row(backends.provider, model.seed, model.index, BUNDLE_ISSUES[0]))
                    except Exception as exc:  # noqa: BLE001
                        aggregate["harness"] += 1
                        rows.append(_harness(backends.provider, model.seed, model.index, "lane_b", exc))
                        continue
                    rows.extend(compare_paths(model, backends, ours, other, aggregate, views.export_only))
    return aggregate, rows, timer


def run_shard(spec: ParitySpec, shard: int, shards: int, backends: Backends, out: Path, *,
              entries: list[dict[str, Any]], limit: int | None = None, **options: Any) -> dict[str, Any]:
    """Run one shard and write ``rows.jsonl``, ``timings.json`` and ``aggregate.json`` into ``out``. The aggregate says
    that the shard is complete, so it comes last and appears whole or not at all."""
    indexes = shard_range(spec.count, shard, shards)
    if limit is not None:
        indexes = indexes[:limit]
    aggregate, rows, timer = run_indexes(spec, indexes, backends, entries=entries, **options)
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "rows.jsonl", "w", encoding="utf-8", newline="\n") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True, ensure_ascii=True, separators=(",", ":")) + "\n")
    (out / "timings.json").write_text(json.dumps(
        {"tenants": aggregate["tenants"], "seconds": {k: round(v, 3) for k, v in sorted(timer.seconds.items())}},
        sort_keys=True, indent=1) + "\n", encoding="utf-8")
    partial = out / ".aggregate.json.tmp"
    partial.write_text(json.dumps(aggregate, sort_keys=True, indent=1) + "\n", encoding="utf-8")
    os.replace(partial, out / "aggregate.json")
    return aggregate


def unfinished_shards(directory: Path) -> list[str]:
    """The shards under ``directory`` that wrote their counts but not every file: sweeps from before ``aggregate.json``
    was written last can hold them after an interruption."""
    return [path.parent.name for path in sorted(directory.glob("shard-*/aggregate.json"))
            if not all((path.parent / name).is_file() for name in SHARD_FILES)]


# ---------------------------------------------------------------------------------------------------------------
# One tenant, step by step: what a reproducer check runs


@dataclass
class Evaluation:
    ours: Verdicts | None = None
    theirs: dict[str, Theirs] | None = None
    other: Verdicts | None = None
    views: Views | None = None
    errors: list[tuple[str, str]] = field(default_factory=list)


def evaluate_one(model: TenantModel, backends: Backends, *, with_other: bool) -> Evaluation:
    """All stages for one tenant, never raising: a stage that fails is an ``errors`` entry (stage, error shape). As in
    ``run_indexes``, a stage that fails ends the tenant."""
    result = Evaluation()
    with backends.context():
        try:
            views = backends.render(model)
            if getattr(views, backends.needs) is None:
                result.errors.append(("render", "unrenderable"))
                return result
        except Exception as exc:  # noqa: BLE001
            result.errors.append(("render", error_shape(error_text(exc))))
            return result
        result.views = views
        try:
            result.ours = backends.ours(model, views)
        except Exception as exc:  # noqa: BLE001
            result.errors.append(("ours", error_shape(error_text(exc))))
            return result
        answer = bisect(backends.upstream, [views])[0]
        if isinstance(answer, Failure):
            fault = upstream_class(answer.error)
            result.errors.append(("upstream_error", " ".join(fault)) if fault
                                 else ("upstream", error_shape(answer.error)))
            return result
        result.theirs = answer
        if with_other and backends.other_path is not None:
            BUNDLE_ISSUES.clear()
            try:
                result.other = backends.other_path(model, views)
                if BUNDLE_ISSUES:
                    result.errors.append(("bundle_invalid", BUNDLE_ISSUES[0]))
            except Exception as exc:  # noqa: BLE001
                result.errors.append(("lane_b", error_shape(error_text(exc))))
    return result


def _needs_other(signature: dict[str, Any]) -> bool:
    """Whether the signature's rows come from the lane B stage."""
    return signature["lane"] in ("B", "bundle") or signature["lane"] == "harness" and signature["stage"] == "lane_b"


def reproducer_check(signature: dict[str, Any], backends: Backends,
                     entries: list[dict[str, Any]] | None = None) -> Callable[[TenantModel], bool]:
    """A predicate: does this model still give an open row with the cluster's signature? The rows come from the sweep's
    own ``judge`` and ``compare_paths`` with the sweep's divergence ``entries``."""
    lane, policy = signature["lane"], signature.get("policy")
    entries = [entry for entry in entries or [] if entry["policy_id"] == policy]
    one = dataclasses.replace(backends, policies=tuple(p for p in backends.policies if p == policy))

    def holds(model: TenantModel) -> bool:
        got = evaluate_one(model, backends, with_other=_needs_other(signature))
        if lane == "bundle":
            return ("bundle_invalid", f"{signature['issue']} {signature['finding']}".strip()) in got.errors
        if lane == "harness":
            return (signature["stage"], signature["error"]) in got.errors
        if lane == "upstream":
            return ("upstream_error", f"{signature['class']} {signature['rego']}") in got.errors
        if got.views is None or got.ours is None or got.theirs is None:
            return False
        if lane == "A":
            theirs = {policy: got.theirs[policy]} if policy in got.theirs else {}
            rows = judge(model, one, got.ours, theirs, entries, {}, new_aggregate(), got.views.export)
        elif got.other is None:
            return False
        else:
            rows = compare_paths(model, one, got.ours, got.other, new_aggregate(), got.views.export_only)
        return any(row_signature(row) == signature and row.get("category") != DOCUMENTED for row in rows)

    return holds


def minimise_cluster(cluster: dict[str, Any], spec: ParitySpec, backends: Backends, *, pools: Pools | None = None,
                     tests: int = 150, registry: pmodel.Registry = pmodel.REGISTRY,
                     entries: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """The reproducer for a cluster: its lowest-index open example minimised over sections, then fields. ``entries`` are
    the divergences the sweep classified with."""
    from scuba_parity.minimise import minimise_sections
    pools = pools or load_pools(spec.provider)
    example = cluster.get("open_examples", cluster["examples"])[0]
    model = pmodel.build_model(spec, example["index"], pools, registry)
    holds = reproducer_check(cluster["signature"], backends, entries)

    def reproduces(sections: dict[str, Any]) -> bool:
        return holds(dataclasses.replace(model, sections=sections))

    result = minimise_sections(model.sections, reproduces, tests=tests)
    out = {"cluster": cluster["id"], "provider": backends.provider, "signature": cluster["signature"],
           "seed": example["seed"], "index": example["index"], **pmodel.pool_ids(spec.provider, pools),
           "reproduces": result["reproduces"], "tests": result["tests"], "exhausted": result["exhausted"],
           "removed": result["removed"], "sections": result["sections"]}
    policy = cluster["signature"].get("policy")
    if result["reproduces"] and policy:
        final = evaluate_one(dataclasses.replace(model, sections=result["sections"]), backends,
                             with_other=_needs_other(cluster["signature"]))
        mine = (final.ours or {}).get(policy)
        their = (final.theirs or {}).get(policy)
        out["evidence"] = {
            "ours": {"cell": cell_of(mine) if mine else None, "cited_sections": backends.cited(policy)},
            "upstream": ({"result": their.result, "class": their.klass, "details": their.details,
                          "rule": _rule_name(policy, backends.provider)} if their else None),
            "other_path": cell_of(final.other[policy]) if final.other and policy in final.other else None,
        }
    return out


def _rule_name(policy: str, provider: str) -> str:
    product = policy.split(".")[1].lower()
    return f"data.{product}.tests (PolicyId {policy})" + ("" if provider == "m365" else " in ScubaGoggles Rego")


# ---------------------------------------------------------------------------------------------------------------
# The real backends


def _merge(into: dict[str, Any], part: dict[str, Any]) -> None:
    for key, value in part.items():
        current = into.get(key)
        if isinstance(current, dict) and isinstance(value, dict):
            _merge(current, value)
        elif isinstance(current, list) and isinstance(value, list):
            current.extend(item for item in value if item not in current)
        else:
            into[key] = copy.deepcopy(value)


# The collectors no builder models, as neutral empty payloads: the replay wants every collector present, and none of
# them feeds a value rule (the rules read the sections the builders own), so an empty one changes no verdict.
_EMPTY = {"value": []}
GWS_BASE: dict[str, Any] = {
    "google_gmail_settings": {"mailboxSettings": _EMPTY},
    "google_reports": {"loginActivities": _EMPTY, "adminActivities": _EMPTY},
    "google_alert_center": {"alerts": _EMPTY},
    "google_devices": {"mobileDevices": _EMPTY, "chromeosDevices": _EMPTY},
    "google_drive_posture": {"driveFiles": _EMPTY, "sharedDrives": _EMPTY},
    "google_groups_settings": {"groupSettings": _EMPTY},
    "google_calendar_posture": {"calendarResources": _EMPTY, "calendars": _EMPTY, "calendarAcls": _EMPTY},
}


_DEMO_SAMPLE = Path(__file__).resolve().parents[2] / "examples" / "demo_tenant" / "demo_tenant.json"
_DEMO_TENANT_ID = "0d3e1a7f-0000-4000-8000-00000000d3e0"
_M365_BASE: list[str] = []
# Demo collectors that also feed a section a builder owns (OneDrive's sharing capability reads into SPO_tenant and
# withholds it), so the builders' own operations must stand alone.
_BASE_DROP = ("onedrive_posture",)


def _join(*views: dict[str, Any]) -> dict[str, Any]:
    """Join views: a key two views share merges one level down (collector operations); ledger lists concatenate."""
    from synth_tenants.parity.m365_exo import merge_views
    return merge_views(*views)


def _accepted_domains_readable(rows: Any) -> bool:
    """Whether the sample path can hold these accepted domain rows (a section the draw dropped holds nothing to differ)."""
    if not isinstance(rows, list):
        return True  # absent or not a list: the builder modules already class it export-only
    names = []
    for row in rows:
        if not isinstance(row, dict) or any(not isinstance(row.get(key), str) or not row[key] for key in ("Name", "DomainName")):
            return False
        names.append(row["Name"])
    return len(set(names)) == len(names)


def _render_m365(modules: list[Any], sections: dict[str, Any]) -> Views:
    """One tenant, two views. The sample is the demo tenant (every collector the replay wants, none of its rule
    inputs surviving: the builders overwrite them collector by collector) with each module's operations laid over it;
    the export is the modules' ProviderSettingsExport keys plus the tenant id and a default ScubaGear configuration."""
    if not _M365_BASE:
        _M365_BASE.append(_DEMO_SAMPLE.read_text(encoding="utf-8"))
    tenant = sections.get("tenant_id") if isinstance(sections.get("tenant_id"), str) else "t00000"
    samples: list[dict[str, Any]] = []
    exports: list[dict[str, Any]] = []
    support: dict[str, Any] = {}
    export_only: set[str] = set()
    for module in modules:
        if hasattr(module, "export_only"):
            export_only.update(module.export_only(sections))
        if hasattr(module, "sample_fragment"):  # the AAD builder: collector -> operation -> payload
            samples.append(module.sample_fragment(sections, tenant=tenant))
            exports.append(module.export_fragment(sections))
        if hasattr(module, "sample_view"):
            samples.append(module.sample_view(sections))
        if hasattr(module, "export_view"):
            exports.append(module.export_view(sections))
        if hasattr(module, "support_sample"):
            support = module.support_sample(sections)
    if export_only & {"atp_policy_for_o365", "atp_policy_rules"}:
        # The sample derives the Defender licence fact from those two reads (``_defender_license``), so a read no cmdlet
        # returns (null, text) leaves the licence unknown there while the export carries the flag the model drew.
        export_only.add("defender_license")
    if not _accepted_domains_readable(sections.get("accepted_domains")):
        # The collector projection (``PS_SECTIONS``) withholds the whole section on a row without a text Name and
        # DomainName, or on two rows with one Name (the record key); the export reads such rows as they are.
        export_only.add("accepted_domains")
    sample = json.loads(_M365_BASE[0].replace(_DEMO_TENANT_ID, json.dumps(tenant)[1:-1]))  # the replay rejects two tenant identities
    for name in _BASE_DROP:
        sample.pop(name, None)
    joined = _join(*samples)
    # An operation a builder owns but did not write this time (its section is absent or only the export holds it) must
    # not fall back to the demo tenant's payload, which would give the sample path another tenant's settings.
    for key, operation in _owned_operations(modules):
        if operation not in (joined.get(key) or {}) and isinstance(sample.get(key), dict):
            sample[key].pop(operation, None)
    for key, value in joined.items():
        sample.setdefault(key, {}).update(value)
    # The tenant GUID and the Power BI licence the collaboration builder needs from the identity collectors: set them
    # unless the AAD builder wrote that operation itself (then the Power BI plan is added to its SKU row).
    for key, value in support.items():
        for operation, payload in value.items():
            if operation in (joined.get(key) or {}) and key == "licensing":
                _add_power_bi_plan(sample[key][operation], payload)
            else:
                sample.setdefault(key, {})[operation] = payload
    export = _join(*exports)
    export.setdefault("scuba_config", {"M365Environment": "commercial"})
    if isinstance(sections.get("tenant_id"), str):
        export.setdefault("tenant_id", tenant)
        export.setdefault("tenant_details", {"TenantId": tenant})
    return Views(sample, export, export_only=frozenset(export_only))


_OWNED: dict[tuple[str, ...], frozenset[tuple[str, str]]] = {}


def _owned_operations(modules: list[Any]) -> frozenset[tuple[str, str]]:
    """Every (collector, operation) the builder modules write for a tenant drawn at its defaults, computed once.

    Defaults hold every section (no draw drops one), so this is the set of operations the builders own."""
    key = tuple(sorted(m.__name__ for m in modules))
    if key not in _OWNED:
        from synth_tenants.spec import ParitySpec
        spec = ParitySpec(seed=0, provider="m365", count=4, as_of="2026-01-01", users=(20, 40), mix=(0.0, 1.0, 0.0))
        found: set[tuple[str, str]] = set()
        for index in range(spec.count):
            sections = pmodel.build_model(spec, index, Pools()).sections
            for module in modules:
                parts = []
                if hasattr(module, "sample_fragment"):
                    parts.append(module.sample_fragment(sections, tenant="t00000"))
                if hasattr(module, "sample_view"):
                    parts.append(module.sample_view(sections))
                for part in parts:
                    found.update((collector, operation) for collector, ops in part.items() if isinstance(ops, dict)
                                 for operation in ops)
        _OWNED[key] = frozenset(found)
    return _OWNED[key]


def _add_power_bi_plan(own: Any, extra: Any) -> None:
    """Append the Power BI plan of ``extra`` (a subscribedSkus payload) to the first SKU row of ``own``."""
    try:
        plans = extra["value"][0]["servicePlans"]
        own["value"][0].setdefault("servicePlans", []).extend(plans)
    except (KeyError, IndexError, TypeError, AttributeError):
        return


def module_renderer(provider: str) -> Callable[[TenantModel], Views]:
    """Render views through the builder modules of ``synth_tenants.parity``: every loaded module that has
    ``sample_view(sections)`` and ``export_view(sections)`` (Microsoft 365), or ``sample_view`` / ``render_directory`` /
    ``render_events`` and ``apply_to_sample`` (Google Workspace), contributes; their parts are merged."""
    import importlib
    pmodel.load_builders()
    prefix = "m365_" if provider == "m365" else "gws_"
    modules = [importlib.import_module(f"synth_tenants.parity.{name}") for name in pmodel.BUILDER_MODULES
               if name.startswith(prefix) and f"synth_tenants.parity.{name}" in sys.modules]

    def render(model: TenantModel) -> Views:
        sections = model.sections
        if provider == "m365":
            return _render_m365(modules, sections)
        sample: dict[str, Any] = copy.deepcopy(GWS_BASE)
        for module in modules:
            for name in ("sample_view", "render_directory", "render_events"):
                if hasattr(module, name):
                    _merge(sample, getattr(module, name)(sections))
        for module in modules:
            if hasattr(module, "apply_to_sample"):
                # The directory builder owns the org units; the settings builder renders the policy rows and only
                # adds the groups they name, so its unit rows never replace the directory's.
                held = ((sample.get("google_directory") or {}).get("orgUnits"))
                sample = module.apply_to_sample(sample, sections, seed_text=f"{model.seed}:{model.index}")
                if held is not None:
                    sample.setdefault("google_directory", {})["orgUnits"] = held
        domain = ((sections.get("gws_directory") or {}).get("domain")) or "example.com"
        return Views(sample or None, None, domain if isinstance(domain, str) else "example.com",
                     export_only=gws_model_only(sections, sample))

    return render


def gws_model_only(sections: dict[str, Any], sample: dict[str, Any]) -> frozenset[str]:
    """Google Workspace sections the raw sample cannot hold as the model does.

    A section the model marks ``not_collected`` (the setting events, the inbound SSO assignments) is rendered as the
    collector's failure envelope, the only unread state a raw sample has for it, which the replay reads as an
    incomplete read: a different reason code from the model's section not collected, with not_assessed on both, so
    that section is model-only.

    A malformed 2-step verification row is no longer model-only: the replay attributes it to its own setting and
    scope through the ``policySettings`` row, as the live read does (T6 reader defect 2), so lane B compares it."""
    del sample  # kept in the signature: a later sample-side shape can again be model-only
    held: set[str] = set()
    for name in ("gws_setting_events", "gws_sso"):
        section = sections.get(name)
        if isinstance(section, dict) and section.get("collection_status") == "not_collected":
            held.add(name)
    return frozenset(held)


def _verify_digests(root: Path, digests: dict[str, str]) -> None:
    for name, digest in digests.items():
        path = root / name
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError(f"upstream Rego does not match its pin: {name}")


def scubagear_rego(path: Path) -> Path:
    for candidate in (path / "PowerShell" / "ScubaGear" / "Rego", path / "Rego"):
        if candidate.is_dir():
            return candidate
    raise ValueError("no ScubaGear Rego directory under the given checkout")


def m365_upstream(opa: Path, checkout: Path, now_ns: int | None = None) -> Callable[[list[Views]], list[dict[str, Theirs] | Failure]]:
    from auditex.scubagear_prune_proof import REGO_SHA256
    from scuba_parity.opa_batch import evaluate
    rego = scubagear_rego(checkout)
    _verify_digests(rego, REGO_SHA256)

    def call(views: list[Views]) -> list[dict[str, Theirs] | Failure]:
        exports = [v.export for v in views]
        per_tenant: list[list[dict[str, Any]]] = [[] for _ in exports]
        for package, filename in M365_PACKAGES.items():
            for rows, found in zip(per_tenant, evaluate(opa, package, [rego / f"{filename}.rego", rego / "Utils"],
                                                        exports, now_ns=now_ns), strict=True):
                rows.extend(found)
        return [theirs_from_rows(rows, "m365") for rows in per_tenant]

    return call


def gws_upstream(opa: Path, checkout: Path, venv: Path,
                 now_ns: int | None = None) -> Callable[[list[Views]], list[dict[str, Theirs] | Failure]]:
    from scuba_parity import goggles_driver as driver
    from scuba_parity.pins import GOGGLES_REGO_SHA256
    _verify_digests(checkout / "scubagoggles" / "rego", GOGGLES_REGO_SHA256)
    python = driver.venv_python(venv)

    def call(views: list[Views]) -> list[dict[str, Theirs] | Failure]:
        providers = driver.run_providers([v.sample for v in views], checkout=checkout, python=python)
        good = [i for i, p in enumerate(providers) if "driver_error" not in p]
        # One Rego fault (an eval_conflict_error on a tenant's tied events) must not fail the batch, and the driver is
        # not rerun for it: bisect over the Rego step only, so the one tenant is a Failure and the rest are judged.
        rows = bisect(lambda part: driver.evaluate_rego(opa, checkout, part, now_ns=now_ns), [providers[i] for i in good])
        out: list[dict[str, Theirs] | Failure] = [
            Failure("driver: " + error_shape(str(p["driver_error"]))) if "driver_error" in p else Failure("") for p in providers]
        for i, per_product in zip(good, rows, strict=True):
            out[i] = per_product if isinstance(per_product, Failure) else theirs_from_rows(
                [row for product in per_product.values() for row in product], "gws",
                frozenset(str(call) for call in providers[i].get("unsuccessful_calls") or ()))
        return out

    return call


BUNDLE_ISSUES: list[str] = []  # filled by offline_verdicts, drained by run_indexes (one shard runs in one thread)


def _valid(run: Path) -> bool:
    try:
        return json.loads((run / "validation.json").read_text(encoding="utf-8")).get("valid") is True
    except (OSError, ValueError, AttributeError):
        return False


def _why(run: Path) -> str:
    """The first contract issue of a run that failed validation, as ``: issue_code finding_id``; empty when unknown."""
    try:
        issue = json.loads((run / "validation.json").read_text(encoding="utf-8"))["issues"][0]
        details = issue.get("details")
        return f": {issue['code']} {details.get('finding_id', '') if isinstance(details, dict) else ''}".rstrip()
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError):
        return ""


def offline_verdicts(provider: str, sample: dict[str, Any], as_of: str, domain: str) -> Verdicts:
    """Our other path: the offline replay of a sample through the product CLI, then the rule-only assessment."""
    from scuba_parity import assess
    root = Path(tempfile.mkdtemp(prefix="scuba-parity-b-")).resolve(strict=True)
    try:
        path = root / "sample.json"
        path.write_text(json.dumps(sample, sort_keys=True), encoding="utf-8")
        base = ["--offline", "--as-of", as_of, "--sample", str(path), "--tenant-name", "synth", "--run-name", "r",
                "--out", str(root / "runs")]
        sink = io.StringIO()
        with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
            if provider == "gws":
                from auditex import cli as product_cli
                code = product_cli.main(["google", "run", *base, "--domain", domain])
            else:
                from azure_tenant_audit import cli as engine_cli
                code = engine_cli.main(base)
        run = root / "runs" / "synth-r"
        # Exit 1 is a partial run (a section the collector refused): it still writes a bundle, as the product does.
        if code not in (0, 1) or not (run / "validation.json").is_file():
            raise RuntimeError(f"offline replay exited {code}{_why(run)}")
        if not _valid(run):  # the rule inputs are still readable; the invalid bundle is a product finding of its own
            BUNDLE_ISSUES.append(_why(run).lstrip(": ") or "invalid")
        if provider == "gws":
            return assess.gws_reference(run)[0]
        from auditex.rule_assessment import assess_run
        return assess.verdicts_of_assessment(assess_run(run))
    finally:
        shutil.rmtree(root, ignore_errors=True)


def real_backends(provider: str, spec: ParitySpec, *, opa: Path, scubagear: Path | None = None,
                  scubagoggles: Path | None = None, goggles_venv: Path | None = None,
                  render: Callable[[TenantModel], Views] | None = None) -> Backends:
    from scuba_parity import assess
    from scuba_parity.opa_batch import as_of_ns, require_pinned_opa
    require_pinned_opa(opa)
    now_ns = as_of_ns(spec.as_of)  # upstream reads the clock at the spec's as-of, as our side does (plan D8)
    if provider == "m365":
        if scubagear is None:
            raise ValueError("Microsoft 365 needs the pinned ScubaGear checkout")
        from azure_tenant_audit.scuba_assessment import policy_catalogue
        from azure_tenant_audit.value_rules import catalogue as rules
        policies = tuple(sorted(policy_catalogue()["policies"]))
        upstream = m365_upstream(opa, scubagear, now_ns)

        def ours(model: TenantModel, views: Views) -> Verdicts:
            return assess.assess_export(views.export)

        def other(model: TenantModel, views: Views) -> Verdicts:
            return offline_verdicts("m365", views.sample, spec.as_of, views.domain)

        needs = "export"
    else:
        if scubagoggles is None or goggles_venv is None:
            raise ValueError("Google Workspace needs the pinned ScubaGoggles checkout and the driver venv")
        from scuba_parity.goggles_driver import ready_python
        ready_python(goggles_venv)
        from azure_tenant_audit.value_rules import gws as rules
        policies = tuple(rules.policy_ids())
        upstream = gws_upstream(opa, scubagoggles, goggles_venv, now_ns)

        def ours(model: TenantModel, views: Views) -> Verdicts:
            return assess.assess_gws_sections(model.sections)

        def other(model: TenantModel, views: Views) -> Verdicts:
            return offline_verdicts("gws", views.sample, spec.as_of, views.domain)

        needs = "sample"
    row_for = rules.row_for if provider == "m365" else rules.catalogue.row_for

    def cited(policy: str) -> list[str]:
        row = row_for(policy)
        return list(row["sections"]) if row else []

    return Backends(provider, policies, render or module_renderer(provider), ours, upstream, other, cited, needs,
                    assess.catalogue_cache)
