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

from scuba_parity import compare  # noqa: E402
from scuba_parity.cisa_class import cisa_class  # noqa: E402
from scuba_parity.cluster import error_shape  # noqa: E402
from scuba_parity.summary import DOCUMENTED, NOT_EXPRESSIBLE, add_cell, new_aggregate  # noqa: E402

Verdicts = dict[str, dict[str, str]]
M365_PACKAGES = {"aad": "AADConfig", "exo": "EXOConfig", "sharepoint": "SharepointConfig", "teams": "TeamsConfig",
                 "securitysuite": "SecuritySuiteConfig", "powerplatform": "PowerPlatformConfig",
                 "powerbi": "PowerBIConfig"}
MISSING_LITERAL = "Error - Test results missing"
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


def theirs_from_rows(rows: Iterable[dict[str, Any]], provider: str) -> dict[str, Theirs]:
    """Upstream Rego rows to one :class:`Theirs` per policy: the reporters' Result mapped by ``cisa_class``; two rows of
    one policy that disagree are ``conflicting_rows``, as the parity tool reads a ScubaGoggles result."""
    tool = "scubagear" if provider == "m365" else "scubagoggles"
    found: dict[str, list[Theirs]] = {}
    for row in rows:
        try:
            literal = cisa_class(row, provider=tool)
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


def _kind_of(ids: list[str], kinds: dict[str, str]) -> str:
    found = {kinds.get(i, compare.DEFAULT_KIND) for i in ids}
    for kind in (NOT_EXPRESSIBLE, "upstream_bug", "intended"):
        if kind in found:
            return kind
    return compare.DEFAULT_KIND


def judge(model: TenantModel, backends: Backends, ours: Verdicts, theirs: dict[str, Theirs],
          entries: list[dict[str, Any]], kinds: dict[str, str], aggregate: dict[str, Any]) -> list[dict[str, Any]]:
    """Classify every policy of one tenant; counts go into ``aggregate`` and the rows to keep are returned."""
    rows = []
    for policy in backends.policies:
        mine = ours.get(policy) or {"verdict": "not_assessed", "reason_code": "no_answer"}
        their = theirs.get(policy) or Theirs(MISSING_LITERAL, "error", "-")
        cell = cell_of(mine)
        if their.klass == "manual":
            category, ids = "manual", []
        else:
            category, ids = compare.classify(policy, their.klass, mine["verdict"], mine["reason_code"], entries)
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
                  aggregate: dict[str, Any]) -> list[dict[str, Any]]:
    """Lane B: the two paths must agree on verdict and reason for every policy of the tenant."""
    aggregate["lane_b_checked"] += 1
    rows = []
    for policy in backends.policies:
        a, b = ours.get(policy), other.get(policy)
        if a == b or (a and b and cell_of(a) == cell_of(b)):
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
    kinds = compare.divergence_kinds(entries)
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
                    aggregate["harness"] += 1
                    rows.append(_harness(backends.provider, model.seed, model.index, "upstream", result.error))
                    continue
                aggregate["rendered"] += 1
                rows.extend(judge(model, backends, ours, result, entries, kinds, aggregate))
                if backends.other_path is not None and model.index % max(other_every, 1) == 0:
                    try:
                        with timer.stage("lane_b"):
                            other = backends.other_path(model, views)
                    except Exception as exc:  # noqa: BLE001
                        aggregate["harness"] += 1
                        rows.append(_harness(backends.provider, model.seed, model.index, "lane_b", exc))
                        continue
                    rows.extend(compare_paths(model, backends, ours, other, aggregate))
    return aggregate, rows, timer


def run_shard(spec: ParitySpec, shard: int, shards: int, backends: Backends, out: Path, *,
              entries: list[dict[str, Any]], limit: int | None = None, **options: Any) -> dict[str, Any]:
    """Run one shard and write ``aggregate.json``, ``rows.jsonl`` and ``timings.json`` into ``out``."""
    indexes = shard_range(spec.count, shard, shards)
    if limit is not None:
        indexes = indexes[:limit]
    aggregate, rows, timer = run_indexes(spec, indexes, backends, entries=entries, **options)
    out.mkdir(parents=True, exist_ok=True)
    (out / "aggregate.json").write_text(json.dumps(aggregate, sort_keys=True, indent=1) + "\n", encoding="utf-8")
    with open(out / "rows.jsonl", "w", encoding="utf-8", newline="\n") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True, ensure_ascii=True, separators=(",", ":")) + "\n")
    (out / "timings.json").write_text(json.dumps(
        {"tenants": aggregate["tenants"], "seconds": {k: round(v, 3) for k, v in sorted(timer.seconds.items())}},
        sort_keys=True, indent=1) + "\n", encoding="utf-8")
    return aggregate


# ---------------------------------------------------------------------------------------------------------------
# One tenant, step by step: what a reproducer check runs


@dataclass
class Evaluation:
    ours: Verdicts | None = None
    theirs: dict[str, Theirs] | None = None
    other: Verdicts | None = None
    errors: list[tuple[str, str]] = field(default_factory=list)


def evaluate_one(model: TenantModel, backends: Backends, *, with_other: bool) -> Evaluation:
    """All stages for one tenant, never raising: a stage that fails is an ``errors`` entry (stage, error shape)."""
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
        try:
            result.ours = backends.ours(model, views)
        except Exception as exc:  # noqa: BLE001
            result.errors.append(("ours", error_shape(error_text(exc))))
        answer = bisect(backends.upstream, [views])[0]
        if isinstance(answer, Failure):
            result.errors.append(("upstream", error_shape(answer.error)))
        else:
            result.theirs = answer
        if with_other and backends.other_path is not None and result.ours is not None:
            try:
                result.other = backends.other_path(model, views)
            except Exception as exc:  # noqa: BLE001
                result.errors.append(("lane_b", error_shape(error_text(exc))))
    return result


def reproducer_check(signature: dict[str, Any], backends: Backends) -> Callable[[TenantModel], bool]:
    """A predicate: does this model still show the cluster's signature?"""
    lane, policy = signature["lane"], signature.get("policy")

    def holds(model: TenantModel) -> bool:
        got = evaluate_one(model, backends, with_other=lane == "B")
        if lane == "harness":
            return (signature["stage"], signature["error"]) in got.errors
        if got.ours is None or policy not in got.ours or cell_of(got.ours[policy]) != signature["cell"]:
            return False
        if lane == "A":
            their = (got.theirs or {}).get(policy)
            return their is not None and their.klass == signature["cisa"]
        other = (got.other or {}).get(policy)
        return other is not None and cell_of(other) == signature["other"]

    return holds


def minimise_cluster(cluster: dict[str, Any], spec: ParitySpec, backends: Backends, *, pools: Pools | None = None,
                     tests: int = 150, registry: pmodel.Registry = pmodel.REGISTRY) -> dict[str, Any]:
    """The reproducer for a cluster: its lowest-index example minimised over sections, then fields."""
    from scuba_parity.minimise import minimise_sections
    pools = pools or load_pools(spec.provider)
    example = cluster["examples"][0]
    model = pmodel.build_model(spec, example["index"], pools, registry)
    holds = reproducer_check(cluster["signature"], backends)

    def reproduces(sections: dict[str, Any]) -> bool:
        return holds(dataclasses.replace(model, sections=sections))

    result = minimise_sections(model.sections, reproduces, tests=tests)
    out = {"cluster": cluster["id"], "provider": backends.provider, "signature": cluster["signature"],
           "seed": example["seed"], "index": example["index"], "pool_id": model.pool_id,
           "reproduces": result["reproduces"], "tests": result["tests"], "exhausted": result["exhausted"],
           "removed": result["removed"], "sections": result["sections"]}
    policy = cluster["signature"].get("policy")
    if result["reproduces"] and policy:
        final = evaluate_one(dataclasses.replace(model, sections=result["sections"]), backends,
                             with_other=cluster["signature"]["lane"] == "B")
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
        sample: dict[str, Any] = {}
        export: dict[str, Any] = {}
        for module in modules:
            for name in ("sample_view", "render_directory", "render_events"):
                if hasattr(module, name):
                    _merge(sample, getattr(module, name)(sections))
            if hasattr(module, "export_view"):
                _merge(export, module.export_view(sections))
        for module in modules:
            if hasattr(module, "apply_to_sample"):
                sample = module.apply_to_sample(sample, sections, seed_text=f"{model.seed}:{model.index}")
        domain = ((sections.get("gws_directory") or {}).get("domain")) or "example.com"
        return Views(sample or None, export or None, domain if isinstance(domain, str) else "example.com")

    return render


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


def m365_upstream(opa: Path, checkout: Path) -> Callable[[list[Views]], list[dict[str, Theirs] | Failure]]:
    from auditex.scubagear_prune_proof import REGO_SHA256
    from scuba_parity.opa_batch import evaluate
    rego = scubagear_rego(checkout)
    _verify_digests(rego, REGO_SHA256)

    def call(views: list[Views]) -> list[dict[str, Theirs] | Failure]:
        exports = [v.export for v in views]
        per_tenant: list[list[dict[str, Any]]] = [[] for _ in exports]
        for package, filename in M365_PACKAGES.items():
            for rows, found in zip(per_tenant, evaluate(opa, package, [rego / f"{filename}.rego", rego / "Utils"],
                                                        exports), strict=True):
                rows.extend(found)
        return [theirs_from_rows(rows, "m365") for rows in per_tenant]

    return call


def gws_upstream(opa: Path, checkout: Path, venv: Path) -> Callable[[list[Views]], list[dict[str, Theirs] | Failure]]:
    from scuba_parity import goggles_driver as driver
    from scuba_parity.pins import GOGGLES_REGO_SHA256
    _verify_digests(checkout / "scubagoggles" / "rego", GOGGLES_REGO_SHA256)
    python = driver.venv_python(venv)

    def call(views: list[Views]) -> list[dict[str, Theirs] | Failure]:
        providers = driver.run_providers([v.sample for v in views], checkout=checkout, python=python)
        good = [i for i, p in enumerate(providers) if "driver_error" not in p]
        rows = driver.evaluate_rego(opa, checkout, [providers[i] for i in good])
        out: list[dict[str, Theirs] | Failure] = [
            Failure("driver: " + error_shape(str(p["driver_error"]))) if "driver_error" in p else Failure("") for p in providers]
        for i, per_product in zip(good, rows, strict=True):
            out[i] = theirs_from_rows([row for product in per_product.values() for row in product], "gws")
        return out

    return call


def offline_verdicts(provider: str, sample: dict[str, Any], as_of: str, domain: str) -> Verdicts:
    """Our other path: the offline replay of a sample through the product CLI, then the rule-only assessment."""
    from scuba_parity import assess
    root = Path(tempfile.mkdtemp(prefix="scuba-parity-b-"))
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
        if code:
            raise RuntimeError(f"offline replay exited {code}")
        run = root / "runs" / "synth-r"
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
    if provider == "m365":
        if scubagear is None:
            raise ValueError("Microsoft 365 needs the pinned ScubaGear checkout")
        from azure_tenant_audit.scuba_assessment import policy_catalogue
        from azure_tenant_audit.value_rules import catalogue as rules
        policies = tuple(sorted(policy_catalogue()["policies"]))
        upstream = m365_upstream(opa, scubagear)

        def ours(model: TenantModel, views: Views) -> Verdicts:
            return assess.assess_export(views.export)

        def other(model: TenantModel, views: Views) -> Verdicts:
            return offline_verdicts("m365", views.sample, spec.as_of, views.domain)

        needs = "export"
    else:
        if scubagoggles is None or goggles_venv is None:
            raise ValueError("Google Workspace needs the pinned ScubaGoggles checkout and the driver venv")
        from azure_tenant_audit.value_rules import gws as rules
        policies = tuple(rules.policy_ids())
        upstream = gws_upstream(opa, scubagoggles, goggles_venv)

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
