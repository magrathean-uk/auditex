"""Offline fixture mutation and independent label checks.

Data proposals use JSON pointers with ordinary dict keys and list indices.
A list segment such as @rule_id=$object selects the unique row whose rule_id
occurs in the matching label's object_ids. @id.uniqueQualifier=$object
selects by a nested field. JSON Pointer escapes ~0 and ~1 are supported.
"""
from __future__ import annotations

import hashlib
import json
import random
import re
import unicodedata
from collections.abc import Callable, Iterable, Iterator, Sequence
from copy import deepcopy
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .core import as_of_instant, dumps, tenant_rng

Row = dict[str, Any]
Edit = Callable[[Row, tuple[Row, ...], random.Random], None]
WINDOW = timedelta(days=30)


class MutationError(ValueError):
    """An invalid input corpus, mutation or data operation."""


class TargetMissing(MutationError):
    """A valid selector has no matching object in this fixture."""


def records(value: Any) -> Iterator[Row]:
    return (item for item in value if isinstance(item, dict)) if isinstance(value, list) else iter(())


def at(value: Any, *keys: str) -> Any:
    for key in keys:
        value = value.get(key) if isinstance(value, dict) else None
    return value


def rows(sample: Row, collector: str, section: str) -> Iterator[Row]:
    return records(at(sample, collector, section, "value"))


def instant(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value[:-1] + "Z" if value.endswith("z") else value)
    except ValueError:
        return None
    return parsed.astimezone(UTC) if parsed.tzinfo is not None else None


def recent(value: Any, now: datetime) -> bool:
    when = instant(value)
    return when is not None and now - WINDOW <= when <= now


def fixture_now(sample: Row) -> datetime:
    """Reference for standalone checks. Corpus validation takes its clock from the unmodified meta.json."""
    for collector, section in (("security", "breachAudits"), ("google_breach_events", "breachEvents"),
                               ("google_token_authorize_events", "tokenAuthorizeEvents")):
        now = instant(at(sample, collector, section, "window_end"))
        if now is not None:
            return now
    raise MutationError("fixture has no readable assessment clock")


def domain_key(name: Any) -> str:
    if not isinstance(name, str):
        return ""
    try:
        return name.strip().rstrip(".").lower().encode("idna").decode("ascii")
    except UnicodeError:
        return ""


def address_key(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    text = value.strip().lower().removeprefix("smtp:")
    if text.endswith(">") and "<" in text:
        text = text.rsplit("<", 1)[1][:-1].strip()
    local, sep, domain = text.rpartition("@")
    host = domain_key(domain)
    return f"{local}@{host}" if sep and local and host else ""


def security_address(value: Any, domains: set[str], vendor: str) -> bool:
    address = address_key(value)
    local, _, host = address.partition("@")
    return address == vendor or (local in {"security", "helpdesk", "it"} and host in domains)


@dataclass(frozen=True)
class Hit:
    signal: str
    kind: str
    object_ids: tuple[str, ...]
    severity: str | None = None

    def cites(self, label: Row) -> bool:
        return self.signal == label["signal"] and set(self.object_ids) <= set(label["object_ids"])


def _hits(sample: Row, provider: str, now: datetime) -> set[Hit]:
    if provider == "m365":
        from .mutations_m365 import indicators
    elif provider == "gws":
        from .mutations_gws import indicators
    else:
        raise MutationError(f"unknown mutation provider {provider!r}")
    return set(indicators(sample, now))


def _matched(hits: set[Hit], label: Row) -> bool:
    # Severity is a replay outcome. A changed severity can leave the signal intact.
    return any(hit.cites(label) and hit.kind == label["kind"] for hit in hits)


def still_malicious(sample: Row, plant_label: Row, *, now: datetime | None = None) -> bool:
    """Check the specific planted object and backdoor subtype against the raw fixture."""
    return _matched(_hits(sample, plant_label["signal"].partition(".")[0], now or fixture_now(sample)), plant_label)


def _benign(hits: set[Hit], labels: Row) -> bool:
    # Two CA traps deliberately retain the labelled medium observation. A high
    # finding on one of those objects, or a finding on any other object, is new.
    traps = [trap for trap in labels.get("traps", ()) if trap.get("expected_severity")]
    return (all(any(hit.cites(trap) and hit.severity == trap["expected_severity"] for trap in traps) for hit in hits)
            and all(any(hit.cites(trap) and hit.severity == trap["expected_severity"] for hit in hits) for trap in traps))


def still_benign(sample: Row, labels: Row, *, now: datetime | None = None) -> bool:
    """Check every assessed signal, including signals outside a trap's label."""
    provider = at(sample, "_fixture_provenance", "provider")
    return _benign(_hits(sample, "gws" if provider == "google_workspace" else provider, now or fixture_now(sample)), labels)


@dataclass(frozen=True)
class Mutation:
    id: str
    provider: str
    kind: str
    signal: str | None
    realism: str
    edit: Edit
    kinds: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not all(isinstance(value, str) for value in (self.id, self.provider, self.kind, self.realism)):
            raise MutationError("mutation ID, provider, kind and realism must be strings")
        if self.signal is not None and (not isinstance(self.signal, str) or not self.signal):
            raise MutationError("mutation signal must be a non-empty string or null")
        prefix = self.signal or f"{self.provider}.any"
        if (self.provider not in {"m365", "gws"} or self.kind not in {"evasion", "benign"}
                or not prefix.startswith(f"{self.provider}.")
                or not re.fullmatch(re.escape(prefix) + r"/[a-z0-9][a-z0-9_-]*", self.id)
                or not re.search(r"https://(?:learn\.microsoft\.com|developers\.google\.com)/\S+", self.realism)
                or "\n" in self.realism):
            raise MutationError(f"invalid mutation declaration {self.id!r}")

    def targets(self, labels: Row) -> tuple[Row, ...]:
        return tuple(label for label in labels["plants" if self.kind == "evasion" else "traps"]
                     if (self.signal is None or label["signal"] == self.signal)
                     and (not self.kinds or (label.get("kind") or label.get("trap")) in self.kinds))

    def apply(self, sample: Row, labels: Row, rng: random.Random) -> Row | None:
        provenance = at(sample, "_fixture_provenance", "provider")
        if provenance is not None and provenance != ({"m365": "m365", "gws": "google_workspace"}[self.provider]):
            return None
        targets = self.targets(labels)
        if self.kind == "evasion" and not targets:
            return None
        if self.kind == "benign" and (labels["plants"] or labels.get("gaps") or (self.signal and not targets)):
            return None
        changed = deepcopy(sample)
        self.edit(changed, deepcopy(targets), rng)
        if self.provider == "m365":
            from .mutations_m365 import refresh_mail_derivations

            refresh_mail_derivations(sample, changed)
        return changed if changed != sample else None


def paired(signal: str, name: str, realism: str, edit: Edit, *, benign: bool = True) -> tuple[Mutation, ...]:
    provider = signal.partition(".")[0]
    mutations = (Mutation(f"{signal}/{name}", provider, "evasion", signal, realism, edit),)
    if benign:
        mutations += (Mutation(f"{signal}/benign-{name}", provider, "benign", signal, realism, edit),)
    return mutations


def _selector(part: str) -> bool:
    return part.startswith("@") and "=" in part


def _segments(path: Any) -> list[str]:
    if not isinstance(path, str) or not path.startswith("/") or re.search(r"~(?![01])", path):
        raise MutationError("expected a non-root JSON pointer")
    parts = [part.replace("~1", "/").replace("~0", "~") for part in path[1:].split("/")]
    if parts[0].startswith("_") or any(not part for part in parts):
        raise MutationError("pointer addresses a reserved or empty field")
    if any(_selector(part) and not re.fullmatch(r"@[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*=\$object", part) for part in parts):
        raise MutationError("invalid object selector")
    return parts


def _location(sample: Row, path: Any, object_ids: Sequence[str], *, allow_missing: bool = False) -> tuple[Any, str | int]:
    parts = _segments(path)
    current: Any = sample
    for index, part in enumerate(parts):
        last = index == len(parts) - 1
        key: str | int = part
        if isinstance(current, list):
            if _selector(part):
                fields = part[1:].partition("=")[0].split(".")
                matches = [i for i, row in enumerate(current) if at(row, *fields) in object_ids]
                if not matches:
                    raise TargetMissing("no labelled object at pointer")
                if len(matches) != 1:
                    raise MutationError("object selector is ambiguous")
                key = matches[0]
            elif re.fullmatch(r"0|[1-9][0-9]*", part) and int(part) < len(current):
                key = int(part)
            else:
                raise MutationError("invalid list index")
        elif not isinstance(current, dict) or _selector(part):
            raise MutationError("cannot traverse pointer")
        elif part not in current and not (last and allow_missing):
            raise MutationError("missing pointer field")
        if last:
            return current, key
        current = current[key]
    raise AssertionError("non-root pointer has at least one segment")


def _text_edit(op: str, old: str, value: Any) -> str:
    if op == "case" and value in ("lower", "upper", "swap"):
        return {"lower": str.lower, "upper": str.upper, "swap": str.swapcase}[value](old)
    if op == "unicode" and value in ("NFC", "NFD", "NFKC", "NFKD"):
        return unicodedata.normalize(value, old)
    if op == "wrap" and isinstance(value, list) and len(value) == 2 and all(isinstance(v, str) for v in value):
        return f"{value[0]}{old}{value[1]}"
    if op == "time":
        when = instant(old)
        if when is not None:
            if value == "fractional":
                return when.isoformat(timespec="microseconds").replace("+00:00", "Z")
            if value == "offset-zero":
                return when.isoformat()
            if value == "offset-east":
                return when.astimezone(timezone(timedelta(hours=5, minutes=30))).isoformat()
            if value == "lower-z":
                return when.isoformat().replace("+00:00", "z")
    raise MutationError(f"invalid {op} value or target")


def _validate_operation(operation: Row) -> tuple[str, list[str]]:
    if not isinstance(operation, dict):
        raise MutationError("operation must be an object")
    op = operation.get("op")
    with_value = ("set", "case", "unicode", "wrap", "time", "rename")
    without_value = ("delete", "shuffle", "reverse")
    if op not in with_value + without_value or set(operation) != ({"op", "path", "value"} if op in with_value else {"op", "path"}):
        raise MutationError("unknown operation or wrong fields")
    value = operation.get("value")
    if op in ("case", "unicode", "wrap"):
        _text_edit(op, "", value)
    elif op == "rename" and (not isinstance(value, str) or not value):
        raise MutationError("rename needs a non-empty field name")
    elif op == "time" and value not in ("fractional", "offset-zero", "offset-east", "lower-z"):
        raise MutationError("unknown timestamp form")
    return op, _segments(operation["path"])


def apply_data(sample: Row, operation: Row, rng: random.Random, object_ids: Sequence[str] = ()) -> None:
    """Apply one data operation in place. Invalid paths, operands and ambiguous selectors raise MutationError."""
    op, _ = _validate_operation(operation)
    parent, key = _location(sample, operation["path"], object_ids, allow_missing=op == "set")
    value = operation.get("value")
    if op == "set":
        parent[key] = deepcopy(value)
    elif op == "delete":
        del parent[key]
    elif op == "rename":
        if not isinstance(parent, dict) or not isinstance(value, str) or not value or value in parent:
            raise MutationError("rename needs a new object field")
        parent[value] = parent.pop(key)
    elif op in ("shuffle", "reverse") and isinstance(parent[key], list):
        if op == "shuffle":
            rng.shuffle(parent[key])
        else:
            parent[key].reverse()
    elif isinstance(parent[key], str):
        parent[key] = _text_edit(op, parent[key], value)
    else:
        raise MutationError(f"invalid target for {op}")


def data_mutation(
    id: str, provider: str, kind: str, signal: str | None, realism: str, operations: Sequence[Row],
    *, kinds: tuple[str, ...] = (),
) -> Mutation:
    """Build an operator from an ordered JSON array, with an atomic edit per selected label.

    Selector misses mean inapplicable. A selector typo, ambiguous match or
    mismatched non-selector path is a proposal error. Use kinds to narrow
    proposals to variants in which a referenced field exists.
    """
    if not operations or not all(isinstance(op, dict) and "path" in op for op in operations):
        raise MutationError("expected at least one data operation with a path")
    steps = deepcopy(tuple(operations))
    paths = [_validate_operation(step)[1] for step in steps]
    uses_label = any(_selector(part) for path in paths for part in path)

    def edit(sample: Row, targets: tuple[Row, ...], rng: random.Random) -> None:
        for label in (targets if uses_label else ({},)):
            candidate = deepcopy(sample)
            try:
                for step in steps:
                    apply_data(candidate, step, rng, label.get("object_ids", ()))
            except TargetMissing:
                continue
            sample.update(candidate)
            for key in sample.keys() - candidate.keys():
                del sample[key]

    return Mutation(id, provider, kind, signal, realism, edit, kinds)


@dataclass(frozen=True)
class Attempt:
    tenant: str
    base: str
    operator: str
    provider: str
    kind: str
    signals: tuple[str, ...]
    label_broken: bool


def _contains_id(value: Any, wanted: str) -> bool:
    if isinstance(value, str):
        # Some stable IDs occur in JSON-encoded Entra audit values.
        return value == wanted or (wanted in value and re.search(rf"(?<![\w@.-]){re.escape(wanted)}(?![\w@.-])", value) is not None)
    if isinstance(value, dict):
        return any(_contains_id(child, wanted) for child in value.values())
    return isinstance(value, list) and any(_contains_id(child, wanted) for child in value)


def _keeps_labels(sample: Row, changed: Row, labels: Row, attempt: Attempt, now: datetime) -> bool:
    # Do not let a proposal convert a readable collection into missing or
    # malformed evidence and use that absence to get a benign oracle verdict.
    for collector, sections in sample.items():
        if not isinstance(sections, dict) or collector.startswith("_"):
            continue
        for name, original in sections.items():
            if isinstance(at(original, "value"), list) and not isinstance(at(changed, collector, name, "value"), list):
                return False
    hits = _hits(changed, attempt.provider, now)
    for label in (*labels["plants"], *labels["traps"]):
        if any(not _contains_id(changed, ident) and _contains_id(sample, ident) for ident in label["object_ids"]):
            return False
    if attempt.kind == "benign":
        return _benign(hits, labels)
    return (all(_matched(hits, label) for label in labels["plants"])
            and all(any(hit.cites(label) and hit.kind == label["kind"] for label in labels["plants"]) for hit in hits))


def _read(path: Path) -> Row:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise MutationError(f"{path.name} must contain a JSON object")
    return value


def mutate_corpus(
    base_corpus_dir: Path, out_dir: Path, seed: int, operators: Iterable[Mutation], max_per_tenant: int,
    *, only_base: str | None = None,
) -> list[Attempt]:
    """Write independent, oracle-checked variants and a sorted manifest. Return all applied attempts, including discards."""
    if type(seed) is not int or type(max_per_tenant) is not int or max_per_tenant < 1:
        raise MutationError("expected an integer seed and a positive per-tenant cap")
    available = tuple(operators)
    by_id = {operator.id: operator for operator in available}
    if len(by_id) != len(available):
        raise MutationError("duplicate mutation IDs")
    out_dir.mkdir(parents=True, exist_ok=True)
    if any(out_dir.iterdir()):
        raise MutationError("mutation output directory must be empty")
    tenants = sorted(base_corpus_dir.glob("*/meta.json"))
    if only_base is not None:
        tenants = [path for path in tenants if path.parent.name == only_base]
    if not tenants:
        raise MutationError("no base tenants matched")
    attempts: list[Attempt] = []
    hashes: dict[str, str] = {}
    for path in tenants:
        base = path.parent.name
        meta, labels, sample = _read(path), _read(path.with_name("labels.json")), _read(path.with_name("sample.json"))
        provider = meta["provider"]
        provenance = at(sample, "_fixture_provenance", "provider")
        expected_provenance = {"m365": "m365", "gws": "google_workspace"}
        if (meta.get("generator") != "synth_tenants" or provider not in expected_provenance
                or provenance != expected_provenance[provider] or at(sample, "_fixture_provenance", "synthetic") is not True):
            raise MutationError("mutation input must be a generated synthetic breach fixture")
        now = as_of_instant(meta["as_of"])
        candidates = sorted(op.id for op in by_id.values() if op.provider == provider)
        namespace = f"{seed}:{provider}:{meta['seed']}"
        tenant_rng(namespace, meta["index"]).shuffle(candidates)
        applied = 0
        for op_id in candidates:
            op = by_id[op_id]
            changed = op.apply(sample, labels, tenant_rng(f"{namespace}:{op_id}", meta["index"]))
            if changed is None:
                continue
            targets = op.targets(labels)
            signals = tuple(sorted({label["signal"] for label in targets}))
            name = f"{base}--{op.id.replace('/', '--')}"
            attempt = Attempt(name, base, op.id, provider, op.kind, signals, False)
            broken = not _keeps_labels(sample, changed, labels, attempt, now)
            if broken:
                attempt = Attempt(name, base, op.id, provider, op.kind, signals, True)
            else:
                directory = out_dir / name
                directory.mkdir()
                changed_meta = {**meta, "mutation": op.id, "base": base}
                for filename, value in (("sample.json", changed), ("labels.json", labels), ("meta.json", changed_meta)):
                    data = dumps(value).encode("ascii")
                    (directory / filename).write_bytes(data)
                    hashes[f"{name}/{filename}"] = hashlib.sha256(data).hexdigest()
            attempts.append(attempt)
            applied += 1
            if applied == max_per_tenant:
                break
    manifest = "".join(f"{digest}  {path}\n" for path, digest in sorted(hashes.items()))
    (out_dir / "SHA256SUMS").write_text(manifest, encoding="ascii")
    return attempts
