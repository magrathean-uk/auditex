"""External-assessment imports: ScubaGear, Maester and Monkey365 exports read from a file the operator names.

Entry points: `auditex.external_assessments.import_assessment` for all three sources (and `validate_assessment`),
`auditex.scubagear_export.load_export`, `load_results` and `assess_export_in_memory` for a ScubaGear provider export or
ScubaResults file, and `auditex.rule_assessment.assess_scubagear_export` (writes its two files inside the sandbox) on one input in four.
Input starting with `{` or `[` is written as the export file byte for byte (so byte-level mutation reaches the JSON
reader, duplicate keys, BOMs and bare constants); anything else picks a seed document, applies structure-aware edits and
picks an encoding.

Expected exceptions: `ValueError` (every refusal of the readers) and `UnsafeRunFileError` (an unreadable input file). Oracles: any other
exception, a hang, a write outside the sandbox, a network attempt, and for an accepted import: the result must pass the
strict `validate_assessment`, serialise with `allow_nan=False`, repeat byte for byte on a second import, carry the SHA-256 of
the exact input bytes and the input file name, and every evidence `json_pointer` must resolve inside the parsed input.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from fuzz import common

common.bootstrap()

from auditex.external_assessments import (  # noqa: E402
    SOURCES,
    _scubagear_json,
    import_assessment,
    validate_assessment,
)
from auditex.rule_assessment import assess_scubagear_export  # noqa: E402
from auditex.scubagear_export import assess_export_in_memory, load_export, load_results  # noqa: E402
from azure_tenant_audit.guarded_io import UnsafeRunFileError  # noqa: E402
from fuzz import seeds  # noqa: E402

NAME = "assessment_import"
EXPECTED: tuple[type[BaseException], ...] = (ValueError, UnsafeRunFileError)
TIMEOUT = 60
_NAMES = ("assessment.json", "export.json", "ScubaResults_x.json", "a b.json", "résultat.json")
_TENANTS = (None, None, "0b8c3f6e-5a4d-4b7e-9d21-6c1f2a3b4c5d", "00000000-0000-0000-0000-000000000000", "not-a-uuid", "")
_ENCODINGS = ("utf-8", "utf-8", "utf-8-sig", "utf-16", "utf-16-le", "latin-1")
_bases: tuple[Any, ...] = ()


class OracleFailure(AssertionError):
    """An accepted import broke its own contract; `signature` is what the runner deduplicates on."""

    def __init__(self, message: str, signature: str | None = None) -> None:
        super().__init__(message)
        self.signature = signature


def setup() -> None:
    global _bases
    _bases = seeds.assessment_documents()
    with common.sandbox() as root:  # load the readers, rule packs and catalogue before timing starts
        path = root / "warm.json"
        path.write_text(json.dumps(_bases[1]), encoding="utf-8")
        for source in SOURCES:
            try:
                import_assessment(source, path)
            except ValueError:
                pass
        try:
            assess_export_in_memory(_bases[4])
        except ValueError:
            pass


def _resolve(payload: Any, pointer: str) -> bool:
    node = payload
    if pointer == "":
        return True
    for part in pointer[1:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and part in node:
            node = node[part]
        elif isinstance(node, list) and part.isdigit() and int(part) < len(node):
            node = node[int(part)]
        else:
            return False
    return True


def check_import(source: str, path: Path, raw: bytes, tenant: str | None) -> bool:
    """Whether the importer accepts the file. Only that first import may refuse it: any later error is a finding."""
    try:
        result = import_assessment(source, path, tenant_id=tenant)
    except EXPECTED:
        return False
    validate_assessment(result, strict=True)
    try:
        encoded = json.dumps(result, allow_nan=False, ensure_ascii=False)
    except (TypeError, ValueError) as exc:
        raise OracleFailure(f"{source}: result does not serialise: {exc}", f"{source}:not-serialisable") from exc
    if json.dumps(import_assessment(source, path, tenant_id=tenant), allow_nan=False, ensure_ascii=False) != encoded:
        raise OracleFailure(f"{source}: a second import of the same file differs", f"{source}:not-repeatable")
    provenance = result["provenance"]
    if provenance["input_sha256"] != hashlib.sha256(raw).hexdigest() or provenance["input_name"] != path.name:
        raise OracleFailure(f"{source}: provenance does not match the input", f"{source}:provenance")
    # The importer takes an empty array that PowerShell wrote as nothing (`"key": ,`) inside a ScubaResults `Raw`.
    payload = _scubagear_json(raw) if source == "scubagear" else json.loads(raw)
    for check in result["checks"]:
        for ref in check["evidence_refs"]:
            if not _resolve(payload, ref["json_pointer"]):
                raise OracleFailure(f"{source}: evidence pointer {ref['json_pointer']!r} does not resolve",
                                    f"{source}:pointer-unresolved")
    return True


def decode_input(data: bytes) -> tuple[bytes, Any]:
    """The export bytes and, when it is cheap to tell, the parsed document (None when the bytes are not JSON)."""
    if data[:1] in (b"{", b"["):
        raw = data
    else:
        prov = common.Provider(data)
        document = common.mutate_tree(common.clone(prov.choice(_bases)), prov, prov.below(8))
        encoding = prov.choice(_ENCODINGS)
        text = json.dumps(document, ensure_ascii=prov.flag())
        try:
            raw = text.encode(encoding)
        except UnicodeError:
            raw = text.encode("utf-8", "surrogatepass")
    try:
        return raw, json.loads(raw)
    except (ValueError, RecursionError):
        return raw, None


def TestOneInput(data: bytes) -> None:  # noqa: N802 - the name Atheris and libFuzzer expect
    if not _bases:
        setup()
    raw, document = decode_input(data)
    prov = common.Provider(data[-5:])  # one byte for the sampling below, one for the name and one for each source's tenant
    write_files = prov.below(4) == 0
    with common.sandbox() as root:
        inbox = root / "in"
        inbox.mkdir(mode=0o700)
        path = inbox / prov.choice(_NAMES)
        path.write_bytes(raw)
        for source in SOURCES:
            check_import(source, path, raw, prov.choice(_TENANTS))
        readable = []
        for reader in (load_export, load_results):
            try:
                reader(path)
                readable.append(reader)
            except EXPECTED:
                pass
        if isinstance(document, dict) and load_export in readable:
            try:
                assess_export_in_memory(document)
                if write_files:
                    assess_scubagear_export(path, root / "out")
            except EXPECTED:
                pass
