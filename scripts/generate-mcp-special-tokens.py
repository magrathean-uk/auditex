#!/usr/bin/env python3
"""Write src/auditex/mcp_special_tokens.py from the tokenizer definitions of the supported agent families.

Each source is a public tokenizer file at a pinned revision. Every token it marks special (every control token of a
Mistral tekken file) joins the set ``mcp_text`` escapes, and so does every other added token the family's chat template
writes (Qwen, Hermes and GLM mark ``<tool_call>`` and ``<think>`` non-special but use them as boundaries); added tokens
that are only vocabulary, such as Gemma 3's HTML tags and whitespace runs, do not. Numbered runs (``<SPECIAL_20>`` .. ``<SPECIAL_999>``) are kept as a prefix and suffix around
digits. Run it after adding a family or moving a revision:

    python3 scripts/generate-mcp-special-tokens.py [--cache DIR] [--accept-changed-files]

It downloads each file once into ``--cache``, which stays. Without ``--cache`` it uses a temporary directory and removes
it when the run ends, also when the run fails; pass ``--cache`` to look at a file it refused. Every file it reads,
downloaded or already there, must have the SHA-256 that the generated module records for that revision; otherwise it
names the files and writes nothing, until ``--accept-changed-files`` records what it read. A new family or revision
needs no flag.
A repository that asks for a sign-in (EuroLLM does) is not downloaded: put its files into ``--cache`` first.
Offline afterwards: the generated module is the only thing the product reads.
"""
from __future__ import annotations

import hashlib
import json
import re
import runpy
import sys
import tempfile
import urllib.error
import urllib.request
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "src" / "auditex" / "mcp_special_tokens.py"

# (family, Hugging Face repository, revision, file). The local-answer models (local_answer.MODELS: Qwen, Mistral,
# Gemma, EuroLLM) and the other open-weight families an MCP client commonly runs.
SOURCES = (
    ("Mistral (Ministral 3)", "mistralai/Ministral-3-8B-Instruct-2512", "d2ff65a33fc5f72d77a65a2bc366feefd44ca320", "tekken.json"),
    ("Mistral (Magistral)", "mistralai/Magistral-Small-2509", "a31cc96ab10cf19bc42c628fedf1e359e0853c49", "tekken.json"),
    ("Mistral (v3)", "mistralai/Mistral-7B-Instruct-v0.3", "c170c708c41dac9275d15a8fff4eca08d52bab71", "tokenizer_config.json"),
    ("Qwen", "Qwen/Qwen3.5-9B", "c202236235762e1c871ad0ccb60c8ee5ba337b9a", "tokenizer_config.json"),
    ("Gemma 4", "google/gemma-4-E4B-it", "4ecc2ba63bcac23ba4a767fc87025b1450f84c9c", "tokenizer.json"),
    ("Gemma 3", "unsloth/gemma-3-4b-it", "bf46152c47f5dd20b896357cb51abc4c03b8ee8c", "tokenizer_config.json"),
    ("EuroLLM", "utter-project/EuroLLM-9B-Instruct-2512", "def82454026b0353f12e48a0de081a9ed380d91e", "tokenizer_config.json"),
    ("Llama 3", "unsloth/Llama-3.2-1B-Instruct", "5a8abab4a5d6f164389b1079fb721cfab8d7126c", "tokenizer_config.json"),
    ("Hermes (ChatML tools)", "NousResearch/Hermes-3-Llama-3.1-8B", "896ea440e5a9e6070e3d8a2774daf2b481ab425b", "tokenizer_config.json"),
    ("Harmony (gpt-oss)", "openai/gpt-oss-20b", "6cee5e81ee83917806bbde320786a8fb61efebee", "tokenizer_config.json"),
    ("DeepSeek", "deepseek-ai/DeepSeek-V3.1", "c0781d039fb7a1ba2abc4add0bdc293e92d2b8db", "tokenizer.json"),
    ("Phi", "microsoft/Phi-4-mini-instruct", "cfbefacb99257ffa30c83adab238a50856ac3083", "tokenizer_config.json"),
    ("GLM", "zai-org/GLM-4.6", "be72194883d968d7923a07e2f61681ea9a2826d1", "tokenizer_config.json"),
    ("Granite", "ibm-granite/granite-3.3-8b-instruct", "51dd4bc2ade4059a6bd87649d68aa11e4fb2529b", "tokenizer_config.json"),
    ("Kimi", "moonshotai/Kimi-K2-Instruct", "fd1984e2b7a3350dbf7305fe73a4ede25c14de50", "tokenizer_config.json"),
)
_NUMBERED = re.compile(r"^(.*?\D)(\d+)(\D*)$")
_RUN_MIN = 8


def _revision(repo: str) -> str:
    with urllib.request.urlopen(f"https://huggingface.co/api/models/{repo}", timeout=60) as response:  # noqa: S310
        return json.load(response)["sha"]


def _fetch(repo: str, revision: str, name: str, cache: Path, *, optional: bool = False) -> bytes | None:
    target = cache / repo.replace("/", "_") / revision / name
    missing = target.with_name(name + ".missing")
    if missing.exists():
        return None
    if not target.is_file():
        target.parent.mkdir(parents=True, exist_ok=True)
        url = f"https://huggingface.co/{repo}/resolve/{revision}/{name}"
        try:
            with urllib.request.urlopen(url, timeout=300) as response:  # noqa: S310
                target.write_bytes(response.read())
        except urllib.error.HTTPError as exc:
            if optional and exc.code == 404:
                missing.touch()
                return None
            raise
    return target.read_bytes()


def _recorded() -> dict[tuple[str, str, str], str | None]:
    """(repository, revision, file) to the SHA-256 in the generated module, ``None`` for a file the revision lacks."""
    if not OUTPUT.is_file():
        return {}
    module = runpy.run_path(str(OUTPUT))
    files = {(repo, revision, name): digest for _, repo, revision, digest, name, _ in module["SOURCES"]}
    return files | {(repo, revision, name): digest for repo, revision, digest, name in module["TEMPLATE_FILES"]}


def _unexpected(read: dict[tuple[str, str, str], str | None],
                recorded: dict[tuple[str, str, str], str | None]) -> list[str]:
    """The files whose content is not the recorded one, among the revisions the generated module already covers."""
    known = {(repo, revision) for repo, revision, _ in recorded}
    return [f"{repo}@{revision[:12]} {name}: recorded {recorded.get((repo, revision, name), 'nothing') or 'as absent'}, "
            f"read {digest or 'nothing'}"
            for (repo, revision, name), digest in read.items()
            if (repo, revision) in known and recorded.get((repo, revision, name), "") != digest]


def _added(name: str, data: dict) -> list[tuple[str, bool]]:
    """(token, special) for every added token the file defines."""
    if name == "tekken.json":
        return [(entry["token_str"], True) for entry in data["special_tokens"]]
    if name == "tokenizer.json":
        return [(entry["content"], bool(entry.get("special"))) for entry in data.get("added_tokens", [])]
    return [(entry["content"], bool(entry.get("special"))) for entry in data.get("added_tokens_decoder", {}).values()]


def _template(config: bytes | None, jinja: bytes | None) -> str:
    """The family's chat template text: tokenizer_config.json's chat_template and chat_template.jinja, when present."""
    parts = []
    if config:
        template = json.loads(config).get("chat_template")
        if isinstance(template, list):
            parts.extend(str(item.get("template", "")) for item in template if isinstance(item, dict))
        elif isinstance(template, str):
            parts.append(template)
    if jinja:
        parts.append(jinja.decode("utf-8"))
    return "\n".join(parts)


def _collapse(tokens: set[str]) -> tuple[list[str], list[tuple[str, str]]]:
    """Exact tokens, and numbered runs as (prefix, suffix) where a prefix and suffix hold ``_RUN_MIN`` or more."""
    runs: dict[tuple[str, str], list[str]] = defaultdict(list)
    for token in tokens:
        match = _NUMBERED.match(token)
        if match:
            runs[(match.group(1), match.group(3))].append(token)
    numbered = sorted(key for key, members in runs.items() if len(members) >= _RUN_MIN)
    folded = {token for key in numbered for token in runs[key]}
    return sorted(tokens - folded), numbered


def _generate(cache: Path, *, accept_changed_files: bool) -> int:
    records, everything = [], set()
    read: dict[tuple[str, str, str], str | None] = {}
    for family, repo, revision, name in SOURCES:
        revision = revision or _revision(repo)
        files = {file: _fetch(repo, revision, file, cache, optional=file != name)
                 for file in dict.fromkeys((name, "tokenizer_config.json", "chat_template.jinja"))}
        read |= {(repo, revision, file): None if data is None else hashlib.sha256(data).hexdigest()
                 for file, data in files.items()}
        raw = files[name]
        template = _template(files["tokenizer_config.json"], files["chat_template.jinja"])
        found = {token for token, special in _added(name, json.loads(raw))
                 if token.strip() and (special or token in template)}
        everything |= found
        records.append((family, repo, revision, hashlib.sha256(raw).hexdigest(), name, len(found)))
    unexpected = _unexpected(read, _recorded())
    if unexpected:
        print("files differ from the SHA-256 recorded in the generated module:\n  " + "\n  ".join(unexpected),
              file=sys.stderr)
        if not accept_changed_files:
            print("nothing was written; run with --cache DIR, which keeps the files, check them there, then add "
                  "--accept-changed-files with the same DIR", file=sys.stderr)
            return 1
    sources = {(repo, revision, name) for _, repo, revision, _, name, _ in records}
    templates = [(*key[:2], digest, key[2]) for key, digest in read.items() if key not in sources]
    exact, numbered = _collapse(everything)
    lines = [
        '"""Chat-template special tokens of the supported agent families, for ``mcp_text`` to escape.',
        "",
        "Generated by scripts/generate-mcp-special-tokens.py from the tokenizer files below; do not edit by hand.",
        '"""',
        "from __future__ import annotations",
        "",
        "# (family, repository, revision, SHA-256 of the file, file, tokens it defines)",
        "SOURCES: tuple[tuple[str, str, str, str, str, int], ...] = (",
        *(f"    {record!r}," for record in records),
        ")",
        "# The other files a family's chat template was read from: (repository, revision, SHA-256, file); the SHA-256 is None when",
        "# the revision has no such file.",
        "TEMPLATE_FILES: tuple[tuple[str, str, str | None, str], ...] = (",
        *(f"    {template!r}," for template in templates),
        ")",
        "# Every token the sources define, numbered runs aside.",
        "TOKENS: tuple[str, ...] = (",
        *(f"    {token!r}," for token in exact),
        ")",
        "# Numbered runs as (prefix, suffix): the prefix, one or more digits, the suffix.",
        "NUMBERED: tuple[tuple[str, str], ...] = (",
        *(f"    {run!r}," for run in numbered),
        ")",
        "",
    ]
    OUTPUT.write_text("\n".join(lines), encoding="utf-8")
    print(f"{OUTPUT.relative_to(ROOT)}: {len(exact)} tokens, {len(numbered)} numbered runs from {len(records)} files")
    return 0


def main(argv: list[str] | None = None) -> int:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    from azure_tenant_audit.argument_parser import build_argument_parser

    parser = build_argument_parser(prog="generate-mcp-special-tokens", description=__doc__.splitlines()[0])
    parser.add_argument("--cache", type=Path, default=None,
                        help="Directory that keeps the files; without it they are removed when the run ends.")
    parser.add_argument("--accept-changed-files", action="store_true",
                        help="Record the SHA-256 of files that differ from the generated module's record.")
    args = parser.parse_args(argv)
    if args.cache is not None:
        return _generate(args.cache, accept_changed_files=args.accept_changed_files)
    with tempfile.TemporaryDirectory(prefix="mcp-tokens-") as cache:
        return _generate(Path(cache), accept_changed_files=args.accept_changed_files)


if __name__ == "__main__":
    sys.exit(main())
