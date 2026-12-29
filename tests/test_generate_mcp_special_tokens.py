"""scripts/generate-mcp-special-tokens.py holds the tokenizer and template files to their recorded SHA-256.

Constructed files in a local cache; nothing is downloaded.
"""
from __future__ import annotations

import importlib.util
import io
import json
import runpy
import tempfile
import urllib.error
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
REVISION = "a" * 40


@pytest.fixture
def generator(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("generate_mcp_special_tokens",
                                                  ROOT / "scripts" / "generate-mcp-special-tokens.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "SOURCES", (("Constructed", "example/model", REVISION, "tokenizer_config.json"),))
    monkeypatch.setattr(module, "ROOT", tmp_path)
    monkeypatch.setattr(module, "OUTPUT", tmp_path / "tokens.py")

    def refuse(url, **kwargs):
        raise AssertionError(f"downloaded {url}")

    monkeypatch.setattr(module.urllib.request, "urlopen", refuse)
    folder = tmp_path / "cache" / "example_model" / REVISION
    folder.mkdir(parents=True)
    (folder / "tokenizer_config.json").write_text(json.dumps({"added_tokens_decoder": {
        "1": {"content": "<|end|>", "special": True}, "2": {"content": "<call>", "special": False}}}))
    (folder / "chat_template.jinja").write_text("{{ '<call>' }}")
    return module, folder, ["--cache", str(tmp_path / "cache")]


@pytest.mark.parametrize("change", ["template", "tokenizer", "template-gone"])
def test_a_cached_file_that_differs_from_its_record_stops_the_run(generator, capsys, change) -> None:
    module, folder, argv = generator
    assert module.main(argv) == 0
    before = module.OUTPUT.read_text()
    assert runpy.run_path(str(module.OUTPUT))["TOKENS"] == ("<call>", "<|end|>")
    assert module.main(argv) == 0 and module.OUTPUT.read_text() == before

    name = "tokenizer_config.json" if change == "tokenizer" else "chat_template.jinja"
    if change == "template":
        (folder / name).write_text("no tool calls")
    elif change == "tokenizer":
        (folder / name).write_text(json.dumps({"added_tokens_decoder": {}}))
    else:
        (folder / name).unlink()
        (folder / f"{name}.missing").touch()
    capsys.readouterr()
    assert module.main(argv) == 1
    assert name in capsys.readouterr().err and module.OUTPUT.read_text() == before
    assert module.main([*argv, "--accept-changed-files"]) == 0
    assert "<call>" not in runpy.run_path(str(module.OUTPUT))["TOKENS"]
    assert module.main(argv) == 0


@pytest.mark.parametrize("outcome", ["success", "refused", "failed-download", "broken-file"])
def test_only_the_implicit_cache_is_removed_after_the_run(generator, tmp_path, monkeypatch, capsys, outcome) -> None:
    module, folder, argv = generator
    assert module.main(argv) == 0
    expected = module.OUTPUT.read_text()
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    served, held = [], []

    def serve(url, **kwargs):
        held.append(len(list(scratch.iterdir())))
        name = url.rsplit("/", 1)[1]
        served.append(name)
        if name == "chat_template.jinja" and outcome == "failed-download":
            raise urllib.error.HTTPError(url, 500, "Constructed failure", None, None)
        data = (folder / name).read_bytes()
        if name == "tokenizer_config.json" and outcome == "broken-file":
            data = b"{"
        elif name == "chat_template.jinja" and outcome == "refused":
            data += b" "
        return io.BytesIO(data)

    monkeypatch.setattr(module.urllib.request, "urlopen", serve)
    failure = {"failed-download": urllib.error.HTTPError, "broken-file": json.JSONDecodeError}.get(outcome)

    def run(arguments):
        if failure:
            with pytest.raises(failure):
                module.main(arguments)
        else:
            assert module.main(arguments) == (1 if outcome == "refused" else 0)
        assert module.OUTPUT.read_text() == expected
        assert list(scratch.iterdir()) == []

    capsys.readouterr()
    run([])
    # The files are gone, so the refusal says how to keep the ones to check.
    assert ("run with --cache DIR" in capsys.readouterr().err) == (outcome == "refused")
    assert served == ["tokenizer_config.json", "chat_template.jinja"] and held == [1, 1]
    # A cache that the caller names stays, whether the run succeeds or fails.
    named = tmp_path / "named"
    run(["--cache", str(named)])
    assert (named / "example_model" / REVISION / "tokenizer_config.json").is_file()


def test_every_source_revision_has_its_template_file_recorded() -> None:
    from auditex.mcp_special_tokens import SOURCES, TEMPLATE_FILES

    recorded = {(repo, revision) for repo, revision, _, name in TEMPLATE_FILES if name == "chat_template.jinja"}
    # EuroLLM's repository needs a sign-in, so its template file has no record yet and the next run names it.
    assert {(repo, revision) for family, repo, revision, *_ in SOURCES if family != "EuroLLM"} == recorded
