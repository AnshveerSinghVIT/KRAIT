"""How the verdict LLM is switched on: env var and CLI flag."""
from guardian.cli import build_parser, _config
from guardian.config import LLMConfig


def test_env_default_is_off(monkeypatch):
    monkeypatch.delenv("GUARDIAN_LLM", raising=False)
    assert LLMConfig.from_env().enabled is False


def test_env_selects_provider(monkeypatch):
    monkeypatch.setenv("GUARDIAN_LLM", "ollama")
    llm = LLMConfig.from_env()
    assert llm.enabled and llm.provider == "ollama"


def test_cli_flag_overrides_env(monkeypatch, tmp_path):
    monkeypatch.setenv("GUARDIAN_LLM", "ollama")
    args = build_parser().parse_args(["--work-dir", str(tmp_path), "--llm", "gemini", "config"])
    cfg = _config(args)
    assert cfg.llm.enabled and cfg.llm.provider == "gemini"
    args = build_parser().parse_args(["--work-dir", str(tmp_path), "--llm", "off", "config"])
    assert _config(args).llm.enabled is False
