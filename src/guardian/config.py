"""Central configuration: resource detection, safety limits, tool paths.

Everything that can vary by machine is resolved here from environment
variables with conservative fallbacks, so no tool path is hardcoded.
"""
from __future__ import annotations

import os
import shutil
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Optional

try:
    import psutil
except Exception:  # pragma: no cover - psutil is a hard dep but stay defensive
    psutil = None


def _env_path(name: str) -> Optional[Path]:
    v = os.environ.get(name)
    return Path(v) if v else None


def _which(*names: str) -> Optional[str]:
    for n in names:
        p = shutil.which(n)
        if p:
            return p
    return None


PROJECT_ROOT = Path(__file__).resolve().parents[2]


def load_dotenv(path: Optional[Path] = None) -> None:
    """Load KEY=VALUE lines from the project .env into os.environ.

    Dependency-free and conservative: existing environment variables win, so
    nothing already set by the shell is overwritten, and a missing or malformed
    file is ignored. Secrets stay in .env (gitignored), never in code.
    """
    env_file = path or PROJECT_ROOT / ".env"
    try:
        text = env_file.read_text(encoding="utf-8")
    except OSError:
        return
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


load_dotenv()


def _default_work_dir() -> Path:
    """Runtime scratch area: GUARDIAN_WORK, else <project>/work (gitignored).

    Everything stays inside the project folder by design.
    """
    return _env_path("GUARDIAN_WORK") or PROJECT_ROOT / "work"


def _find_ghidra() -> Optional[Path]:
    """Locate a Ghidra installation (the dir containing support/analyzeHeadless).

    GHIDRA_HOME / GHIDRA_INSTALL_DIR win; otherwise look in <project>/tools.
    """
    env = _env_path("GHIDRA_HOME") or _env_path("GHIDRA_INSTALL_DIR")
    if env and env.exists():
        return env
    for base in (PROJECT_ROOT / "tools",):
        if not base.exists():
            continue
        for child in sorted(base.glob("ghidra_*"), reverse=True):
            if (child / "support").exists():
                return child
    return None


def _headless_name() -> str:
    return "analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless"


@dataclass
class ResourceInfo:
    logical_cpus: int
    physical_cpus: int
    total_ram_gb: float
    available_ram_gb: float

    @classmethod
    def detect(cls) -> "ResourceInfo":
        logical = os.cpu_count() or 4
        physical = logical
        total = avail = 8.0
        if psutil is not None:
            try:
                physical = psutil.cpu_count(logical=False) or logical
                vm = psutil.virtual_memory()
                total = vm.total / (1024 ** 3)
                avail = vm.available / (1024 ** 3)
            except Exception:
                pass
        return cls(logical, physical, round(total, 1), round(avail, 1))


@dataclass
class SafetyLimits:
    """Bounds that defend against archive bombs and hostile inputs."""
    max_recursion_depth: int = 8
    max_artifacts: int = 5000
    max_extracted_file_bytes: int = 2 * 1024 ** 3        # 2 GiB per file
    max_total_extracted_bytes: int = 20 * 1024 ** 3       # 20 GiB per job
    max_expansion_ratio: float = 200.0                    # extracted / input
    max_extraction_seconds: int = 900
    max_carve_candidates: int = 64
    max_single_tool_seconds: int = 300
    max_tool_output_bytes: int = 64 * 1024 * 1024


@dataclass
class GhidraConfig:
    home: Optional[Path]
    headless: Optional[Path]
    per_worker_heap_gb: int = 2
    workers: int = 2
    batch_size: int = 8
    analysis_timeout_s: int = 600
    jobs_before_recycle: int = 50

    @property
    def available(self) -> bool:
        return self.headless is not None and self.headless.exists()


@dataclass
class LLMConfig:
    """Final-verdict LLM settings.

    The LLM is the final BYOVD decision-maker, but only over structured
    evidence: it must cite evidence IDs the engine produced, and a validator
    rejects any uncited or invented claim. When disabled or unreachable, the
    deterministic risk band is the verdict instead.
    """
    enabled: bool = False
    provider: str = "gemini"            # gemini | ollama
    # Local provider (Ollama).
    base_url: str = field(default_factory=lambda: os.environ.get(
        "GUARDIAN_OLLAMA_URL", "http://127.0.0.1:11434"))
    model: str = field(default_factory=lambda: os.environ.get(
        "GUARDIAN_OLLAMA_MODEL", "qwen3:4b"))
    # Hosted provider (Gemini). The key is read from this env var, never stored.
    # gemini-2.5-* is retired for new API keys; override with GUARDIAN_GEMINI_MODEL.
    gemini_model: str = field(
        default_factory=lambda: os.environ.get("GUARDIAN_GEMINI_MODEL", "gemini-3.8-flash"))
    gemini_api_key_env: str = "GEMINI_API_KEY"
    timeout_s: int = 120
    # Remote verdict calls are latency-bound; keep batches responsive while
    # staying gentle on provider request limits.
    max_concurrency: int = 3

    @classmethod
    def from_env(cls) -> "LLMConfig":
        """GUARDIAN_LLM=off|gemini|ollama selects the verdict LLM (default off)."""
        choice = os.environ.get("GUARDIAN_LLM", "off").strip().lower()
        provider = choice if choice in ("gemini", "ollama") else "gemini"
        return cls(enabled=choice in ("gemini", "ollama"), provider=provider)

    @property
    def api_key(self) -> Optional[str]:
        value = os.environ.get(self.gemini_api_key_env, "").strip()
        if value.lower() in {"", "your-key-here", "replace-me", "changeme"}:
            return None
        return value

    @property
    def configured(self) -> bool:
        """Whether the selected provider has what it needs to run."""
        if not self.enabled:
            return False
        if self.provider == "gemini":
            return bool(self.api_key)
        return bool(self.base_url)

    def fingerprint(self) -> str:
        """Identity of the verdict configuration, for cache keys."""
        model = self.gemini_model if self.provider == "gemini" else self.model
        return f"{self.provider}.{model}"


@dataclass
class Config:
    work_dir: Path = field(default_factory=_default_work_dir)
    db_path: Optional[Path] = None
    resources: ResourceInfo = field(default_factory=ResourceInfo.detect)
    limits: SafetyLimits = field(default_factory=SafetyLimits)
    ghidra: GhidraConfig = field(default=None)  # type: ignore[assignment]
    llm: LLMConfig = field(default_factory=LLMConfig.from_env)
    sevenzip: Optional[str] = None
    yara_rules_dir: Optional[Path] = None
    # Memory budget for the whole analysis stage (GiB). Auto mode leaves
    # headroom for the OS, Python orchestration and an optional local model.
    memory_budget_gb: float = 0.0

    def __post_init__(self) -> None:
        if self.ghidra is None:
            home = _find_ghidra()
            headless = home / "support" / _headless_name() if home else None
            self.ghidra = GhidraConfig(home=home, headless=headless)
        if self.sevenzip is None:
            self.sevenzip = _which("7z", "7za", "7zz", "7z.exe") or self._win_7z()
        if self.yara_rules_dir is None:
            self.yara_rules_dir = PROJECT_ROOT / "rules"
        if self.memory_budget_gb <= 0:
            # Reserve ~4 GiB for OS + orchestration; never exceed available.
            budget = max(2.0, self.resources.available_ram_gb - 4.0)
            self.memory_budget_gb = round(min(budget, self.resources.total_ram_gb * 0.6), 1)
        self._auto_tune_workers()
        self.work_dir = Path(self.work_dir)
        self.work_dir.mkdir(parents=True, exist_ok=True)
        if self.db_path is None:
            self.db_path = self.work_dir / "guardian.sqlite"

    @staticmethod
    def _win_7z() -> Optional[str]:
        if os.name != "nt":
            return None
        for base in (os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)")):
            if base:
                cand = Path(base) / "7-Zip" / "7z.exe"
                if cand.exists():
                    return str(cand)
        return None

    def _auto_tune_workers(self) -> None:
        """Pick a conservative Ghidra worker count from RAM and cores.

        Each JVM also spawns internal threads, so we do NOT set workers to the
        core count. We bound by both memory budget and half the physical cores.
        """
        g = self.ghidra
        by_mem = max(1, int(self.memory_budget_gb // (g.per_worker_heap_gb + 0.5)))
        by_cpu = max(1, self.resources.physical_cpus // 2)
        g.workers = max(1, min(g.workers if g.workers else 99, by_mem, by_cpu, 4))

    def summary(self) -> dict:
        d = {
            "work_dir": str(self.work_dir),
            "db_path": str(self.db_path),
            "resources": asdict(self.resources),
            "memory_budget_gb": self.memory_budget_gb,
            "ghidra_available": self.ghidra.available,
            "ghidra_home": str(self.ghidra.home) if self.ghidra.home else None,
            "ghidra_workers": self.ghidra.workers,
            "ghidra_heap_gb": self.ghidra.per_worker_heap_gb,
            "sevenzip": self.sevenzip,
            "llm_enabled": self.llm.enabled,
            "llm_provider": self.llm.provider,
            "llm_configured": self.llm.configured,
            "yara_rules_dir": str(self.yara_rules_dir),
        }
        return d


_ACTIVE: Optional[Config] = None


def get_config() -> Config:
    global _ACTIVE
    if _ACTIVE is None:
        _ACTIVE = Config()
    return _ACTIVE


def set_config(cfg: Config) -> Config:
    global _ACTIVE
    _ACTIVE = cfg
    return cfg
