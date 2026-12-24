from functools import lru_cache
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(Path(__file__).resolve().parent.parent / ".env"),
        extra="ignore",
    )

    database_url: str = "sqlite+aiosqlite:///./sentinelx.db"
    llm_provider: str = ""
    gemini_api_key: str = ""
    gemini_model: str = "gemini-3.5-flash-lite"
    groq_api_key: str = ""
    groq_model: str = "openai/gpt-oss-20b"
    groq_timeout_seconds: float = 45.0
    allowed_origins: str = "http://127.0.0.1:5173,http://localhost:5173,http://192.168.118.1:5173"
    protected_ips: str = "192.168.118.1,192.168.118.130"
    block_duration_seconds: int = 600
    max_block_duration_seconds: int = 3600
    ssh_failure_threshold: int = 5
    ssh_window_seconds: int = 60
    detection_baseline_min_samples: int = 30
    detection_baseline_scale: float = 12.5
    investigation_low_evidence_threshold: float = 50.0
    response_block_reliability: float = 0.90
    response_alert_reliability: float = 0.95
    response_block_risk_reduction: float = 80.0
    response_alert_risk_reduction: float = 10.0
    response_block_disruption: float = 10.0
    response_alert_disruption: float = 1.0
    response_block_collateral: float = 5.0
    response_alert_collateral: float = 0.0
    response_block_cost: float = 5.0
    response_alert_cost: float = 1.0
    response_minimum_utility: float = 0.0
    detection_velocity_weight: float = 0.35
    detection_authentication_weight: float = 0.25
    detection_privilege_weight: float = 0.20
    detection_baseline_weight: float = 0.10
    detection_asset_criticality_weight: float = 0.10
    response_block_threshold: float = 60.0
    response_alert_threshold: float = 30.0
    verification_verified_threshold: float = 100.0
    verification_inconclusive_threshold: float = 75.0
    host: str = "127.0.0.1"
    port: int = 8000
    agent_backend_url: str = "ws://127.0.0.1:8000/ws/agent"

    def resolved_database_url(self) -> str:
        url = self.database_url.strip()
        if url.startswith("postgresql://"):
            url = url.replace("postgresql://", "postgresql+asyncpg://", 1)
        elif url.startswith("postgres://"):
            url = url.replace("postgres://", "postgresql+asyncpg://", 1)
        if (
            "db.supabase.co" in url
            and ("postgres:password@" in url or "password@" in url)
        ):
            return "sqlite+aiosqlite:///./sentinelx.db"
        return url

    @property
    def origins(self) -> list[str]:
        return [item.strip() for item in self.allowed_origins.split(",") if item.strip()]

    @property
    def protected_ip_set(self) -> set[str]:
        return {item.strip() for item in self.protected_ips.split(",") if item.strip()}


@lru_cache
def get_settings() -> Settings:
    return Settings()
