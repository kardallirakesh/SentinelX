from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "sqlite+aiosqlite:///./sentinelx.db"
    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.0-flash"
    groq_api_key: str = ""
    groq_model: str = "llama-3.3-70b-versatile"
    ollama_api_key: str = ""
    ollama_base_url: str = "https://ollama.com/v1"
    ollama_model: str = "deepseek-v4.1-flash"
    allowed_origins: str = "http://127.0.0.1:5173,http://localhost:5173,http://192.168.118.1:5173"
    protected_ips: str = "192.168.118.1,192.168.118.130"
    ssh_failure_threshold: int = 5
    ssh_window_seconds: int = 60
    block_duration_seconds: int = 600
    max_block_duration_seconds: int = 3600
    host: str = "127.0.0.1"
    port: int = 8000

    def resolved_database_url(self) -> str:
        url = self.database_url.strip()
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
