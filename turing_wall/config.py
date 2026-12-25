from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")
    log_dir: Path = Path("data/logs")
    state_db: Path = Path("data/control.sqlite")
    admin_token: SecretStr = SecretStr("")
    caddy_admin: str = "http://127.0.0.1:2019"
    llm_base_url: str = ""
    llm_api_key: SecretStr = SecretStr("")
    llm_model: str = "qwen3.5:35b"
    webhook_url: SecretStr = SecretStr("")
    webhook_kind: str = "slack"
    console_url: str = "http://127.0.0.1:8080"
    top_n: int = Field(5, ge=1, le=20)
    shadow_days: int = Field(7, ge=7, le=28)
    min_requests: int = Field(20, ge=5)
    script_ja4: str = ""
    sampling_enabled: bool = False
