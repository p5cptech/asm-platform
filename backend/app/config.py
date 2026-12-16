from pydantic import Field, AliasChoices
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "ADR Attack Surface Management"
    environment: str = "development"
    database_url: str = "sqlite:///./asm.db"
    celery_broker_url: str = "amqp://asm:asm@rabbitmq:5672//"
    celery_result_backend: str = "redis://redis:6379/1"
    redis_url: str = "redis://redis:6379/0"
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000,http://localhost:5173,http://127.0.0.1:5173"
    api_token: str = Field(default="", validation_alias=AliasChoices("ASM_API_TOKEN", "API_TOKEN"))
    rbac_enabled: bool = True
    auth_session_hours: int = 12
    initial_admin_username: str = ""
    initial_admin_password: str = ""
    artifact_dir: str = "./artifacts"
    tool_timeout_seconds: int = 1800
    nmap_tool_timeout_seconds: int = 300
    nmap_stage_timeout_seconds: int = 600
    nmap_host_timeout_seconds: int = 45
    nmap_batch_size: int = 10
    nmap_max_targets: int = 50
    nmap_top_ports: int = 1000
    nmap_max_retries: int = 0
    max_scan_concurrency: int = 3
    intel_sync_hour: int = 23
    intel_sync_minute: int = 10
    nvd_api_key: str = ""
    github_token: str = ""
    abusech_auth_key: str = ""
    exploitdb_repo_dir: str = "./data/exploitdb"
    threat_intel_retention_days: int = 365
    default_timezone: str = "Asia/Jakarta"

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")


settings = Settings()
