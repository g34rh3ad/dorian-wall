from pathlib import Path
from functools import lru_cache

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="QAD_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Server
    host: str = "127.0.0.1"
    port: int = 8444
    cert_file: Path = Path(__file__).parent / "certs" / "cert.pem"
    key_file: Path = Path(__file__).parent / "certs" / "key.pem"

    # Database
    database_url: str = f"sqlite+aiosqlite:///{PROJECT_ROOT / 'drive.db'}"

    @field_validator("database_url", mode="before")
    @classmethod
    def resolve_relative_sqlite_database(cls, value: str) -> str:
        """Keep relative SQLite URLs anchored to the project, not the launch cwd."""
        if not isinstance(value, str) or not value.startswith("sqlite"):
            return value

        scheme, separator, location = value.partition(":///")
        if not separator:
            return value

        database_path, query_separator, query = location.partition("?")
        path = Path(database_path)
        if not path.is_absolute():
            path = PROJECT_ROOT / path
        path = path.resolve()
        suffix = f"?{query}" if query_separator else ""
        return f"{scheme}:///{path}{suffix}"

    # Redis
    redis_url: str = "redis://127.0.0.1:6379/0"

    # Storage
    storage_dir: Path = PROJECT_ROOT / "storage"

    @field_validator("storage_dir", mode="before")
    @classmethod
    def resolve_relative_storage_dir(cls, value: Path | str) -> Path:
        """Keep local file blobs under the project root across launch directories."""
        path = Path(value).expanduser()
        if not path.is_absolute():
            path = PROJECT_ROOT / path
        return path.resolve()

    @field_validator("token_signing_key_file", mode="before")
    @classmethod
    def resolve_token_signing_key_file(cls, value: Path | str) -> Path:
        path = Path(value).expanduser()
        if not path.is_absolute():
            path = PROJECT_ROOT / path
        return path.resolve()
    static_dir: Path = Path(__file__).parent.parent / "static"

    # KMS
    kms_socket: Path = Path("~/.local/share/quantum-auth-kms/kms.sock").expanduser()

    # Stable server token-signing key so valid sessions survive app restarts.
    token_signing_key_file: Path = Path("~/.local/share/dorian-wall/token-authority.json").expanduser()

    # Limits
    max_upload_mb: int = 25
    token_ttl_seconds: int = 600
    handshake_ttl_seconds: int = 30

    # Rate limits (per IP per minute)
    rate_limit_init_per_min: int = 120
    rate_limit_register_per_min: int = 20
    rate_limit_login_per_min: int = 60

    # Logging
    log_level: str = "INFO"
    log_json: bool = True

    # Security / Password policy
    password_min_length: int = 12
    password_max_length: int = 128
    max_failed_logins: int = 5
    lockout_seconds: int = 900
    argon2_time_cost: int = 3
    argon2_memory_cost: int = 65536
    argon2_parallelism: int = 4

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024

    @property
    def kms_socket_expanded(self) -> Path:
        return self.kms_socket.expanduser()


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
