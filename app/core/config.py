from functools import lru_cache
from typing import List
from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application configuration loaded from environment variables or .env file."""

    APP_NAME: str = "FastAPI Testing Proxy"
    APP_ENV: str = "development"
    APP_HOST: str = "0.0.0.0"
    APP_PORT: int = 8000

    PROXY_API_KEY: str = Field(
        default="change-this-secret",
        description="Secret API key required to access the proxy API",
    )
    PROXY_USERNAME: str = Field(
        default="proxyuser",
        description="Username for HTTP Basic / Proxy-Authorization authentication",
    )
    PROXY_PASSWORD: str = Field(
        default="proxypass123",
        description="Password for HTTP Basic / Proxy-Authorization authentication",
    )

    ALLOWED_DOMAINS: str = Field(
        default="api.ipify.org,httpbin.org",
        description="Comma-separated list of allowed destination domains",
    )
    ALLOW_SUBDOMAINS: bool = Field(
        default=False,
        description="Whether to match subdomains of allowed domains (e.g. *.example.com)",
    )

    ALLOWED_METHODS: str = Field(
        default="GET,HEAD",
        description="Comma-separated list of permitted HTTP methods",
    )

    REQUEST_TIMEOUT: float = Field(default=30.0, description="Total request timeout in seconds")
    CONNECT_TIMEOUT: float = Field(default=10.0, description="Connection timeout in seconds")
    READ_TIMEOUT: float = Field(default=30.0, description="Read timeout in seconds")
    WRITE_TIMEOUT: float = Field(default=10.0, description="Write timeout in seconds")
    POOL_TIMEOUT: float = Field(default=10.0, description="Pool timeout in seconds")

    MAX_RESPONSE_SIZE: int = Field(
        default=5242880,
        description="Maximum allowed response size in bytes (5 MB)",
    )
    MAX_URL_LENGTH: int = Field(default=2048, description="Maximum allowed URL length in characters")
    MAX_CONCURRENT_REQUESTS: int = Field(
        default=5,
        description="Maximum simultaneous proxy outbound requests",
    )

    RATE_LIMIT: str = Field(default="30/minute", description="Rate limit per API key")
    LOG_LEVEL: str = Field(default="INFO", description="Logging level (DEBUG, INFO, WARNING, ERROR)")
    CORS_ORIGINS: str = Field(
        default="*",
        description="Comma-separated origins allowed for CORS or '*' for wildcards",
    )

    PROXY_USER_AGENT: str = Field(
        default="FastAPI-Test-Proxy/1.0",
        description="User-Agent header sent to target destinations",
    )

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=True,
    )

    @property
    def allowed_domains_list(self) -> List[str]:
        """Return normalized list of allowed domain names in lowercase."""
        if not self.ALLOWED_DOMAINS or not self.ALLOWED_DOMAINS.strip():
            return []
        return [
            d.strip().lower()
            for d in self.ALLOWED_DOMAINS.split(",")
            if d.strip()
        ]

    @property
    def allowed_methods_list(self) -> List[str]:
        """Return list of uppercase allowed HTTP methods."""
        if not self.ALLOWED_METHODS or not self.ALLOWED_METHODS.strip():
            return ["GET", "HEAD"]
        return [
            m.strip().upper()
            for m in self.ALLOWED_METHODS.split(",")
            if m.strip()
        ]

    @property
    def cors_origins_list(self) -> List[str]:
        """Return list of allowed CORS origins."""
        if not self.CORS_ORIGINS or not self.CORS_ORIGINS.strip():
            return ["*"]
        if self.CORS_ORIGINS.strip() == "*":
            return ["*"]
        return [
            o.strip()
            for o in self.CORS_ORIGINS.split(",")
            if o.strip()
        ]


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
