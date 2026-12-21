"""OS credential-store helpers with environment-first secret resolution."""

from __future__ import annotations

import os
from typing import Any

SERVICE_NAME = "shadowmcp"
PROVIDER_ENV = {
    "openai": "OPENAI_API_KEY",
    "groq": "GROQ_API_KEY",
    "gemini": "GEMINI_API_KEY",
    "anthropic": "ANTHROPIC_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
    "azure": "AZURE_OPENAI_API_KEY",
    "ollama": "OLLAMA_API_KEY",
    "custom": "SHADOWMCP_CUSTOM_API_KEY",
}


def _keyring_module() -> Any | None:
    try:
        import keyring

        return keyring
    except Exception:
        return None


def get_key(provider: str) -> tuple[str, str]:
    """Resolve an explicit environment key before the OS keyring."""
    key = provider.casefold()
    env_name = PROVIDER_ENV.get(key, f"{key.upper()}_API_KEY")
    value = os.getenv(env_name, "")
    if value:
        return value, "env"
    keyring = _keyring_module()
    if keyring is not None:
        try:
            value = keyring.get_password(SERVICE_NAME, key) or ""
        except Exception:
            value = ""
        if value:
            return value, "keyring"
    return "", "none"


def set_key(provider: str, value: str) -> None:
    """Store a provider key in the OS keyring; never write it to a file."""
    key = provider.casefold().strip()
    if not key or not value:
        raise ValueError("provider and non-empty key are required")
    keyring = _keyring_module()
    if keyring is None:
        raise RuntimeError("OS keyring support is unavailable; set the provider environment variable instead")
    keyring.set_password(SERVICE_NAME, key, value)


def delete_key(provider: str) -> bool:
    key = provider.casefold().strip()
    keyring = _keyring_module()
    if keyring is None:
        return False
    try:
        keyring.delete_password(SERVICE_NAME, key)
        return True
    except Exception:
        return False
