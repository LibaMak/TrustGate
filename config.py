from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import dotenv_values

BASE_DIR = Path(__file__).resolve().parent

DEFAULT_MODEL = "openai/gpt-oss-20b"
DEFAULT_GROQ_MODEL = DEFAULT_MODEL

CHUNK_SIZE = 500
CHUNK_OVERLAP = 100
TOP_K = 3


def _read_st_secret(key: str) -> str:
    """Safely read a secret from Streamlit secrets when available."""
    try:
        import streamlit as st

        if key in st.secrets:
            return str(st.secrets[key]).strip()
    except Exception:
        pass
    return ""


@dataclass(frozen=True)
class Settings:
    groq_api_key: str
    groq_model: str = DEFAULT_MODEL
    chunk_size: int = CHUNK_SIZE
    chunk_overlap: int = CHUNK_OVERLAP
    top_k: int = TOP_K

    @property
    def has_groq_key(self) -> bool:
        key = self.groq_api_key.strip()
        return bool(key) and key != "your_groq_api_key_here"


def get_settings() -> Settings:
    env_file = dotenv_values(BASE_DIR / ".env")

    # Read GROQ_API_KEY from st.secrets first, then .env (then process env fallback)
    api_key = (
        _read_st_secret("GROQ_API_KEY")
        or str(env_file.get("GROQ_API_KEY") or "").strip()
        or os.getenv("GROQ_API_KEY", "").strip()
    )

    return Settings(
        groq_api_key=api_key,
        groq_model=DEFAULT_MODEL,
        chunk_size=CHUNK_SIZE,
        chunk_overlap=CHUNK_OVERLAP,
        top_k=TOP_K,
    )
