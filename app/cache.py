import json
import os
from typing import Any, Optional

import redis

REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
DEFAULT_TTL_SECONDS = int(os.getenv("CACHE_TTL_SECONDS", "300"))


class ToolCache:
    """Lightweight Redis cache with graceful in-memory fallback for local dev."""

    def __init__(self, url: str = REDIS_URL) -> None:
        self._memory: dict[str, str] = {}
        self._client: Optional[redis.Redis] = None
        try:
            client = redis.from_url(url, decode_responses=True, socket_connect_timeout=1)
            client.ping()
            self._client = client
        except Exception:
            self._client = None

    def get(self, key: str) -> Optional[dict[str, Any]]:
        raw = self._client.get(key) if self._client else self._memory.get(key)
        return json.loads(raw) if raw else None

    def set(self, key: str, value: dict[str, Any], ttl: int = DEFAULT_TTL_SECONDS) -> None:
        payload = json.dumps(value)
        if self._client:
            self._client.setex(key, ttl, payload)
        else:
            self._memory[key] = payload


cache = ToolCache()