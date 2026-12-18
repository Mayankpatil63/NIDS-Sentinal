"""In-memory sliding-window HTTP rate limiter for sensitive API endpoints."""

from __future__ import annotations

from collections import defaultdict, deque
import time

from fastapi import HTTPException, Request

from backend.api.config import parse_bool_env


class SlidingWindowRateLimiter:
    """Per-client-IP sliding-window request limiter."""

    def __init__(self) -> None:
        self._buckets: dict[tuple[str, str], deque[float]] = defaultdict(deque)

    def reset(self) -> None:
        """Clear all recorded rate-limit timestamps."""
        self._buckets.clear()

    def check(self, request: Request, bucket: str, max_requests: int, window_seconds: float) -> None:
        """Raise HTTP 429 if client exceeds max_requests inside window_seconds."""
        if not parse_bool_env("NIDS_RATE_LIMIT_ENABLED", True):
            return

        client_ip = self._resolve_client_ip(request)
        now = time.monotonic()
        cutoff = now - window_seconds
        dq = self._buckets[(bucket, client_ip)]
        while dq and dq[0] < cutoff:
            dq.popleft()

        if len(dq) >= max_requests:
            raise HTTPException(
                status_code=429,
                detail="Rate limit exceeded. Please wait before retrying.",
                headers={"Retry-After": str(max(1, int(window_seconds)))},
            )
        dq.append(now)

        if len(self._buckets) > 4096:
            stale_keys = [k for k, q in self._buckets.items() if not q or q[-1] < cutoff]
            for k in stale_keys:
                del self._buckets[k]

    @staticmethod
    def _resolve_client_ip(request: Request) -> str:
        trust_proxy = parse_bool_env("NIDS_TRUST_PROXY_HEADERS", False)
        if trust_proxy:
            fwd = (request.headers.get("x-forwarded-for") or "").split(",")[0].strip()
            if fwd:
                return fwd
        return request.client.host if request.client else "unknown"


rate_limiter = SlidingWindowRateLimiter()


def limit_requests(bucket: str, max_requests: int, window_seconds: float):
    """FastAPI dependency factory enforcing per-IP sliding-window rate limits."""

    async def _dependency(request: Request) -> None:
        rate_limiter.check(request, bucket=bucket, max_requests=max_requests, window_seconds=window_seconds)

    return _dependency
