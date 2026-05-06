"""Fallback provider policy decisions."""

from __future__ import annotations

from typing import Any, Dict


def _as_int(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _is_paid_provider(candidate_provider: str, policy: dict) -> bool:
    provider = (candidate_provider or "").strip().lower()
    patterns = policy.get("paid_provider_patterns") or []
    if not isinstance(patterns, (list, tuple)):
        return False
    return any(str(pattern).strip().lower() in provider for pattern in patterns if str(pattern).strip())


def should_attempt_fallback(
    candidate_provider: str,
    approx_tokens: int,
    policy: dict,
    circuit_reason: str | None = None,
) -> Dict[str, Any]:
    """Return the fallback decision for a candidate provider.

    The return shape is:
    ``{"allow": bool, "reason": str, "action": "direct"|"compact"|"deny"}``.
    """
    policy = policy or {}
    if not policy.get("enabled", True):
        return {"allow": False, "reason": "fallback disabled", "action": "deny"}

    if policy.get("circuit_breaker", True) and circuit_reason:
        return {"allow": False, "reason": "circuit breaker active", "action": "deny"}

    approx_tokens = max(0, _as_int(approx_tokens, 0))
    paid = _is_paid_provider(candidate_provider, policy)
    paid_mode = str(policy.get("paid_fallback_mode", "off") or "off").strip().lower()
    if paid and paid_mode == "off":
        return {"allow": False, "reason": "paid fallback disabled", "action": "deny"}

    deny_above = _as_int(policy.get("deny_above_tokens"), 150000)
    deny_raw_above = _as_int(policy.get("deny_raw_above_tokens"), 30000)
    if paid:
        direct_max = _as_int(policy.get("paid_direct_max_tokens"), 5000)
        compact_above = _as_int(policy.get("paid_compact_above_tokens"), 5000)
    else:
        direct_max = _as_int(policy.get("direct_max_tokens"), 10000)
        compact_above = _as_int(policy.get("compact_above_tokens"), 10000)

    if approx_tokens > deny_above:
        return {"allow": False, "reason": "context too large", "action": "deny"}
    if approx_tokens > deny_raw_above:
        return {"allow": False, "reason": "context too large for direct fallback", "action": "deny"}
    if approx_tokens <= direct_max:
        return {"allow": True, "reason": "context within direct fallback threshold", "action": "direct"}
    if approx_tokens > compact_above:
        return {"allow": True, "reason": "context above compact threshold", "action": "compact"}
    return {"allow": True, "reason": "context within compact threshold", "action": "direct"}
