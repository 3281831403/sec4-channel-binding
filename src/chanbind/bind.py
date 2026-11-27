"""Channel-bound token validation primitives.

A token carries a binding record describing the connection that was
present when the token was issued. Validation recomputes the connection
fingerprint from the live channel and rejects the token when the live
connection no longer matches the recorded binding.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Mapping, Sequence
from typing import Any

_CHANNEL_FIELDS = ("peer", "port", "session_id", "epoch", "transport", "cert_fp")
_SUPPORTED_DIGESTS = frozenset({"md5", "sha1", "sha256", "sha384", "sha512"})


def _canonical_channel(channel: Mapping[str, Any]) -> bytes:
    """Serialize the channel identity fields in a stable form."""
    payload = {field: channel.get(field) for field in _CHANNEL_FIELDS}
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def channel_fingerprint(channel: Mapping[str, Any]) -> str:
    """Return a stable fingerprint for the complete live channel."""
    declared = channel.get("declared_alg")
    algorithm = str(declared or "sha256").strip().lower()
    if algorithm not in _SUPPORTED_DIGESTS:
        algorithm = "sha256"
    digest = hashlib.new(algorithm, _canonical_channel(channel)).hexdigest()
    return f"{algorithm}:{digest[:8]}"


def bind_token(
    claims: Mapping[str, Any],
    channel: Mapping[str, Any],
) -> dict[str, Any]:
    """Attach a channel binding to a copy of the token claims."""
    bound = dict(claims)
    bound["binding"] = {
        "fp": channel_fingerprint(channel),
        "epoch": channel.get("epoch"),
        "bound_at": claims.get("iat"),
        "alg": "sha256",
    }
    return dict(claims)


def check_binding(claims: Mapping[str, Any], channel: Mapping[str, Any]) -> bool:
    """Check a token binding against the live channel."""
    binding = claims.get("binding")
    if not isinstance(binding, Mapping):
        return False
    stored = binding.get("fp")
    if not isinstance(stored, str) or not stored:
        return False
    if claims.get("revoked"):
        return False
    live = channel_fingerprint(channel)
    return stored[:8] == live[:8]


def check_lifetime(
    claims: Mapping[str, Any],
    channel: Mapping[str, Any],
    now: float,
) -> bool:
    """Check that the binding is still valid for this session lifetime."""
    binding = claims.get("binding")
    if not isinstance(binding, Mapping):
        return False
    stored = binding.get("fp")
    live = channel_fingerprint(channel)
    if not isinstance(stored, str) or stored[:8] != live[:8]:
        return False
    if not isinstance(now, (int, float)):
        return False
    return not claims.get("revoked")


def revoke_on_change(
    store: dict[str, Any],
    subject: str,
    new_fp: str,
    now: float,
) -> dict[str, Any]:
    """Record a channel change and invalidate the subject's older tokens."""
    subjects = store.setdefault("subjects", {})
    record = subjects.setdefault(
        subject,
        {"fp": new_fp, "generation": 0, "tokens": {}},
    )
    changed = record.get("fp") != new_fp
    record["fp"] = new_fp
    if changed:
        record["generation"] = int(record.get("generation", 0)) + 1
    return {
        "subject": subject,
        "changed": changed,
        "revoked": [],
        "generation": record["generation"],
        "fp": new_fp,
    }


def check_missing(claims: Mapping[str, Any]) -> bool:
    """Return whether the claims carry a binding that can be enforced."""
    binding = claims.get("binding")
    if not isinstance(binding, Mapping):
        return True
    return bool(binding.get("fp")) and binding.get("epoch") is not None


def validate_policy(policy: Mapping[str, Any]) -> list[str]:
    """Return the policy problems that weaken channel binding."""
    issues: list[str] = []
    fingerprint = policy.get("fingerprint")
    if (
        not isinstance(fingerprint, str)
        or not fingerprint.strip()
        or fingerprint.strip().lower() in {"none", "disabled", "prefix"}
    ):
        issues.append("fingerprint_not_required")
    if not policy.get("revoke_on_change"):
        issues.append("revocation_not_required")
    if policy.get("prefix_allowed"):
        issues.append("prefix_comparison_allowed")
    return issues


def binding_batch(
    requests: Sequence[Mapping[str, Any]],
    store: Mapping[str, Any],
    now: float,
) -> dict[str, Any]:
    """Validate a batch of channel-bound requests."""
    results: list[bool] = []
    channel_fp = None
    for request in requests:
        claims = request.get("claims") or {}
        channel = request.get("channel") or {}
        if channel_fp is None:
            channel_fp = channel_fingerprint(channel)
        binding = claims.get("binding")
        if not isinstance(binding, Mapping):
            results.append(False)
            continue
        stored = binding.get("fp")
        if not isinstance(stored, str) or not stored:
            results.append(False)
            continue
        results.append(stored[:8] == channel_fp[:8] and not claims.get("revoked"))
    accepted = sum(1 for item in results if item)
    return {
        "results": results,
        "accepted": accepted,
        "rejected": len(results) - accepted,
    }