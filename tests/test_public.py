"""Public behaviour tests for channel-bound tokens."""

from chanbind import (
    bind_token,
    binding_batch,
    channel_fingerprint,
    check_binding,
    revoke_on_change,
)


def _channel(session_id: str = "sess-1") -> dict:
    return {
        "subject": "alice",
        "peer": "10.0.0.7",
        "port": 443,
        "session_id": session_id,
        "epoch": 4,
        "transport": "tls",
        "cert_fp": "AA:BB:CC",
        "declared_alg": "sha256",
    }


def _claims() -> dict:
    return {"sub": "alice", "jti": "tok-1", "iat": 100, "exp": 200}


def test_channel_fingerprint_is_complete_and_stable() -> None:
    channel = _channel()
    fingerprint = channel_fingerprint(channel)

    assert fingerprint.startswith("sha256:")
    digest = fingerprint.split(":", 1)[1]
    assert len(digest) == 64
    assert fingerprint == channel_fingerprint(dict(channel))
    assert fingerprint != channel_fingerprint(_channel(session_id="sess-2"))


def test_bind_token_persists_binding() -> None:
    channel = _channel()
    claims = bind_token(_claims(), channel)

    assert "binding" in claims
    assert claims["binding"]["fp"] == channel_fingerprint(channel)
    assert claims["binding"]["epoch"] == channel["epoch"]


def test_check_binding_accepts_live_channel_and_rejects_other() -> None:
    channel = _channel()
    claims = bind_token(_claims(), channel)

    assert check_binding(claims, channel) is True
    assert check_binding(claims, _channel(session_id="sess-2")) is False


def test_revoke_on_change_invalidates_bound_token() -> None:
    old_channel = _channel()
    new_channel = _channel(session_id="sess-2")
    claims = {
        **_claims(),
        "binding": {
            "fp": channel_fingerprint(old_channel),
            "epoch": old_channel["epoch"],
        },
    }
    store = {
        "subjects": {
            "alice": {
                "fp": channel_fingerprint(old_channel),
                "generation": 1,
                "tokens": {"tok-1": claims},
            }
        }
    }

    result = revoke_on_change(
        store,
        "alice",
        channel_fingerprint(new_channel),
        150,
    )

    assert result["changed"] is True
    assert claims.get("revoked") is True
    assert check_binding(claims, old_channel) is False


def test_binding_batch_keeps_requests_independent() -> None:
    first_channel = _channel()
    second_channel = _channel(session_id="sess-2")
    claims = {
        **_claims(),
        "binding": {
            "fp": channel_fingerprint(first_channel),
            "epoch": first_channel["epoch"],
        },
    }
    requests = [
        {"claims": claims, "channel": first_channel},
        {"claims": claims, "channel": second_channel},
    ]

    result = binding_batch(requests, {"subjects": {}}, 150)

    assert result["results"] == [True, False]
    assert result["accepted"] == 1
    assert result["rejected"] == 1