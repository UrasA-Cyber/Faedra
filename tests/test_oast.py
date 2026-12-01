"""OAST / Interactsh integration tests."""
from core.oast import create_client, LocalOASTFallback


def test_fallback_when_no_interactsh():
    client = create_client()
    # Either InteractshClient (if installed) or LocalOASTFallback
    session = client.generate_url(tag="test")
    assert session.domain
    assert session.correlation_id


def test_local_fallback():
    client = LocalOASTFallback()
    s = client.generate_url()
    assert "local-" in s.correlation_id
    assert s.provider == "local"