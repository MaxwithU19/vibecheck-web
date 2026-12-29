from __future__ import annotations

from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _readme() -> str:
    return (PROJECT_ROOT / "README.md").read_text(encoding="utf-8")


def test_readme_documents_one_click_render_deploy() -> None:
    text = _readme()
    assert "## Deploy to Render" in text
    assert "https://render.com/deploy?repo=https://github.com/MaxwithU19/vibecheck-web" in text
    assert "vibecheck-web" in text
    assert "vibecheck-worker" in text
    assert "vibecheck-kv" in text
    assert "vibecheck-cleanup" in text
    assert "alembic upgrade head" in text
    assert "GITHUB_TOKEN" in text


def test_readme_documents_custom_artifact_origin() -> None:
    text = _readme()
    assert "ARTIFACT_ORIGIN" in text
    assert "Custom `ARTIFACT_ORIGIN` setup" in text
    assert 'sandbox="allow-scripts"' in text
    assert "frame-ancestors" in text


def test_readme_documents_all_mcp_clients() -> None:
    text = _readme()
    assert "Streamable HTTP MCP" in text
    for client in ("Claude Code", "Cursor", "OpenCode", "Windsurf"):
        assert client in text
    assert "POST https://<your-service>.onrender.com/mcp" in text
    assert '"type": "http"' in text
    assert '"serverUrl"' in text
    assert '"mcp": {' in text


def test_readme_includes_architecture_security_and_local_dev() -> None:
    text = _readme()
    assert "## Architecture" in text
    assert "```mermaid" in text
    assert "## Security model" in text
    assert "## Local development" in text
    assert "docker compose up --build" in text
    assert "python3 -m pytest tests -q" in text
    assert "python3 -m ruff check ." in text
