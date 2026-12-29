from __future__ import annotations

import httpx
from fastapi import APIRouter

from app.config import Settings
from app.errors import AppError
from app.factory import create_app


async def test_factory_includes_routers_and_redacted_errors(settings: Settings) -> None:
    router = APIRouter()

    @router.get("/boom")
    async def boom() -> None:
        raise AppError("TEST_ERROR", "A fixed safe message.", 418)

    app = create_app(settings, extra_routers=(router,))
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.get("/boom")

    assert response.status_code == 418
    assert response.json() == {"error": {"code": "TEST_ERROR", "message": "A fixed safe message."}}
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert app.state.settings is settings
