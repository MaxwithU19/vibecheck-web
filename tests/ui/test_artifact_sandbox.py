from __future__ import annotations

from typing import Any

import httpx
import pytest
from playwright.async_api import Browser, Page

SHA = "a" * 40
CLIENT_BASE_URL = "http://localhost:8000"
ARTIFACT_CSP = (
    "default-src 'none'; img-src data: blob:; style-src 'unsafe-inline'; "
    "script-src 'unsafe-inline'; font-src data:; connect-src 'none'; "
    "frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; "
    "frame-ancestors http://localhost:8000"
)


def _client(harness: Any) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=harness.app),
        base_url=CLIENT_BASE_URL,
    )


async def test_artifact_headers_prevent_escape_and_inject_bridge(ui_factory: Any) -> None:
    harness = await ui_factory()
    async with _client(harness) as client:
        response = await client.get("/artifacts/octocat/Hello-World/aaaaaaa/report.html")

    assert response.status_code == 200
    assert response.headers["content-type"] == "text/html; charset=utf-8"
    assert response.headers["content-security-policy"] == ARTIFACT_CSP
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["cross-origin-resource-policy"] == "same-origin"
    assert response.headers["cache-control"] == "public, max-age=300"
    assert response.headers["etag"].startswith('"')
    assert response.headers.get_list("set-cookie") == []
    assert "data-vibecheck-bridge" in response.text
    assert "vibecheck:clipboard:request" in response.text
    assert response.text.count("data-vibecheck-bridge") == 1


async def test_artifact_etag_match_returns_304_with_security_headers(
    ui_factory: Any,
) -> None:
    harness = await ui_factory()
    async with _client(harness) as client:
        first = await client.get("/artifacts/octocat/Hello-World/aaaaaaa/brief.html")
        cached = await client.get(
            "/artifacts/octocat/Hello-World/aaaaaaa/brief.html",
            headers={"If-None-Match": first.headers["etag"]},
        )

    assert cached.status_code == 304
    assert cached.content == b""
    assert cached.headers["content-security-policy"] == ARTIFACT_CSP
    assert cached.headers["x-content-type-options"] == "nosniff"
    assert cached.headers["referrer-policy"] == "no-referrer"
    assert cached.headers["etag"] == first.headers["etag"]


async def test_non_html_artifact_is_served_byte_for_byte(ui_factory: Any) -> None:
    harness = await ui_factory()
    async with _client(harness) as client:
        response = await client.get("/artifacts/octocat/Hello-World/aaaaaaa/prompt.md")

    assert response.status_code == 200
    assert response.headers["content-type"] == "text/markdown; charset=utf-8"
    assert (
        response.content
        == harness.bundle.artifacts[
            next(kind for kind in harness.bundle.artifacts if kind.value == "prompt.md")
        ]
    )
    assert "data-vibecheck-bridge" not in response.text


async def test_artifact_rejects_invalid_kind_sha_and_missing_summary(
    ui_factory: Any,
) -> None:
    harness = await ui_factory()
    async with _client(harness) as client:
        bad_kind = await client.get("/artifacts/octocat/Hello-World/aaaaaaa/evil.exe")
        bad_sha = await client.get("/artifacts/octocat/Hello-World/nothex/report.html")
        missing = await client.get("/artifacts/other/repository/aaaaaaa/report.html")

    assert bad_kind.status_code == 400
    assert bad_kind.headers["content-type"].startswith("text/html")
    assert "INVALID_ARTIFACT_KIND" in bad_kind.text
    assert bad_sha.status_code == 400
    assert "INVALID_SHA" in bad_sha.text
    assert missing.status_code == 404
    assert "ARTIFACT_NOT_FOUND" in missing.text


async def test_artifact_origin_uses_cross_origin_corp_with_single_ancestor(
    ui_factory: Any,
) -> None:
    harness = await ui_factory({"artifact_origin": "https://artifacts.example.test"})
    async with _client(harness) as client:
        response = await client.get("/artifacts/octocat/Hello-World/aaaaaaa/report.html")

    assert response.status_code == 200
    assert response.headers["cross-origin-resource-policy"] == "cross-origin"
    assert response.headers["content-security-policy"].endswith(
        "frame-ancestors http://localhost:8000"
    )
    assert "*" not in response.headers["content-security-policy"].split("frame-ancestors")[-1]


async def test_clipboard_bridge_works_inside_opaque_sandbox_and_rejects_bad_messages(
    browser: Browser,
    live_ui_server: Any,
) -> None:
    async with live_ui_server() as (harness, origin):
        context = await browser.new_context(
            viewport={"width": 1440, "height": 900},
            permissions=["clipboard-read", "clipboard-write"],
        )
        page = await context.new_page()
        await page.goto(
            f"{origin}/r/{harness.repo.owner}/{harness.repo.name}/aaaaaaa",
            wait_until="domcontentloaded",
        )
        frame = await _artifact_frame(page, "report.html")
        await frame.wait_for_function("typeof window.vibecheckCopy === 'function'")

        result = await frame.evaluate(
            "() => window.vibecheckCopy('clipboard bridge canary', 'request_1')"
        )
        assert result == {"ok": True, "reason": None}
        assert (
            await page.evaluate("() => navigator.clipboard.readText()") == "clipboard bridge canary"
        )

        await page.evaluate("() => navigator.clipboard.writeText('sentinel')")
        await frame.evaluate(
            """() => window.parent.postMessage({
              type: 'vibecheck:clipboard:request',
              v: 1,
              token: 'wrong-token',
              request_id: 'bad_token',
              text: 'must not copy'
            }, '*')"""
        )
        await page.evaluate(
            """() => window.postMessage({
              type: 'vibecheck:clipboard:request',
              v: 1,
              token: 'wrong-token',
              request_id: 'wrong_source',
              text: 'must not copy'
            }, '*')"""
        )
        await page.wait_for_timeout(100)
        assert await page.evaluate("() => navigator.clipboard.readText()") == "sentinel"
        await context.close()


async def test_clipboard_bridge_rate_limits_eleventh_request(
    browser: Browser,
    live_ui_server: Any,
) -> None:
    async with live_ui_server() as (harness, origin):
        context = await browser.new_context(
            permissions=["clipboard-read", "clipboard-write"],
        )
        page = await context.new_page()
        await page.goto(
            f"{origin}/r/{harness.repo.owner}/{harness.repo.name}/aaaaaaa",
            wait_until="domcontentloaded",
        )
        frame = await _artifact_frame(page, "report.html")
        await frame.wait_for_function("typeof window.vibecheckCopy === 'function'")

        results = await frame.evaluate(
            """() => Promise.all(
              Array.from({length: 11}, (_, index) =>
                window.vibecheckCopy(`rate-${index}`, `burst_${index}`)
              )
            )"""
        )

        assert any(result["reason"] == "rate_limited" for result in results)
        assert sum(result["ok"] for result in results) <= 10
        await context.close()


async def test_clipboard_bridge_enforces_size_and_shows_child_fallback_on_denial(
    browser: Browser,
    live_ui_server: Any,
) -> None:
    async with live_ui_server() as (harness, origin):
        context = await browser.new_context(viewport={"width": 1440, "height": 900})
        page = await context.new_page()
        await page.add_init_script(
            """Object.defineProperty(Navigator.prototype, 'clipboard', {
              configurable: true,
              get: () => ({
                writeText: () => Promise.reject(
                  new DOMException('Clipboard denied', 'NotAllowedError')
                )
              })
            });"""
        )
        await page.goto(
            f"{origin}/r/{harness.repo.owner}/{harness.repo.name}/aaaaaaa",
            wait_until="domcontentloaded",
        )
        frame = await _artifact_frame(page, "report.html")
        await frame.wait_for_function("typeof window.vibecheckCopy === 'function'")

        oversized = await frame.evaluate(
            "() => window.vibecheckCopy('x'.repeat(65537), 'too_large_1')"
        )
        invalid_type = await frame.evaluate("() => window.vibecheckCopy(42, 'invalid_type_1')")
        denied = await frame.evaluate("() => window.vibecheckCopy('fallback canary', 'fallback_1')")

        assert oversized == {"ok": False, "reason": "too_large"}
        assert invalid_type == {"ok": False, "reason": "invalid_text"}
        assert denied == {"ok": False, "reason": "permission_denied"}
        fallback = frame.locator("[data-vibecheck-fallback]")
        textarea = frame.locator("[data-vibecheck-fallback] textarea")
        assert await fallback.is_visible()
        assert await textarea.get_attribute("readonly") is not None
        assert await textarea.input_value() == "fallback canary"
        await context.close()


async def test_progress_page_redirects_to_result_after_sse_complete(
    browser: Browser,
    live_ui_server: Any,
) -> None:
    async with live_ui_server() as (harness, origin):
        context = await browser.new_context(viewport={"width": 1440, "height": 900})
        page = await context.new_page()
        errors: list[str] = []
        page.on(
            "console",
            lambda message: errors.append(message.text) if message.type == "error" else None,
        )
        page.on("pageerror", lambda error: errors.append(str(error)))

        await page.goto(f"{origin}/jobs/{harness.progress_job.job_id}")
        await page.wait_for_url("**/r/octocat/Hello-World/aaaaaaa", timeout=5000)

        assert await page.locator('[role="tab"]').count() == 3
        assert await page.locator('iframe[sandbox="allow-scripts"]').count() == 3
        assert errors == []
        await context.close()


async def test_viewer_tabs_switch_by_click_and_keyboard(
    browser: Browser,
    live_ui_server: Any,
) -> None:
    async with live_ui_server() as (harness, origin):
        context = await browser.new_context(viewport={"width": 1440, "height": 900})
        page = await context.new_page()
        await page.goto(
            f"{origin}/r/{harness.repo.owner}/{harness.repo.name}/aaaaaaa",
            wait_until="domcontentloaded",
        )

        map_tab = page.locator('#tab-map[role="tab"]')
        brief_tab = page.locator('#tab-brief[role="tab"]')
        map_panel = page.locator('[data-panel="map"]')
        brief_panel = page.locator('[data-panel="brief"]')

        await map_tab.click()
        assert await map_tab.get_attribute("aria-selected") == "true"
        assert await map_panel.is_visible()
        assert await brief_panel.is_hidden()

        await map_tab.focus()
        await page.keyboard.press("ArrowRight")
        assert await brief_tab.get_attribute("aria-selected") == "true"
        assert await brief_panel.is_visible()
        await context.close()


async def test_copy_action_uses_keyboard_accessible_textarea_fallback(
    browser: Browser,
    live_ui_server: Any,
) -> None:
    async with live_ui_server() as (harness, origin):
        context = await browser.new_context(viewport={"width": 1440, "height": 900})
        page = await context.new_page()
        await page.add_init_script(
            """Object.defineProperty(Navigator.prototype, 'clipboard', {
              configurable: true,
              get: () => undefined
            });"""
        )
        await page.goto(
            f"{origin}/r/{harness.repo.owner}/{harness.repo.name}/aaaaaaa",
            wait_until="domcontentloaded",
        )
        await page.locator('[data-copy-action="share"]').click()

        fallback = page.locator("[data-copy-fallback]")
        textarea = page.locator("#copy-fallback-text")
        assert await fallback.is_visible()
        assert await textarea.get_attribute("readonly") is not None
        assert await textarea.input_value() == f"{origin}/r/octocat/Hello-World/aaaaaaa"
        await context.close()


@pytest.mark.parametrize(("width", "height"), [(1440, 900), (390, 844)])
async def test_pages_have_no_overflow_and_aa_contrast_in_both_themes(
    browser: Browser,
    live_ui_server: Any,
    width: int,
    height: int,
) -> None:
    async with live_ui_server() as (harness, origin):
        context = await browser.new_context(viewport={"width": width, "height": height})
        page = await context.new_page()
        errors: list[str] = []
        page.on(
            "console",
            lambda message: errors.append(message.text) if message.type == "error" else None,
        )
        page.on("pageerror", lambda error: errors.append(str(error)))

        for path in (
            "/",
            f"/r/{harness.repo.owner}/{harness.repo.name}/aaaaaaa",
        ):
            await page.goto(f"{origin}{path}", wait_until="networkidle")
            assert await _has_horizontal_overflow(page) is False
            failing = await _low_contrast_text(page)
            assert failing == []

            await page.locator("[data-theme-toggle]").click()
            assert await page.locator("html").get_attribute("data-theme") == "dark"
            await page.reload(wait_until="networkidle")
            assert await page.locator("html").get_attribute("data-theme") == "dark"
            assert await _has_horizontal_overflow(page) is False
            failing = await _low_contrast_text(page)
            assert failing == []

            await page.locator("[data-theme-toggle]").click()
            assert await page.locator("html").get_attribute("data-theme") == "light"

        assert errors == []
        await context.close()


async def _artifact_frame(page: Page, kind: str) -> Any:
    locator = page.locator(f'iframe[data-artifact-kind="{kind}"]')
    await locator.wait_for(state="attached")
    handle = await locator.element_handle()
    assert handle is not None
    frame = await handle.content_frame()
    assert frame is not None
    return frame


async def _has_horizontal_overflow(page: Page) -> bool:
    return bool(
        await page.evaluate(
            """() => document.documentElement.scrollWidth > window.innerWidth ||
              document.body.scrollWidth > window.innerWidth"""
        )
    )


async def _low_contrast_text(page: Page) -> list[dict[str, Any]]:
    return await page.evaluate(
        """() => {
          const parseColor = (value) => {
            const match = value.match(/rgba?\\(([^)]+)\\)/);
            if (!match) return [0, 0, 0, 0];
            const parts = match[1].split(',').map((part) => parseFloat(part.trim()));
            return [parts[0], parts[1], parts[2], parts[3] ?? 1];
          };
          const luminance = ([red, green, blue]) => {
            const channels = [red, green, blue].map((channel) => {
              const value = channel / 255;
              return value <= 0.03928
                ? value / 12.92
                : Math.pow((value + 0.055) / 1.055, 2.4);
            });
            return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2];
          };
          const backgroundFor = (element) => {
            let current = element;
            while (current) {
              const color = parseColor(getComputedStyle(current).backgroundColor);
              if (color[3] > 0) return color;
              current = current.parentElement;
            }
            return [255, 255, 255, 1];
          };
          const failures = [];
          const elements = [...document.querySelectorAll('body *')];
          for (const element of elements) {
            if (['SCRIPT', 'STYLE', 'NOSCRIPT', 'IFRAME', 'TEXTAREA'].includes(element.tagName)) {
              continue;
            }
            const hasText = [...element.childNodes].some(
              (node) => node.nodeType === Node.TEXT_NODE && node.textContent.trim()
            );
            if (!hasText) continue;
            const style = getComputedStyle(element);
            const rect = element.getBoundingClientRect();
            if (
              style.display === 'none' ||
              style.visibility === 'hidden' ||
              parseFloat(style.opacity) === 0 ||
              rect.width === 0 ||
              rect.height === 0
            ) {
              continue;
            }
            const foreground = parseColor(style.color);
            const background = backgroundFor(element);
            const lighter = Math.max(luminance(foreground), luminance(background));
            const darker = Math.min(luminance(foreground), luminance(background));
            const ratio = (lighter + 0.05) / (darker + 0.05);
            if (ratio < 4.5) {
              failures.push({
                text: element.textContent.trim().slice(0, 60),
                ratio: Number(ratio.toFixed(2)),
                color: style.color,
                background: getComputedStyle(element).backgroundColor,
                className: element.className,
              });
            }
          }
          return failures;
        }"""
    )
