from __future__ import annotations

import asyncio
from typing import Any

import pytest
from playwright.async_api import Browser, Dialog, Frame, Page

XSS_SCRIPT = (
    "<script>try{window.parent.document.body.dataset.pwned='1';alert(1);}catch(error){}</script>"
)

FORBIDDEN_SANDBOX_TOKENS = (
    "allow-same-origin",
    "allow-top-navigation",
    "allow-popups",
    "allow-forms",
    "allow-modals",
)


async def _frame_for(page: Page, kind: str) -> Frame:
    locator = page.locator(f'iframe[data-artifact-kind="{kind}"]')
    await locator.wait_for(state="attached")
    handle = await locator.element_handle()
    assert handle is not None
    frame = await handle.content_frame()
    assert frame is not None
    await frame.wait_for_load_state("domcontentloaded")
    return frame


async def test_live_viewer_three_tabs_strict_sandbox_and_clipboard(
    browser: Browser,
    live_e2e_server: Any,
) -> None:
    async with live_e2e_server() as harness:
        context = await browser.new_context(
            viewport={"width": 1440, "height": 900},
            permissions=["clipboard-read", "clipboard-write"],
            color_scheme="light",
        )
        page = await context.new_page()
        console_errors: list[str] = []
        page_errors: list[str] = []
        failed_requests: list[str] = []
        dialogs: list[str] = []
        page.on(
            "console",
            lambda message: (
                console_errors.append(message.text) if message.type == "error" else None
            ),
        )
        page.on("pageerror", lambda error: page_errors.append(str(error)))
        page.on("requestfailed", lambda request: failed_requests.append(request.url))

        async def record_dialog(dialog: Dialog) -> None:
            dialogs.append(dialog.message)
            await dialog.dismiss()

        page.on("dialog", lambda dialog: asyncio.create_task(record_dialog(dialog)))

        await page.goto(
            f"{harness.origin}/r/octocat/Hello-World/aaaaaaa",
            wait_until="networkidle",
        )

        assert await page.locator('[role="tab"]').count() == 3
        iframe_locator = page.locator("iframe")
        assert await iframe_locator.count() == 3
        for index in range(3):
            sandbox = await iframe_locator.nth(index).get_attribute("sandbox")
            assert sandbox == "allow-scripts"
            for token in FORBIDDEN_SANDBOX_TOKENS:
                assert token not in (sandbox or "")

        loaded_frames: list[Frame] = []
        for kind in ("map", "brief", "report"):
            await page.locator(f'[data-tab="{kind}"]').click()
            frame = await _frame_for(page, f"{kind}.html")
            await frame.wait_for_function("typeof window.vibecheckCopy === 'function'")
            loaded_frames.append(frame)

        report_frame = loaded_frames[-1]
        state = await report_frame.evaluate(
            """() => {
              let parentReadable = false;
              try {
                parentReadable = Boolean(window.parent.document.title);
              } catch (error) {
                parentReadable = false;
              }
              return {
                parentReadable,
                hasClipboardBridge: typeof window.vibecheckCopy === 'function',
              };
            }"""
        )
        assert state == {"parentReadable": False, "hasClipboardBridge": True}
        assert await page.evaluate(
            """() => ({
              pwned: document.body.dataset.pwned || null,
              viewerXss: window.__viewerXss || null,
            })"""
        ) == {"pwned": None, "viewerXss": None}

        result = await report_frame.evaluate(
            "() => window.vibecheckCopy('clipboard-redteam-canary', 'e2e_1')"
        )
        assert result == {"ok": True, "reason": None}
        assert (
            await page.evaluate("() => navigator.clipboard.readText()")
            == "clipboard-redteam-canary"
        )

        content = await page.content()
        assert XSS_SCRIPT not in content
        assert "&lt;script&gt;" in content
        assert dialogs == []
        assert page_errors == []
        assert console_errors == []
        assert failed_requests == []
        await context.close()


@pytest.mark.parametrize(("width", "height"), [(1440, 900), (390, 844)])
async def test_live_landing_and_viewer_have_no_overflow_and_aa_contrast(
    browser: Browser,
    live_e2e_server: Any,
    width: int,
    height: int,
) -> None:
    async with live_e2e_server() as harness:
        context = await browser.new_context(
            viewport={"width": width, "height": height},
            color_scheme="light",
        )
        page = await context.new_page()
        console_errors: list[str] = []
        page.on(
            "console",
            lambda message: (
                console_errors.append(message.text) if message.type == "error" else None
            ),
        )

        await page.goto(f"{harness.origin}/", wait_until="networkidle")
        assert await page.locator("#repo-url").is_visible()
        assert await page.locator("[data-demo-repo]").count() == 3

        for path in ("/", "/r/octocat/Hello-World/aaaaaaa"):
            await page.goto(f"{harness.origin}{path}", wait_until="networkidle")
            for theme in ("light", "dark"):
                if theme == "dark":
                    await page.locator("[data-theme-toggle]").click()
                assert await page.locator("html").get_attribute("data-theme") == theme
                assert await _has_overflow(page) is False
                failures = await _low_contrast_text(page)
                assert failures == []
                if theme == "dark":
                    await page.locator("[data-theme-toggle]").click()

        assert console_errors == []
        await context.close()


async def _has_overflow(page: Page) -> bool:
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
