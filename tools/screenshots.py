"""Скриншоты интерфейса для документации и проверки вёрстки.

Запускается против уже работающего сервиса:

    .venv/bin/python tools/screenshots.py --url http://127.0.0.1:8080 --out docs/

Требует playwright:  .venv/bin/python -m playwright install chromium
"""

from __future__ import annotations

import argparse
import asyncio
from pathlib import Path

from playwright.async_api import async_playwright

VARIANTS = [
    ("classic", "light", 1400, 1000, "ui-classic-light.png"),
    ("classic", "dark", 1400, 1000, "ui-classic-dark.png"),
    ("compact", "light", 1400, 1000, "ui-compact-light.png"),
    ("compact", "dark", 1400, 1000, "ui-compact-dark.png"),
    ("classic", "light", 760, 900, "ui-narrow.png"),
]


async def main() -> int:
    parser = argparse.ArgumentParser(description="Скриншоты CertWatch")
    parser.add_argument("--url", default="http://127.0.0.1:8080")
    parser.add_argument("--out", default="docs")
    args = parser.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    async with async_playwright() as pw:
        browser = await pw.chromium.launch()
        for preset, theme_name, width, height, filename in VARIANTS:
            context = await browser.new_context(
                viewport={"width": width, "height": height}, device_scale_factor=2
            )
            host = args.url.rstrip("/")
            await context.add_cookies(
                [
                    {"name": "cw_preset", "value": preset, "url": host},
                    {"name": "cw_theme", "value": theme_name, "url": host},
                ]
            )
            page = await context.new_page()
            await page.goto(f"{host}/", wait_until="networkidle")
            await page.wait_for_timeout(2000)
            await page.screenshot(path=str(out / filename), full_page=True)
            rows = await page.locator(".cw-row").count()
            print(f"{filename}: {width}x{height}, строк {rows}")
            await context.close()

        # Карточка площадки (диалог)
        context = await browser.new_context(viewport={"width": 1400, "height": 1000}, device_scale_factor=2)
        page = await context.new_page()
        await page.goto(f"{args.url.rstrip('/')}/", wait_until="networkidle")
        await page.wait_for_timeout(2000)
        if await page.locator(".cw-row").count():
            await page.locator(".cw-row").first.click()
            await page.wait_for_timeout(900)
            await page.screenshot(path=str(out / "ui-dialog.png"), full_page=True)
            print("ui-dialog.png: карточка площадки")
        await context.close()
        await browser.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
