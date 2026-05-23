import asyncio
from playwright.async_api import async_playwright

FILES = [
    ("hero.html", "01-hero-overview.png"),
    ("cli_demo.html", "02-cli-demo.png"),
    ("architecture.html", "03-architecture.png"),
    ("token_usage.html", "04-token-usage.png"),
]

async def render():
    async with async_playwright() as p:
        browser = await p.chromium.launch()
        for src, dst in FILES:
            page = await browser.new_page(viewport={"width": 1200, "height": 800})
            await page.goto(f"file:///root/mimo-threatsentry/assets/{src}", wait_until="load")
            await page.wait_for_timeout(500)
            await page.screenshot(path=f"/root/mimo-threatsentry/assets/screenshots/{dst}", full_page=True)
            await page.close()
            print(f"✅ {dst}")
        await browser.close()

asyncio.run(render())
