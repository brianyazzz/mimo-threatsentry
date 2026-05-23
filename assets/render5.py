import asyncio
from playwright.async_api import async_playwright

async def render():
    async with async_playwright() as p:
        browser = await p.chromium.launch()
        page = await browser.new_page(viewport={"width": 1200, "height": 800})
        await page.goto("file:///root/mimo-threatsentry/assets/test_results.html", wait_until="load")
        await page.wait_for_timeout(500)
        await page.screenshot(path="/root/mimo-threatsentry/assets/screenshots/05-validation.png", full_page=True)
        await browser.close()
        print("✅ 05-validation.png")

asyncio.run(render())
