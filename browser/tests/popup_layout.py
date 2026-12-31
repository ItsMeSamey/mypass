"""Render the actual popup in isolated Chromium with simulated extension APIs."""
import os
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1] / "companion"
RESOURCES = {"popup.html", "popup.css", "popup.mjs", "fill.mjs", "generate.mjs", "launch.mjs"}


def serve(route):
    if route.request.url.startswith("https://popup.test/_favicon/?"):
        assert "private" not in route.request.url
        route.fulfill(path=ROOT / "mypass.png", content_type="image/png")
        return
    name = route.request.url.split("/")[-1]
    if name not in RESOURCES:
        route.abort()
        return
    mime = {"html": "text/html", "css": "text/css", "mjs": "text/javascript"}
    route.fulfill(path=ROOT / name, content_type=mime[name.split(".")[-1]])


with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path="/usr/bin/chromium")
    for mode, width, site in [("light", 368, False), ("dark", 320, True), ("dark", 368, False)]:
        page = browser.new_page(viewport={"width": width, "height": 600}, color_scheme=mode)
        page.route("**/*", serve)
        page.add_init_script("""
            window.chrome = {
              runtime:{getURL:path=>new URL(path,location.origin).href},
              permissions:{contains:async()=>true},
              scripting:{getRegisteredContentScripts:async()=>['isolated','main'].map(name=>({
                id:'mypass-passkey-'+name, js:['passkeys-'+name+'.js'],world:name.toUpperCase(),
                matches:['https://*/*'],runAt:'document_start'}))},
              tabs:{
                onUpdated:{addListener:listener=>window.updateTab=listener},
                query:async()=>[{id:1,favIconUrl:'https://accounts.example.org/private.ico',url:innerWidth===320?'https://accounts.example.org/private':'about:blank',
                  status:window.loaded?'complete':'loading'}]}
            }
        """)
        page.goto("https://popup.test/popup.html")
        page.wait_for_function("document.querySelector('#passkeyState').textContent==='On'", timeout=3000)
        assert not page.locator("#fill").is_visible()
        page.evaluate("window.loaded=true; window.updateTab(1,{status:'complete'})")
        if site:
            page.locator("#fill").wait_for(state="visible", timeout=3000)
            mark = page.locator("#siteIcon")
            page.wait_for_function("document.querySelector('#siteIcon img')?.naturalWidth > 0", timeout=3000)
            assert mark.locator("img").bounding_box()["width"] == 21
            page.evaluate("window.updateTab(1,{favIconUrl:'https://unrelated.example.net/icon'})")
            assert mark.inner_text() == "A"
        assert page.locator("#fill").is_visible() == site
        assert not page.locator("#preferences").is_visible()
        assert page.locator("#password").get_attribute("type") == "password"
        page.mouse.move(0, 0)
        destination = os.environ.get("MYPASS_RENDER_DIR")
        if destination:
            page.locator("body").screenshot(path=Path(destination) / f"popup-{mode}-{width}.png")
        page.click("#show")
        assert page.locator("#password").get_attribute("type") == "text"
        page.click("#again")
        assert page.locator("#password").get_attribute("type") == "password"
        page.click("#options")
        assert page.locator("#preferences").is_visible()
        page.locator("#size").press("End")
        assert page.locator("#lengthLabel").inner_text() == "64 characters"
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth && document.body.offsetHeight<=600")
        page.click("#options")
        assert not page.locator("#preferences").is_visible()
        if site:
            page.evaluate("document.getElementById('site').textContent='x'.repeat(63)+'.example.org'")
            assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
            page.evaluate("window.loaded=false; window.updateTab(1,{status:'loading'})")
            assert not page.locator("#fill").is_visible()
        page.close()
    browser.close()
    print("PASS popup light/dark, narrow width, hidden fill, reveal, reset, options and long domain")
