"""Optional Chromium smoke test. Every request is fulfilled in memory."""
from pathlib import Path
from playwright.sync_api import sync_playwright

site = "https://login.example.test"
login = site + "/login"
form = '<form method=post action="/session"><input autocomplete=username>' \
       '<input type=password autocomplete=current-password><button>Sign in</button></form>'
mock = {"origin": site, "username": "synthetic-user", "password": "synthetic-value"}
script = Path("companion/fill.mjs").read_text()
function = "function login" + script.split("export function login")[1].split("function approve")[0]

with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path="/usr/bin/chromium")
    page = browser.new_page()
    page.route("**/*", lambda route: route.fulfill(body="<html></html>", content_type="text/html"))
    page.goto(login)
    page.set_content(form)
    probe = "args => (" + function + ")(...args)"
    assert page.evaluate(probe, [login, None])
    assert page.evaluate(probe, [login, mock])
    assert page.evaluate("() => document.querySelector('input[type=password]').value === 'synthetic-value'")
    assert page.url == login
    assert not page.evaluate(probe, [login, mock])
    for html in (form + form, form.replace("post", "get"), form.replace("/session", "https://other.test"),
                 form.replace("current-password", "new-password"), form.replace("type=password", "hidden type=password"),
                 form.replace("type=password", "readonly type=password"), form.replace("<button", "<button formaction=/other"),
                 form.replace("type=password", "style='opacity:0' type=password")):
        page.set_content(html)
        assert not page.evaluate(probe, [login, mock]), html
    page.set_content(form)
    assert not page.evaluate(probe, [login + "/different", mock])
    assert not page.evaluate(probe, [login, dict(mock, origin="https://other.test")])
    browser.close()
    print("PASS synthetic sign-in form and rejection cases")
