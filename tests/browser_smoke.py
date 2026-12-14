"""Exercise the built tool at a project subpath in Chromium, with offline captures and simulated DoH resolvers."""
import os
import base64
import json
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
from urllib.parse import urlparse, parse_qs
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
CONFIG = json.loads((ROOT / "web" / "config.json").read_text())


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def qname(dns_param):
    raw = base64.urlsafe_b64decode(dns_param + "=" * (-len(dns_param) % 4))
    i, labels = 12, []
    while raw[i]:
        labels.append(raw[i + 1:i + 1 + raw[i]].decode())
        i += raw[i] + 1
    return ".".join(labels).lower(), raw[12:i + 5]


def response(question, ip=None, rcode=0):
    header = bytes([0, 0, 0x81, 0x80 | rcode, 0, 1, 0, 1 if ip else 0, 0, 0, 0, 0])
    answer = bytes([0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, *map(int, ip.split("."))]) if ip else b""
    return header + question + answer


def fake_resolvers(page, forwarded):
    """CIRA refuses browser requests; Cloudflare blocks 'bad.example' with 0.0.0.0; Quad9 with NXDOMAIN."""
    urls = {r["url"]: r["id"] for r in CONFIG["resolvers"]}

    def handle(route):
        url = route.request.url
        if "127.0.0.1" in url:
            return route.continue_()
        if url.endswith("/api/shieldcheck/compare"):
            headers = {"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "content-type", "Access-Control-Allow-Methods": "POST"}
            if route.request.method == "OPTIONS":
                return route.fulfill(status=204, headers=headers)
            body = route.request.post_data_json
            forwarded.append(body)
            name = body["domain"]
            question = b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + bytes([0,0,1,0,1])
            wire = base64.b64encode(response(question, "198.51.100.8")).decode()
            return route.fulfill(status=200, headers=headers, json={"domain": name, "answers": dict.fromkeys(urls.values(), wire)})
        base = url.split("?")[0]
        rid = urls.get(base)
        if not rid:
            return route.abort()
        if rid.startswith("cira"):
            return route.abort("failed")  # simulate an unreadable cross-origin reply
        name, question = qname(parse_qs(urlparse(url).query)["dns"][0])
        bad = name == "bad.example"
        if rid == "cloudflare-security" and bad:
            body = response(question, "0.0.0.0")
        elif rid == "quad9" and bad:
            body = response(question, rcode=3)
        else:
            body = response(question, "198.51.100.7")
        route.fulfill(status=200, body=body, headers={"Content-Type": "application/dns-message", "Access-Control-Allow-Origin": "*"})
    page.route("**/*", handle)


def main():
    screenshots = ROOT / "browser-checks"
    screenshots.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as temporary:
        site = Path(temporary) / "shieldcheck"
        shutil.copytree(ROOT / "dist", site)
        shutil.rmtree(site / "data", ignore_errors=True)
        for now in ("2026-11-23T12:00:00Z", "2026-11-23T18:00:00Z"):
            subprocess.run(["node", str(ROOT / "scripts/capture.mjs"), "--fixtures", str(ROOT / "tests/fixtures/sim"),
                            "--cache", str(Path(temporary) / "cache"), "--out", str(site / "data"), "--now", now],
                           check=True, capture_output=True)
        server = ThreadingHTTPServer(("127.0.0.1", 0), partial(QuietHandler, directory=temporary))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH"))
                page = browser.new_page(viewport={"width": 1280, "height": 1000})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                forwarded = []
                fake_resolvers(page, forwarded)
                page.goto(f"http://127.0.0.1:{server.server_port}/shieldcheck/")
                page.wait_for_selector("#scoreboard .bars")

                assert page.locator("#capture option").count() == 2
                assert "Checked" in page.locator("#capture-note").inner_text()
                assert page.locator("#scoreboard .track").count() == len([r for r in CONFIG["resolvers"] if r.get("baseline")])
                assert "25 URLhaus names tested" in page.locator("#score-lede").inner_text()
                assert not urlparse(page.url).query
                assert "1 control blocked" in page.locator("#scoreboard").inner_text()
                assert page.locator("#domains tbody tr").count() == 25
                assert page.locator("#domains a").count() == 0, "threat domains must not be links"

                assert "16 of 22" in page.inner_text("#agreement")
                assert "1 with a failed" in page.inner_text("#coverage")
                assert "2 without an unfiltered" in page.inner_text("#coverage")
                assert "How much overlap" in page.inner_text("#contrast")
                page.locator("#breakdown button").nth(1).click()
                assert page.locator("#domains tbody tr").count() == 16
                page.locator("#coverage button").click()
                assert page.locator("#domains tbody tr").count() == 3
                page.select_option("#feed", "control")
                page.locator("#pair-bars button").nth(3).click()
                assert page.locator("#domains tbody tr").count() > 0
                assert ".test" not in page.inner_text("#domains")
                page.select_option("#feed", "urlhaus")
                assert "12 of 22" in page.inner_text("#pair-summary")
                page.locator("#pair-bars button").nth(1).click()
                assert page.locator("#domains tbody tr").count() == 6
                assert "CIRA Protected only" in page.inner_text("#domain-scope")
                link = page.get_attribute("#share-pair","href")
                assert "capture=2026-11-23T18" in link and "feed=urlhaus" in link
                page.select_option("#right","cira-protected")
                assert page.input_value("#left")=="quad9"
                page.select_option("#right","cira-family")
                assert "CIRA Family" in page.inner_text("#pair-summary")
                assert not forwarded
                page.select_option("#filter", "missed")
                assert page.locator("#domains tbody tr").count() == 4
                page.select_option("#filter", "controls")
                assert page.locator("#domains tbody tr").count() == len(CONFIG["controls"])
                page.select_option("#filter", "all")
                page.fill("#search", "payload1")
                assert page.locator("#domains tbody tr").count() == 2  # payload1 and payload10

                page.select_option("#capture", "2026-11-23T12")
                page.wait_for_function("location.search.includes('capture=2026-11-23T12')")

                page.select_option("#capture", "2026-11-23T18")
                page.wait_for_function("!new URL(location.href).searchParams.has('capture')")

                # A failed or late request cannot relabel the currently displayed measurement.
                delayed=[]
                page.route("**/captures/2026-11-23T12.json",lambda route:delayed.append(route))
                page.select_option("#capture","2026-11-23T12")
                page.wait_for_function("document.querySelector('#saved').disabled")
                for _ in range(200):
                    if delayed:break
                    page.wait_for_timeout(25)
                assert delayed
                delayed.pop().fulfill(status=503,body="")
                page.wait_for_function("document.querySelector('#capture-note').textContent.includes('Still showing')")
                assert page.input_value("#capture")=="2026-11-23T18"
                page.select_option("#capture","2026-11-23T12")
                for _ in range(200):
                    if delayed:break
                    page.wait_for_timeout(25)
                assert delayed
                page.select_option("#capture","2026-11-23T18")
                page.wait_for_function("document.querySelector('#capture-note').textContent.startsWith('Checked')")
                delayed.pop().continue_()
                page.wait_for_load_state('networkidle')
                assert not urlparse(page.url).query
                assert page.input_value("#capture")=="2026-11-23T18"

                # Live check: CIRA unreachable from the browser, others classify.
                page.fill("#live-input", "bad.example\nhttps://good.example/login\nnot a domain!!")
                page.click("#live-form button[type=submit]")
                page.wait_for_function("document.querySelector('#live-status').textContent.startsWith('Checked')")
                status = page.locator("#live-status").inner_text()
                assert "Skipped 1" in status, status
                direct = page.locator("#result-direct")
                assert direct.locator("article").count() == 2
                assert direct.locator("article").first.locator("summary .blocked").count() == 2
                assert direct.locator("article").last.locator("summary .allowed").count() == 3
                assert direct.locator("article").last.locator("summary .error").count() == 2
                assert "CORS" in direct.inner_text()
                assert not forwarded

                page.click('[data-sample="cira.ca"]')
                assert "Saved measurement" in page.locator("#result-saved").inner_text()
                assert not forwarded
                page.fill("#live-input", "https://www.google.com/private?key=x")
                assert not page.locator("#result-saved").count()
                page.click("#live-form button[type=submit]")
                direct.locator("summary").first.click()
                assert "cannot tell" in direct.inner_text()
                assert not forwarded
                evidence = page.locator("#evidence")
                assert evidence.locator(".gap").count() == 2
                assert "Browser could not read" in evidence.inner_text()
                assert "2026" in evidence.locator(".gap").first.locator("dd").nth(1).inner_text()
                assert "No relay result" in evidence.inner_text()
                page.click("#retry-relay")
                assert page.inner_text("#relay-names") == "www.google.com"
                page.keyboard.press("Escape")
                assert not forwarded and not page.is_visible("#relay-dialog")
                page.click("#relay")
                page.click("#relay-confirm")
                relay = page.locator("#result-relay")
                relay.locator("summary").first.click()
                assert "198.51.100.8" in relay.inner_text()
                assert relay.locator("summary .allowed").count() == 5
                assert direct.locator("summary .error").count() == 2
                assert forwarded == [{"domain": "www.google.com"}]
                assert "Resolves" in evidence.locator(".gap").first.locator("dd").last.inner_text()
                assert "Browser could not read" in evidence.inner_text()
                assert "google" not in page.url and "private" not in page.url

                page.screenshot(path=str(screenshots / "desktop.png"), full_page=True)
                page.set_viewport_size({"width": 390, "height": 844})
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
                page.screenshot(path=str(screenshots / "mobile.png"), full_page=True)
                page.set_viewport_size({"width": 320, "height": 720})
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
                page.click("#live-clear")
                assert not page.locator("#live article").count()
                assert not page.is_visible("#evidence")
                assert not page.inner_text("#relay-names")
                page.fill("#live-input", "not a name")
                page.click("#relay")
                assert "at least one" in page.locator("#live-status").inner_text()
                assert len(forwarded) == 1
                page.goto(link)
                page.wait_for_selector("#pair-bars button")
                assert page.input_value("#feed")=="urlhaus"
                assert page.input_value("#right")=="quad9"
                assert page.input_value("#capture")=="2026-11-23T18"
                page.goto(link.replace("2026-11-23T18","2000-01-01T00"))
                page.wait_for_function("document.querySelector('#archive-note').textContent.includes('unavailable')")
                assert len(forwarded)==1
                fixtures = Path(temporary) / "controls"
                fixtures.mkdir()
                shutil.copyfile(ROOT / "tests/fixtures/sim/answers.json", fixtures / "answers.json")
                subprocess.run(["node", str(ROOT / "scripts/capture.mjs"), "--fixtures", str(fixtures),
                                "--cache", str(fixtures), "--out", str(site / "data"), "--now", "2026-11-24T00:00:00Z"],
                               check=True, capture_output=True)
                page.goto(f"http://127.0.0.1:{server.server_port}/shieldcheck/")
                page.wait_for_selector("#pair-bars button")
                assert "Familiar sites only" in page.inner_text("#capture-note")
                assert "familiar sites tested" in page.inner_text("#score-lede")
                assert page.input_value("#feed") == "control"
                assert page.locator("#domains tbody tr").count() == len(CONFIG["controls"])
                assert not page.is_visible("#speed-title")
                assert not errors, errors
                browser.close()
            print("Browser checks passed: subpath, captures, scoreboard, filters, safe text, live check and mobile layout")
        finally:
            server.shutdown()


if __name__ == "__main__":
    main()
