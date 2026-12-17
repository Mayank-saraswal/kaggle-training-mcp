"""Run from the repo root with Python Playwright and Chromium installed."""
import base64
import hashlib
import json
import secrets
import shutil
import subprocess
from urllib.parse import parse_qs, urlencode, urlsplit

from playwright.sync_api import sync_playwright


def digest(value):
    return base64.urlsafe_b64encode(hashlib.sha256(value.encode()).digest()).decode().rstrip("=")


# Ephemeral local credentials only. No outbound OAuth callback or Kaggle access.
bootstrap = """
import {createServer} from 'node:http';
import {server} from './api/index.js';
import {random} from './lib/security.js';
const env={MCP_OWNER_KEY:random(),BLOB_READ_WRITE_TOKEN:random()};
const app=createServer(server(env,async()=>{},async()=>{throw Error('offline')}));
app.listen(0,'127.0.0.1',()=>{
  env.MCP_BASE_URL='http://127.0.0.1:'+app.address().port;
  console.log(JSON.stringify([env.MCP_BASE_URL,env.MCP_OWNER_KEY]));
});
"""


def check():
    server = subprocess.Popen(["node", "--input-type=module", "-e", bootstrap],
                              stdout=subprocess.PIPE, text=True)
    try:
        base, key = json.loads(server.stdout.readline())
        callback = "https://chatgpt.com/connector_platform_oauth_redirect"
        state = secrets.token_urlsafe()
        query = urlencode(dict(client_id="chatgpt-" + digest(callback), redirect_uri=callback,
                               state=state, response_type="code", code_challenge_method="S256",
                               code_challenge=digest(secrets.token_urlsafe())))
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=shutil.which("chromium"))
            page = browser.new_page()
            page.route("https://chatgpt.com/**", lambda r: r.fulfill(body="callback intercepted"))
            page.goto(base + "/authorize?" + query)
            page.get_by_label("Gateway owner key").fill(key)
            with page.expect_response(lambda r: r.request.method == "POST") as event:
                page.get_by_role("button", name="Allow access").click()
            response = event.value
            headers = response.request.headers
            print("Browser POST", response.status, "origin", headers.get("origin"))
            assert headers.get("origin") == base
            assert "?" not in headers.get("referer", "")
            assert response.status == 303
            redirect = response.headers["location"]
            assert redirect.startswith(callback + "?")
            assert parse_qs(urlsplit(redirect).query)["state"] == [state]
            browser.close()
    finally:
        server.terminate()
        server.wait()


if __name__ == "__main__":
    check()
