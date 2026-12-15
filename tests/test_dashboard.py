"""Web dashboard serving (Tahap 11): the static single-page app, its security headers and the
API behaviours the dashboard depends on."""
import re
from pathlib import Path

from fastapi.testclient import TestClient

from tests.conftest import login
from tests.test_security import _app

STATIC = Path(__file__).resolve().parents[1] / "static"


def test_index_served_without_auth_and_holds_no_data(settings):
    app = _app(settings)
    with TestClient(app) as client:
        r = client.get("/")
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/html")
        assert r.headers["cache-control"] == "no-cache"
        body = r.text
        assert '<script type="module" src="/static/js/app.js">' in body
        # the shell is static: no inline script or style (CSP forbids both) and no data
        assert not re.search(r"<script(?![^>]*\bsrc=)", body)
        assert "<style" not in body and " style=" not in body


def test_security_headers_on_dashboard(settings):
    app = _app(settings)
    with TestClient(app) as client:
        r = client.get("/")
        csp = r.headers["content-security-policy"]
        for directive in ("default-src 'self'", "script-src 'self'", "style-src 'self'", "frame-ancestors 'none'",
                          "object-src 'none'", "base-uri 'none'"):
            assert directive in csp
        assert "unsafe-inline" not in csp and "unsafe-eval" not in csp
        assert r.headers["x-frame-options"] == "DENY"
        assert r.headers["x-content-type-options"] == "nosniff"


def test_static_assets_and_manifest(settings):
    app = _app(settings)
    with TestClient(app) as client:
        for path, ctype in (("/static/js/app.js", "text/javascript"), ("/static/css/nexus.css", "text/css"),
                            ("/static/images/icon.svg", "image/svg+xml")):
            r = client.get(path)
            assert r.status_code == 200, path
            assert r.headers["content-type"].startswith(ctype), (path, r.headers["content-type"])
            # regression: without it browsers kept the old page scripts after an update + restart
            assert r.headers["cache-control"] == "no-cache", path
            assert client.get(path, headers={"If-None-Match": r.headers["etag"]}).status_code == 304
        m = client.get("/manifest.webmanifest")
        assert m.status_code == 200 and m.headers["content-type"].startswith("application/manifest+json")
        assert m.json()["start_url"] == "/"
        # path traversal out of the static directory is refused
        assert client.get("/static/../app.py").status_code == 404
        assert client.get("/static/%2e%2e/app.py").status_code == 404


def test_every_page_module_is_shipped():
    app_js = (STATIC / "js" / "app.js").read_text()
    pages = re.findall(r'import\("\./pages/([a-z]+\.js)"\)', app_js)
    assert len(pages) >= 12
    for p in pages:
        assert (STATIC / "js" / "pages" / p).is_file(), p


def test_frontend_never_uses_html_injection_sinks():
    """All data is rendered via textContent/attributes; HTML sinks would turn device names,
    SSIDs or camera errors into an XSS vector."""
    for f in (STATIC / "js").rglob("*.js"):
        code = "\n".join(line for line in f.read_text().splitlines() if not line.lstrip().startswith("//"))
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
            assert sink not in code, f"{f.name} uses {sink}"


def test_onvif_camera_auth_failure_is_not_a_nexus_401(settings):
    """A camera rejecting its credentials must not look like an expired NEXUS session (the dashboard
    logs the user out on 401)."""
    from cameras.onvif_manager import OnvifAuthError

    app = _app(settings)
    with TestClient(app) as client:
        login(client, app)

        async def rejected(camera_id):
            raise OnvifAuthError("NotAuthorized")
        app.state.camera_manager.onvif_query = rejected
        r = client.post("/api/cameras/1/onvif")
        assert r.status_code == 424
        assert "camera rejected the credentials" in r.json()["detail"]
        assert client.get("/api/auth/me").status_code == 200     # still logged in
