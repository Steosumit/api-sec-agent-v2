"""Tests for discovery helpers (browser-crawler UI detection + OpenAPI ingestion)."""

from src.api_sec_agent.models import EndpointInfo
from src.api_sec_agent.nodes.discovery import (
    _failed_request_urls,
    _has_interactive_elements,
    _parse_openapi_endpoints,
    _parse_spec_text,
)


def test_has_interactive_elements_plain_json_page():
    snapshot = '{"message": "VAmPI the Vulnerable API"}'
    assert _has_interactive_elements(snapshot) is False


def test_has_interactive_elements_empty():
    assert _has_interactive_elements("") is False
    assert _has_interactive_elements(None) is False


def test_has_interactive_elements_button():
    snapshot = 'button "Log In"'
    assert _has_interactive_elements(snapshot) is True


def test_has_interactive_elements_link():
    snapshot = 'link "Dashboard"'
    assert _has_interactive_elements(snapshot) is True


def test_has_interactive_elements_textbox():
    snapshot = 'textbox "Username"'
    assert _has_interactive_elements(snapshot) is True


def test_has_interactive_elements_role_attribute():
    snapshot = 'role="button" name="submit"'
    assert _has_interactive_elements(snapshot) is True


def test_has_interactive_elements_tab_and_menuitem():
    snapshot = 'tab "Overview"  menuitem "Settings"'
    assert _has_interactive_elements(snapshot) is True


def test_has_interactive_elements_case_insensitive():
    snapshot = 'BUTTON "Search"'
    assert _has_interactive_elements(snapshot) is True


# --- OpenAPI spec ingestion ------------------------------------------------ #

OPENAPI_V3 = {
    "openapi": "3.0.1",
    "info": {"title": "VAmPI", "version": "1.0"},
    "servers": [{"url": ""}],
    "paths": {
        "/users/v1/login": {
            "post": {
                "tags": ["users"],
                "operationId": "login",
                "summary": "Authenticate and get token",
            }
        },
        "/users/v1/{username}": {
            "get": {"operationId": "getUser", "summary": "Get a user"},
            "delete": {"operationId": "delUser", "description": "Delete a user"},
        },
    },
}


def test_parse_openapi_v3_methods_and_purpose():
    eps = _parse_openapi_endpoints(OPENAPI_V3, "http://localhost:5000")
    assert len(eps) == 3
    assert all(isinstance(e, EndpointInfo) for e in eps)
    methods = {(e.method, e.url) for e in eps}
    assert ("POST", "http://localhost:5000/users/v1/login") in methods
    assert ("GET", "http://localhost:5000/users/v1/{username}") in methods
    assert ("DELETE", "http://localhost:5000/users/v1/{username}") in methods


def test_parse_openapi_v3_purpose_uses_summary_and_tags():
    eps = _parse_openapi_endpoints(OPENAPI_V3, "http://localhost:5000")
    login = next(e for e in eps if e.url.endswith("/users/v1/login"))
    assert login.purpose == "[users] Authenticate and get token"
    get_user = next(e for e in eps if e.url.endswith("/{username}") and e.method == "GET")
    assert get_user.purpose == "Get a user"


def test_parse_openapi_v3_absolute_server_url():
    spec = {
        "openapi": "3.0.0",
        "paths": {"/widgets": {"get": {"summary": "list widgets"}}},
        "servers": [{"url": "https://api.example.com/v1"}],
    }
    eps = _parse_openapi_endpoints(spec, "http://ignored:9999")
    assert eps[0].url == "https://api.example.com/v1/widgets"


def test_parse_swagger2_with_basepath():
    spec = {
        "swagger": "2.0",
        "basePath": "/api",
        "paths": {"/books": {"get": {"summary": "list books"}, "post": {}}},
    }
    eps = _parse_openapi_endpoints(spec, "https://t.example.com")
    urls = {e.url for e in eps}
    assert "https://t.example.com/api/books" in urls
    assert {"GET", "POST"} == {e.method for e in eps}


def test_parse_openapi_skips_non_http_keys():
    spec = {
        "openapi": "3.0.0",
        "paths": {
            "/pets": {
                "get": {"summary": "list pets"},
                "parameters": [],
            },
        },
    }
    eps = _parse_openapi_endpoints(spec, "http://x")
    assert len(eps) == 1
    assert eps[0].method == "GET"
    assert eps[0].url == "http://x/pets"


def test_parse_openapi_empty_and_missing_paths():
    assert _parse_openapi_endpoints({}, "http://x") == []
    assert _parse_openapi_endpoints({"openapi": "3.0.0"}, "http://x") == []
    assert _parse_openapi_endpoints({"paths": []}, "http://x") == []


def test_parse_spec_text_json():
    data = _parse_spec_text('{"openapi": "3.0.0", "paths": {}}')
    assert data == {"openapi": "3.0.0", "paths": {}}


def test_parse_spec_text_yaml():
    data = _parse_spec_text("openapi: 3.0.0\npaths:\n  /ping:\n    get:\n      summary: ping\n")
    assert data["openapi"] == "3.0.0"
    assert "/ping" in data["paths"]


def test_parse_spec_text_invalid_and_non_dict():
    assert _parse_spec_text("") == {}
    assert _parse_spec_text("not a spec or yaml {") == {}
    assert _parse_spec_text("[1,2,3]") == {}


# --- failed-request filter (hallucinated endpoint rejection) --------------- #

NETWORK_LOG_404 = """--- Initial ---
### Result

Note: 1 static request not shown, run with "static" option to see it.
--- Final ---
### Result
2. [GET] http://localhost:5000/v1/users => [404] NOT FOUND
3. [GET] http://localhost:5000/v2/users => [404] NOT FOUND
14. [GET] http://localhost:5000/v1/admin => [404] NOT FOUND
15. [GET] http://localhost:5000/v1/secret => [404] NOT FOUND
26. [GET] http://openapi.json/ => [FAILED] net::ERR_NAME_NOT_RESOLVED
29. [GET] http://localhost:5000/users/v1/login => [200] OK
"""


def test_failed_request_urls_extracts_4xx_and_failed():
    failed = _failed_request_urls(NETWORK_LOG_404)
    assert ("GET", "http://localhost:5000/v1/users") in failed
    assert ("GET", "http://localhost:5000/v2/users") in failed
    assert ("GET", "http://localhost:5000/v1/admin") in failed
    assert ("GET", "http://localhost:5000/v1/secret") in failed
    # DNS failure captured too
    assert ("GET", "http://openapi.json/") in failed
    # A 2xx request is NOT considered failed
    assert ("GET", "http://localhost:5000/users/v1/login") not in failed


def test_failed_request_urls_empty():
    assert _failed_request_urls("") == set()


class _FakeLLM:
    def __init__(self, endpoints):
        self._eps = endpoints

    async def ainvoke(self, messages, **kwargs):
        import json as _json
        payload = _json.dumps({"endpoints": [
            {"url": ep["url"], "method": ep["method"], "purpose": ep.get("purpose", "")}
            for ep in self._eps
        ]})
        return _FakeAIMessage(payload)


class _FakeAIMessage:
    def __init__(self, content):
        self.content = content


def test_compile_endpoints_filters_hallucinated_404s():
    from src.api_sec_agent.nodes.discovery import compile_endpoints
    import asyncio

    llm = _FakeLLM([
        {"url": "http://localhost:5000/v1/admin", "method": "GET", "purpose": "Admin (v1)"},
        {"url": "http://localhost:5000/v1/secret", "method": "GET"},
        {"url": "http://localhost:5000/users/v1/login", "method": "POST", "purpose": "Login"},
        {"url": "http://localhost:5000/v1/users", "method": "GET"},
    ])
    endpoints, _, ok = asyncio.run(compile_endpoints(llm, NETWORK_LOG_404, "http://localhost:5000"))
    assert ok is True
    urls = [e.url for e in endpoints]
    # 404/failed endpoints dropped
    assert "http://localhost:5000/v1/admin" not in urls
    assert "http://localhost:5000/v1/secret" not in urls
    assert "http://localhost:5000/v1/users" not in urls
    # non-failed endpoint preserved
    assert "http://localhost:5000/users/v1/login" in urls
