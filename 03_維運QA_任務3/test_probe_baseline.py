"""測試連線的基準判斷：不帶 key 時 401/403 照舊算「需要 key」；Meta 式 400（OAuthException）也算；其他 400 不算。

全部用假的上游函式與假 token，不連任何外部主機。
"""
import json
from urllib.parse import parse_qs, urlsplit

import pytest

from service_probe import RateGate, is_meta_oauth_error, probe
from test_leakguard import login
from test_service_proposals import VT_KEY, agent, app, env_file, up  # noqa: F401 - fixtures

TOKEN = "fake-threads-token-for-tests-123456"
THREADS = {"type": "query", "param": "access_token"}
META_MISSING = {"error": {"message": "An active access token must be used to query information about the current user.",
                          "type": "OAuthException", "code": 2500, "fbtrace_id": "AbCdEf"}}


def meta_like(no_key_status=400, no_key_body=META_MISSING, good_token=TOKEN, ok_status=200):
    """像 graph.threads.com 的假上游：access_token 對就回 ok_status，否則回 no_key_status + no_key_body。"""
    calls = []

    def forward(method, url, headers, data):
        calls.append(url)
        token = parse_qs(urlsplit(url).query).get("access_token", [None])[-1]
        if token == good_token:
            return ok_status, "application/json", json.dumps({"id": "123", "username": "someone"}).encode()
        body = no_key_body if isinstance(no_key_body, bytes) else json.dumps(no_key_body).encode()
        return no_key_status, "application/json", body
    forward.calls = calls
    return forward


def run(forward, key=TOKEN, auth=THREADS):
    return probe(forward, RateGate(), "https://graph.threads.com", "/v1.0/me", key, 30, auth=auth,
                 host_check=lambda host: None)


# ---------- Meta 式 400 算「需要 key」 ----------
@pytest.mark.parametrize("error", [
    {"type": "OAuthException", "code": 2500},
    {"type": "OAuthException", "code": 190, "error_subcode": 463},
    {"type": "OAuthException"},
    {"code": 190},
    {"code": "190"},
    {"code": 104, "type": "GraphMethodException"},
    {"code": 102},
])
def test_meta_oauth_400_counts_as_needs_key(error):
    forward = meta_like(no_key_body={"error": {"message": "token problem", **error}})
    res = run(forward)
    assert res["ok"] and res["auth"] == THREADS
    assert [a["status"] for a in res["attempts"]] == [400, 200]
    assert TOKEN not in json.dumps(res)


def test_meta_400_but_wrong_token_is_not_enabled():
    res = run(meta_like(), key="a-wrong-token-1234567890")
    assert not res["ok"] and "標頭或 key 可能填錯" in res["message"]
    assert [a["status"] for a in res["attempts"]] == [400, 400]


def test_meta_400_with_key_still_needs_2xx():
    res = run(meta_like(ok_status=302))
    assert not res["ok"]


def test_meta_auto_detect_still_only_tries_headers():
    """自動偵測不會自己去試網址參數；Meta 這類要使用者或 agent 明確選 access_token。"""
    forward = meta_like()
    res = run(forward, auth=None)
    assert not res["ok"] and all("access_token" not in u for u in forward.calls)


# ---------- 其他 400 不算 ----------
@pytest.mark.parametrize("body", [
    {"error": {"message": "Invalid parameter", "type": "GraphMethodException", "code": 100}},
    {"error": {"message": "Unsupported get request", "code": 803}},
    {"error": {"code": True}},
    {"error": "OAuthException"},
    {"error": ["OAuthException"]},
    {"message": "OAuthException", "code": 190},              # 不在 error 物件裡
    {"type": "OAuthException"},
    [],
    b"Bad Request",
    b"",
    b"{not json",
])
def test_other_400_is_not_needs_key(body):
    forward = meta_like(no_key_body=body)
    res = run(forward)
    assert not res["ok"] and "不帶 key 回 400" in res["message"]
    assert len(forward.calls) == 1                          # 基準不過就不送 key


@pytest.mark.parametrize("status", [404, 422, 500])
def test_oauth_body_with_other_status_does_not_count(status):
    forward = meta_like(no_key_status=status)
    res = run(forward)
    assert not res["ok"] and f"不帶 key 回 {status}" in res["message"] and len(forward.calls) == 1


# ---------- 401/403 照舊 ----------
@pytest.mark.parametrize("status", [401, 403])
def test_401_and_403_still_count(status):
    res = run(meta_like(no_key_status=status, no_key_body=b"unauthorized"))
    assert res["ok"] and [a["status"] for a in res["attempts"]] == [status, 200]


def test_2xx_without_key_still_rejected():
    res = run(meta_like(no_key_status=200, no_key_body={"public": True}))
    assert not res["ok"] and "不需要認證" in res["message"]


def test_is_meta_oauth_error_unit():
    assert is_meta_oauth_error(400, json.dumps(META_MISSING).encode())
    assert not is_meta_oauth_error(401, json.dumps(META_MISSING).encode())
    assert not is_meta_oauth_error(400, None)


# ---------- 完整流程：agent 提出 Threads 服務 → 擁有者核准 → 測試通過才啟用 ----------
THREADS_PROPOSAL = {"name": "threads", "base_url": "https://graph.threads.com", "key_name": "LEAKGUARD_KEY_VIRUSTOTAL",
                    "auth": "query", "param_name": "access_token", "test_path": "/v1.0/me", "rate_per_minute": 30,
                    "reason": "read my Threads profile"}


@pytest.mark.parametrize("no_key_body,expected", [(META_MISSING, "active"),
                                                  ({"error": {"message": "bad", "code": 100}}, "failed")])
def test_threads_approval_flow(app, no_key_body, expected):
    forward = meta_like(no_key_body=no_key_body, good_token=VT_KEY)
    app.http_forward = forward
    r = agent(app, "POST", "/api/agent/service-proposals", THREADS_PROPOSAL)
    assert r.status_code == 202, r.get_json()
    c, token = login(app, "bob")
    c.post(f"/services/proposals/{r.get_json()['proposal_id']}/approve", data={"csrf": token})
    svc = app.registry.all()["threads"]
    assert svc["state"] == expected
    assert all(urlsplit(u).hostname == "graph.threads.com" for u in forward.calls)
    if expected == "failed":
        assert len(forward.calls) == 1 and "不帶 key 回 400" in svc["message"]   # key 沒送出
