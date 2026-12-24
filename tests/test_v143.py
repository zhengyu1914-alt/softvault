"""v1.5.0 测试：GitHub token 只写不回显/请求带头/403 中文/限额停批/刮削补全。

在镜像 rootfs 里跑：python tests/test_v143.py
"""
import io
import json
import sqlite3
import sys
import tempfile
import time
import urllib.error
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
sys.path.insert(0, str(Path(__file__).parent))
from app.version_sources import (  # noqa: E402
    VersionSourceError, fetch_latest, github_rate_limit, search_candidates)
from test_auth import seed_old_db, start_server  # noqa: E402

ROOT = Path(__file__).parent.parent
FAKE_TOKEN = "github_pat_FAKEtokenForTestOnly1234567890"


def _repo(full, name, owner, **kw):
    d = {"full_name": full, "name": name, "description": kw.get("desc", ""),
         "homepage": kw.get("homepage", ""),
         "html_url": f"https://github.com/{full}",
         "license": {"spdx_id": kw.get("license", "LGPL-2.1")},
         "fork": kw.get("fork", False),
         "stargazers_count": kw.get("stars", 0),
         "owner": {"login": owner, "avatar_url": ""}}
    return d


def test_token_header_only_github():
    calls = []

    def fetcher(url, proxy="", timeout=10, headers=None):
        calls.append((url, dict(headers or {})))
        if "search/repositories" in url:
            return {"items": [_repo("ip7z/7zip", "7zip", "ip7z",
                                    homepage="https://www.7-zip.org",
                                    stars=5000)]}
        if "formulae.brew.sh" in url:
            return {"token": "7zip", "name": ["7zip"], "version": "24.0",
                    "desc": "archiver", "homepage": "https://www.7-zip.org"}
        raise AssertionError(url)

    cands = search_candidates("7zip", fetcher=fetcher, github_token=FAKE_TOKEN)
    assert cands and cands[0]["external_id"] == "ip7z/7zip", cands
    gh = [h for u, h in calls if "api.github.com" in u]
    brew = [h for u, h in calls if "formulae.brew.sh" in u]
    assert gh and all(h.get("Authorization") == f"Bearer {FAKE_TOKEN}"
                      for h in gh), calls
    assert brew and all("Authorization" not in h for h in brew), calls


def test_fork_downgraded_official_first():
    def fetcher(url, proxy="", timeout=10, headers=None):
        if "search/repositories" in url:
            return {"items": [
                _repo("7zip-dev/7zip", "7zip", "7zip-dev", fork=True,
                      stars=50, desc="fork"),
                _repo("ip7z/7zip", "7zip", "ip7z", stars=5000,
                      homepage="https://www.7-zip.org", desc="official"),
            ]}
        return None  # homebrew 404

    cands = search_candidates("7-Zip", fetcher=fetcher)
    gh = [c for c in cands if c["provider"] == "github"]
    assert gh[0]["external_id"] == "ip7z/7zip", gh
    assert gh[0]["confidence"] > gh[1]["confidence"]
    assert gh[0]["license"] == "LGPL-2.1" and gh[0]["description"] == "official"


def _rate_http_error(url):
    reset = int(time.time()) + 1800
    return urllib.error.HTTPError(
        url, 403, "Forbidden",
        {"x-ratelimit-remaining": "0", "x-ratelimit-reset": str(reset)},
        io.BytesIO(b'{"message":"API rate limit exceeded"}'))


def test_403_chinese_and_rate_flag():
    def fetcher(url, proxy="", timeout=10, headers=None):
        raise _rate_http_error(url)

    try:
        fetch_latest("github", "ip7z/7zip", fetcher=fetcher)
        raise AssertionError("应抛限额错误")
    except VersionSourceError as e:
        assert e.rate_limited and e.status == 403 and e.reset_at, e
        msg = str(e)
        assert "限额已用完" in msg and "恢复" in msg and "token" in msg, msg
        assert "HTTPError" not in msg and "Forbidden" not in msg, msg
    # 刮削搜索：其余源无候选时抛限额错误（供上层停批），不假装没搜到
    try:
        search_candidates("7zip", fetcher=fetcher)
        raise AssertionError("应抛限额错误")
    except VersionSourceError as e:
        assert e.rate_limited, e


def test_rate_limit_parse():
    seen = {}

    def fetcher(url, proxy="", timeout=10, headers=None):
        seen["auth"] = (headers or {}).get("Authorization")
        return {"resources": {"core": {"limit": 5000, "remaining": 4990,
                                        "used": 10, "reset": 1798019271}}}

    r = github_rate_limit(fetcher=fetcher, github_token=FAKE_TOKEN)
    assert r["limit"] == 5000 and r["remaining"] == 4990 and r["reset_text"]
    assert seen["auth"] == f"Bearer {FAKE_TOKEN}"


def test_integration():
    html = (ROOT / "app" / "static" / "index.html").read_text()
    assert "vcGithubToken" in html and "github_token_set" in html
    assert "已绑定" in html and "查询失败" in html
    main_py = (ROOT / "app" / "main.py").read_text()
    assert "rate_limited" in main_py and "auto_match_state" in main_py  # 1.6.3 后台任务停批报告

    tmp = Path(tempfile.mkdtemp(prefix="il143-"))
    data, installers = tmp / "data", tmp / "installers"
    seed_old_db(data, installers)
    env = {"DATA_DIR": str(data), "INSTALLERS_DIR": str(installers),
           "SOURCE_TYPE": "local", "ACCESS_PASSWORD": "admin-pass-123",
           "ADMIN_USERNAME": "admin", "SCAN_INTERVAL_MINUTES": "0"}
    proc, admin = start_server(env, ROOT)
    try:
        status, _ = admin.req("POST", "/api/login",
                              {"username": "admin",
                               "password": "admin-pass-123"})
        assert status == 200, status
        status, me = admin.req("GET", "/api/me")
        assert me["version"] == "1.6.8", me

        # 保存 token：只写不回显
        status, r = admin.req("PUT", "/api/admin/settings",
                              {"github_token": FAKE_TOKEN})
        assert status == 200, r
        status, r = admin.req("GET", "/api/admin/settings")
        assert r["settings"]["github_token"] == "", r
        assert r["settings"]["github_token_set"] is True, r
        assert FAKE_TOKEN not in json.dumps(r), "token 不得回显"
        # 留空不改
        admin.req("PUT", "/api/admin/settings", {"github_token": ""})
        status, r = admin.req("GET", "/api/admin/settings")
        assert r["settings"]["github_token_set"] is True, r
        # 审计不记 token 值
        status, r = admin.req("GET", "/api/admin/audit-logs?limit=50")
        assert FAKE_TOKEN not in json.dumps(r), "审计不得含 token"
        # 普通用户无权（未登录 401 已由 require_admin 覆盖，这里查清除）
        status, r = admin.req("PUT", "/api/admin/settings",
                              {"github_token_clear": "1"})
        assert status == 200, r
        status, r = admin.req("GET", "/api/admin/settings")
        assert r["settings"]["github_token_set"] is False, r

        # 已绑定但查询失败：卡片/详情状态一致显示仓库，不再 unbound
        conn = sqlite3.connect(data / "library.db")
        conn.execute(
            "INSERT INTO version_sources(app_key,provider,external_id,url,"
            "status,error,checked_at,description,homepage,repo_url,license)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?)"
            " ON CONFLICT(app_key) DO UPDATE SET provider=excluded.provider,"
            " external_id=excluded.external_id, status=excluded.status,"
            " error=excluded.error, license=excluded.license",
            ("app:flclash", "github", "chen08209/FlClash",
             "https://github.com/chen08209/FlClash", "error",
             "GitHub API 限额已用完，18:00 恢复，可在后台「版本监测」"
             "配置 GitHub token 提升限额（5000 次/小时）",
             time.time(), "proxy client", "https://example.com",
             "https://github.com/chen08209/FlClash", "GPL-3.0"))
        conn.commit(); conn.close()
        status, r = admin.req("GET", "/api/apps/detail?app_key=app%3Aflclash")
        assert status == 200, r
        vs = r["version_status"]
        assert vs["state"] == "error" and vs["external_id"] == "chen08209/FlClash", vs
        assert "限额已用完" in vs["error"], vs
        assert r["license"] == "GPL-3.0" and r["open_source"] == "是", r
        status, r = admin.req("GET", "/api/apps")
        app = [a for a in r["apps"] if a["app_key"] == "app:flclash"][0]
        assert app["version_status"]["state"] == "error", app["version_status"]
        assert app["version_status"]["external_id"] == "chen08209/FlClash"
    finally:
        proc.terminate()
    print("test_v143 OK")


def main():
    test_token_header_only_github()
    test_fork_downgraded_official_first()
    test_403_chinese_and_rate_flag()
    test_rate_limit_parse()
    test_integration()


if __name__ == "__main__":
    main()
