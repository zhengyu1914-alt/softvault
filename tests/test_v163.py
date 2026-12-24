"""v1.6.3：弹窗层级/自动匹配增强+后台任务/刮削图标/下载按钮进度/提示语。

在镜像 rootfs 里跑：python tests/test_v163.py
"""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
sys.path.insert(0, str(Path(__file__).parent))
from test_auth import Client, seed_old_db, start_server, wait_scan_done  # noqa: E402

ROOT = Path(__file__).parent.parent


def unit_checks():
    from app.version_sources import VersionSourceError, search_candidates

    official = {"full_name": "binaricat/Netcatty", "name": "Netcatty",
                "owner": {"login": "binaricat", "avatar_url": ""},
                "fork": False, "stargazers_count": 8000,
                "homepage": "", "description": "SSH client",
                "license": {"spdx_id": "GPL-3.0"},
                "html_url": "https://github.com/binaricat/Netcatty"}
    fork = dict(official, full_name="szeiyou/Netcatty", fork=True,
                owner={"login": "szeiyou", "avatar_url": ""},
                html_url="https://github.com/szeiyou/Netcatty")
    seen = []

    def fetcher(url, proxy="", timeout=10, headers=None):
        seen.append(url)
        if "/repos/binaricat/Netcatty" in url:
            return official
        if "/search/repositories" in url:
            return {"items": [fork, official]}
        raise VersionSourceError("未找到（404）", status=404)

    cands = search_candidates("Netcatty", "binaricat", "",
                              fetcher=fetcher)
    assert any("/repos/binaricat/Netcatty" in u for u in seen), seen
    assert cands[0]["external_id"] == "binaricat/Netcatty", cands
    assert cands[0]["confidence"] >= 0.9, cands[0]
    fork_c = next(c for c in cands
                  if c["external_id"] == "szeiyou/Netcatty")
    assert fork_c["confidence"] < 0.6, fork_c
    # 去重：官方只出现一次
    assert sum(1 for c in cands
               if c["external_id"] == "binaricat/Netcatty") == 1, cands


def main():
    html = (ROOT / "app" / "static" / "index.html").read_text()
    # bug9：弹窗统一最上层盖抽屉
    assert ".modal{position:fixed;inset:0" in html and "z-index:80" in html
    assert "z-index:35" not in html
    # bug12：无开发提示语，有清除按钮
    assert "扫描按钮已从首页移到后台" not in html
    assert "clearUpdateStatus" in html
    # 自动匹配后台任务前端
    for token in ("autoMatchProg", "cancelAutoMatch", "pollAutoMatch",
                  "resumeAutoMatch", "auto-match/status",
                  "auto-match/cancel"):
        assert token in html, token
    # 一键下载按钮进度
    for token in ("updateDlBtn", "pollUpdateDownload",
                  "resumeUpdateDownload", "下载中", "下载失败，点此重试"):
        assert token in html, token

    unit_checks()

    tmp = Path(tempfile.mkdtemp(prefix="il163-"))
    data, installers = tmp / "data", tmp / "installers"
    seed_old_db(data, installers)
    env = {"DATA_DIR": str(data), "INSTALLERS_DIR": str(installers),
           "SOURCE_TYPE": "local", "ACCESS_PASSWORD": "admin-pass-123",
           "ADMIN_USERNAME": "admin", "SCAN_INTERVAL_MINUTES": "0"}
    proc, admin = start_server(env, ROOT)
    try:
        status, me = admin.req("POST", "/api/login",
                               {"username": "admin",
                                "password": "admin-pass-123"})
        assert status == 200, status
        apps = wait_scan_done(admin)
        assert apps["total_files"] == 2, apps
        status, me = admin.req("GET", "/api/me")
        assert me["version"] == "1.6.8", me

        # 自动匹配状态/取消接口（空闲态）
        status, st = admin.req(
            "GET", "/api/admin/version-sources/auto-match/status")
        assert status == 200 and st["running"] is False, st
        for key in ("total", "done", "current", "bound", "pending",
                    "not_found", "failed", "rate_limited", "cancelled"):
            assert key in st, st
        status, r = admin.req(
            "POST", "/api/admin/version-sources/auto-match/cancel", {})
        assert status == 200 and r["ok"], r
        anon = Client(admin.port)
        status, _ = anon.req(
            "GET", "/api/admin/version-sources/auto-match/status")
        assert status == 401, status

        # bug11：FlClash 已有提取图标，刮削候选图标不覆盖
        status, det = admin.req(
            "GET", "/api/apps/detail?app_key=app%3Aflclash")
        assert status == 200 and "/api/files/" in det["icon_url"], det
        status, r = admin.req("POST", "/api/admin/apps/scrape/apply", {
            "app_key": "app:flclash", "candidate": {
                "provider": "github", "external_id": "x/FlClash",
                "title": "FlClash", "description": "刮削简介",
                "homepage": "https://example.com", "license": "GPL-3.0",
                "repo_url": "https://github.com/x/FlClash", "url": "",
                "icon_url": "http://127.0.0.1:9/avatar.png"}})
        assert status == 200, r
        status, det = admin.req(
            "GET", "/api/apps/detail?app_key=app%3Aflclash")
        assert "/api/files/" in det["icon_url"], det  # 仍是提取图标
        assert "app-icon" not in det["icon_url"], det

        # bug12：清除更新下载提示
        status, r = admin.req("POST", "/api/admin/update-download/clear", {})
        assert status == 200 and r["state"]["error"] == "", r
        status, _ = anon.req("POST", "/api/admin/update-download/clear", {})
        assert status == 401, status
    finally:
        proc.terminate()
    print("test_v163 ok")


if __name__ == "__main__":
    main()
