"""v1.6.8：bug18 绑定阶段按库内平台选源（FDM Windows 绑 Homebrew 实案）。

在镜像 rootfs 里跑：python tests/test_v168.py
"""
import os
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
sys.path.insert(0, str(Path(__file__).parent))
from test_auth import Client, seed_old_db, start_server, wait_scan_done  # noqa: E402

ROOT = Path(__file__).parent.parent


def fdm_fetcher(url, proxy="", timeout=10, headers=None):
    """FDM 实案 mock：Homebrew 与 winget 都有条目，GitHub 无仓库。"""
    if "formulae.brew.sh/api/cask/free-download-manager.json" in url:
        return {"token": "free-download-manager",
                "name": ["Free Download Manager"],
                "desc": "Download accelerator and organiser",
                "homepage": "https://www.freedownloadmanager.org/",
                "version": "6.36.0"}
    if "contents/manifests/s/Softdeluxe/FreeDownloadManager" in url:
        return [{"name": "6.30.0.6459", "type": "dir"},
                {"name": "6.36.0", "type": "dir"}]
    if "api.github.com/search/repositories" in url:
        return {"items": []}
    return None  # 404


def unit_checks():
    from app.version_sources import (apply_platform_preference,
                                     preferred_providers,
                                     provider_platform_mismatch,
                                     search_candidates)

    # 错绑判定矩阵
    assert provider_platform_mismatch("homebrew", ["windows"])
    assert provider_platform_mismatch("winget", ["macos"])
    assert provider_platform_mismatch("fdroid", ["windows"])
    assert provider_platform_mismatch("homebrew", ["linux"])
    assert not provider_platform_mismatch("homebrew", ["macos"])
    assert not provider_platform_mismatch("homebrew", ["windows", "macos"])
    assert not provider_platform_mismatch("fdroid", ["android-tv"])
    assert not provider_platform_mismatch("github", ["windows"])
    assert not provider_platform_mismatch("homebrew", ["other"])
    assert not provider_platform_mismatch("homebrew", [])
    # 平台优先顺序
    assert preferred_providers(["windows"]) == ["winget", "github"]
    assert preferred_providers(["macos"]) == ["homebrew", "github"]
    assert preferred_providers(["android"]) == ["fdroid", "github"]
    assert preferred_providers(["android-tv"]) == ["fdroid", "github"]
    assert preferred_providers(["linux"]) == ["github"]
    assert preferred_providers(["windows", "macos"])[0] == "github"

    # FDM 实案：库内 Windows 版，winget 必须排第一且过自动绑阈值，
    # Homebrew 降权到阈值下并标注平台不匹配
    cands = search_candidates("Free Download Manager", "Softdeluxe", "",
                              platforms=["windows"], fetcher=fdm_fetcher)
    by = {c["provider"]: c for c in cands}
    assert cands[0]["provider"] == "winget", cands
    assert by["winget"]["external_id"] == "Softdeluxe.FreeDownloadManager"
    assert by["winget"]["confidence"] >= 0.85, by["winget"]
    assert not by["winget"]["platform_mismatch"]
    assert by["homebrew"]["platform_mismatch"]
    assert by["homebrew"]["confidence"] <= 0.5, by["homebrew"]
    assert "平台不匹配" in by["homebrew"]["platform_note"]

    # 同一软件库内 macOS 版：Homebrew 排第一，winget 降权标注
    cands = search_candidates("Free Download Manager", "Softdeluxe", "",
                              platforms=["macos"], fetcher=fdm_fetcher)
    by = {c["provider"]: c for c in cands}
    assert cands[0]["provider"] == "homebrew", cands
    assert by["homebrew"]["confidence"] >= 0.85
    assert by["winget"]["platform_mismatch"]
    assert by["winget"]["confidence"] <= 0.5

    # Android 优先 F-Droid、Linux 只认 GitHub（手动候选加权）
    manual = [
        {"provider": "winget", "external_id": "A.B", "confidence": 0.9},
        {"provider": "fdroid", "external_id": "a.b", "confidence": 0.9},
        {"provider": "github", "external_id": "a/b", "confidence": 0.9},
    ]
    got = apply_platform_preference([dict(c) for c in manual], ["android"])
    assert got[0]["provider"] == "fdroid", got
    assert {c["provider"]: c for c in got}["winget"]["platform_mismatch"]
    got = apply_platform_preference([dict(c) for c in manual], ["linux"])
    assert got[0]["provider"] == "github", got
    assert {c["provider"]: c for c in got}["fdroid"]["platform_mismatch"]
    # 无平台信息时不改置信度（兼容旧调用）
    got = apply_platform_preference([dict(c) for c in manual], None)
    assert all(c["confidence"] == 0.9 for c in got)


def fix_logic_checks():
    """进程内 mock 搜索，验证错绑修复：改绑对平台源 / 解错绑待确认。"""
    tmp = Path(tempfile.mkdtemp(prefix="il168-fix-"))
    data, installers = tmp / "data", tmp / "installers"
    installers.mkdir(parents=True)
    os.environ.update({"DATA_DIR": str(data),
                       "INSTALLERS_DIR": str(installers),
                       "SOURCE_TYPE": "local", "SCAN_INTERVAL_MINUTES": "0",
                       "ACCESS_PASSWORD": "admin-pass-123",
                       "ADMIN_USERNAME": "admin"})
    import app.main as main
    import app.version_sources as vsmod
    from contextlib import closing
    with closing(main.db()) as conn:
        for rel, key, name, plat, pub in (
                ("fdm_x64_setup.exe", "app:fdm", "Free Download Manager",
                 "windows", "Softdeluxe"),
                ("tool.deb", "app:tool", "Tool", "linux", "")):
            conn.execute(
                "INSERT INTO files(rel_path,name,ext,platform,size,mtime,"
                "app_key,app_name,publisher,version,version_code,arch,"
                "channel,identity,icon_file,parse_status,parse_error,"
                "updated_at,category) VALUES(?,?,?,?,1,1,?,?,?,?,0,'x64',"
                "'stable','','','ok','',1,'')",
                (rel, rel, Path(rel).suffix, plat, key, name, pub, "1.0"))
        # FDM 错绑 Homebrew、Tool 错绑 winget
        conn.execute(
            "INSERT INTO version_sources(app_key,provider,external_id,"
            "latest_version,status) VALUES"
            "('app:fdm','homebrew','free-download-manager','6.36.0','bound'),"
            "('app:tool','winget','A.Tool','2.0','bound')")
        conn.commit()

    def fake_search(name, publisher="", package="", platforms=None, **kw):
        if name == "Free Download Manager":
            assert platforms == ["windows"], platforms
            return [
                {"provider": "winget",
                 "external_id": "Softdeluxe.FreeDownloadManager",
                 "title": name, "description": "", "homepage": "",
                 "repo_url": "", "license": "", "icon_url": "",
                 "latest_version": "6.36.0", "confidence": 0.91, "url": "",
                 "platform_mismatch": False, "platform_note": ""},
                {"provider": "homebrew",
                 "external_id": "free-download-manager", "title": name,
                 "description": "", "homepage": "", "repo_url": "",
                 "license": "", "icon_url": "", "latest_version": "6.36.0",
                 "confidence": 0.45, "url": "",
                 "platform_mismatch": True, "platform_note": "平台不匹配"},
            ]
        # Tool：只有错平台候选，修复应解绑转待确认
        return [{"provider": "homebrew", "external_id": "tool",
                 "title": name, "description": "", "homepage": "",
                 "repo_url": "", "license": "", "icon_url": "",
                 "latest_version": "2.0", "confidence": 0.45, "url": "",
                 "platform_mismatch": True, "platform_note": "平台不匹配"}]

    orig_search = vsmod.search_candidates
    orig_rate = vsmod.github_rate_limit
    orig_refresh = main._refresh_version_source
    vsmod.search_candidates = fake_search
    vsmod.github_rate_limit = lambda **kw: {"remaining": 999,
                                            "reset_text": ""}
    main._refresh_version_source = lambda k: {"app_key": k, "status": "ok"}
    try:
        assert main._auto_match_lock.acquire(blocking=False)
        main.auto_match_state.update(
            {"running": True, "total": 0, "done": 0, "bound": 0,
             "pending": 0, "not_found": 0, "failed": 0,
             "rate_limited": False, "error": "", "warning": "",
             "cancelled": False, "results": [], "mode": "fix_mismatch"})
        main._run_auto_match(None, "", "", fix_mismatch=True)
    finally:
        vsmod.search_candidates = orig_search
        vsmod.github_rate_limit = orig_rate
        main._refresh_version_source = orig_refresh
    st = main.auto_match_state
    assert st["total"] == 2 and st["bound"] == 1 and st["pending"] == 1, st
    with closing(main.db()) as conn:
        rows = {r["app_key"]: dict(r) for r in conn.execute(
            "SELECT * FROM version_sources")}
    assert rows["app:fdm"]["provider"] == "winget", rows["app:fdm"]
    assert rows["app:fdm"]["external_id"] == \
        "Softdeluxe.FreeDownloadManager"
    assert rows["app:tool"]["provider"] == "", rows["app:tool"]
    assert rows["app:tool"]["status"] == "pending"
    assert rows["app:tool"]["latest_version"] == ""


def static_checks():
    html = (ROOT / "app/static/index.html").read_text()
    for token in ("批量修复平台错绑", "一键改绑", "平台错绑",
                  "fix-platform-mismatch", "platform_mismatch",
                  "平台不匹配"):
        assert token in html, token
    if (ROOT / "docker-compose.yml").exists():
        compose = (ROOT / "docker-compose.yml").read_text()
        assert "subnet: 192.168.213.0/24" in compose
        assert "image: installer-library:1.6.8" in compose
    if (ROOT / "install.sh").exists():
        assert "installer-library-1.6.8.tar" in \
            (ROOT / "install.sh").read_text()


def server_checks():
    tmp = Path(tempfile.mkdtemp(prefix="il168-"))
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
        wait_scan_done(admin)
        status, me = admin.req("GET", "/api/me")
        assert me["version"] == "1.6.8", me
        # bowel 是 Windows 版，模拟 FDM 式错绑 Homebrew
        conn = sqlite3.connect(data / "library.db")
        conn.execute(
            "INSERT OR REPLACE INTO version_sources"
            "(app_key,provider,external_id,latest_version,status)"
            " VALUES('app:bowel','homebrew','bowel','9.9.9','bound')")
        # 关版本监测总开关：后台列表不再联网查 GitHub 限额（离线测试）
        conn.execute(
            "INSERT OR REPLACE INTO settings(key,value)"
            " VALUES('version_check_enabled','0')")
        conn.commit(); conn.close()
        # 卡片：平台错绑，不报官网更新、不进有更新筛选
        status, d = admin.req("GET", "/api/apps")
        bowel = next(a for a in d["apps"] if a["app_key"] == "app:bowel")
        assert bowel["version_status"]["state"] == "platform_mismatch", bowel
        status, d = admin.req("GET", "/api/apps?has_update=1")
        assert all(a["app_key"] != "app:bowel" for a in d["apps"]), d
        # 详情：同状态（无一键下载按钮的前提）
        status, det = admin.req("GET", "/api/apps/detail?app_key=app:bowel")
        assert det["version_status"]["state"] == "platform_mismatch", det
        assert det["version_status"]["platform_mismatch"], det
        # 后台版本监测：错绑标记 + 计数 + 建议源 winget 在前
        status, vs = admin.req("GET", "/api/admin/version-sources")
        assert vs["platform_mismatch_count"] == 1, vs
        row = next(a for a in vs["apps"] if a["app_key"] == "app:bowel")
        assert row["binding"]["platform_mismatch"], row
        assert row["binding"]["suggested_providers"][0] == "winget", row
        # 修复接口需管理员
        anon = Client(admin.port)
        status, _ = anon.req(
            "POST", "/api/admin/version-sources/fix-platform-mismatch", {})
        assert status in (401, 403), status
    finally:
        proc.terminate()


def main():
    unit_checks()
    fix_logic_checks()
    static_checks()
    server_checks()
    print("test_v168 ok")


if __name__ == "__main__":
    main()
