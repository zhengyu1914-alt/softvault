"""v1.6.0：统计/清理/SHA256/静默命令/分享/PWA/头部/一键下载资产挑选。"""
import hashlib
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
sys.path.insert(0, str(Path(__file__).parent))
from app.version_sources import fetch_download_asset  # noqa: E402
from test_auth import Client, seed_old_db, start_server, wait_scan_done  # noqa: E402

ROOT = Path(__file__).parent.parent


def test_asset_pick():
    def fetcher(url, proxy="", timeout=10, headers=None):
        assert "releases/latest" in url
        return {"tag_name": "v2.0.0", "assets": [
            {"name": "app-2.0.0-linux-arm64.deb", "size": 10,
             "browser_download_url": "https://example.com/a.deb"},
            {"name": "app-2.0.0-windows-x64-setup.exe", "size": 20,
             "browser_download_url": "https://example.com/a.exe"},
            {"name": "app-2.0.0-windows-arm64.exe", "size": 21,
             "browser_download_url": "https://example.com/b.exe"},
            {"name": "source.zip", "size": 1,
             "browser_download_url": "https://example.com/s.zip"}]}
    a = fetch_download_asset("github", "o/app", platform="windows",
                             arch="x64", fetcher=fetcher)
    assert a["name"].endswith("windows-x64-setup.exe") and a["version"] == "2.0.0", a
    # winget 清单 InstallerUrl
    def wf(url, proxy="", timeout=10, headers=None):
        if url.endswith(".yaml"):
            return "Installers:\n- Architecture: x64\n  InstallerUrl: https://example.com/setup-1.2.exe\n"
        if "/manifests/" in url and url.rstrip("/").endswith("1.2"):
            return [{"name": "Pub.App.installer.yaml",
                     "download_url": "https://example.com/x.installer.yaml"}]
        return [{"name": "1.2", "type": "dir"}]
    a = fetch_download_asset("winget", "Pub.App", platform="windows",
                             arch="x64", fetcher=wf)
    assert a["url"].endswith("setup-1.2.exe") and a["version"] == "1.2", a


def main():
    test_asset_pick()
    html = (ROOT / "app/static/index.html").read_text()
    # bug5/6 头部 + 首页无重新扫描 + PWA
    assert 'id="rescan"' not in html
    assert "adminRescan" in html and "重新扫描" in html
    assert 'class="head-row head-main"' in html
    assert 'meta2.push(`<span class="plat-icons">' in html
    assert 'rel="manifest"' in html and "serviceWorker" in html
    assert (ROOT / "app/static/manifest.webmanifest").exists()
    sw = (ROOT / "app/static/sw.js").read_text()
    assert 'startsWith("/api/")' in sw and "softvault-shell" in sw

    tmp = Path(tempfile.mkdtemp(prefix="il160-"))
    data, installers = tmp / "data", tmp / "installers"
    seed_old_db(data, installers)
    # 旧版本 + 重复文件（同内容）
    dup = installers / "proxy-test/bowel-setup-0.5.10-amd64.exe"
    dup.write_bytes((installers / "proxy-test/bowel-setup-0.5.11-amd64.exe").read_bytes())
    env = {"DATA_DIR": str(data), "INSTALLERS_DIR": str(installers),
           "SOURCE_TYPE": "local", "ACCESS_PASSWORD": "admin-pass-123",
           "ADMIN_USERNAME": "admin", "SCAN_INTERVAL_MINUTES": "0"}
    proc, admin = start_server(env, ROOT)
    try:
        status, _ = admin.req("POST", "/api/login",
                              {"username": "admin", "password": "admin-pass-123"})
        assert status == 200, status
        wait_scan_done(admin)
        status, me = admin.req("GET", "/api/me")
        assert me["version"] == "1.6.8", me
        # 统计概览
        status, ov = admin.req("GET", "/api/admin/overview")
        st = ov["stats"]
        assert st["total_size"] > 0 and st["by_platform"] and st["by_category"], st
        assert st["disk"].get("total", 0) > 0 and st["disk"]["free"] > 0, st["disk"]
        assert "version_bound" in st and "top_downloads" in st
        # PWA 静态
        for path in ("/manifest.webmanifest", "/sw.js"):
            status, body = admin.req("GET", path)
            assert status == 200 and body, path
        # 详情静默命令 + SHA256（等后台哈希）
        deadline = time.time() + 20
        detail = None
        while time.time() < deadline:
            status, detail = admin.req(
                "GET", "/api/apps/detail?app_key=app:bowel")
            if any(f.get("sha256") for f in detail["files"]):
                break
            time.sleep(0.5)
        assert detail["silent_cmd_default"].endswith("/S"), detail
        f0 = detail["files"][0]
        expect = hashlib.sha256(
            (installers / f0["rel_path"]).read_bytes()).hexdigest()
        assert f0["sha256"] == expect, (f0, expect)
        # 清理建议：旧版 + 重复
        cl = {}
        for _ in range(40):
            status, cl = admin.req("GET", "/api/admin/cleanup")
            if cl.get("duplicates"):
                break
            time.sleep(0.5)
        assert cl["reclaimable_size"] > 0 and cl["suggestions"], cl
        assert cl["duplicates"], cl
        # 分享链接：生成→免登录下载→计数→撤销
        fid = f0["id"]
        status, sh = admin.req("POST", "/api/admin/share-links",
                               {"file_id": fid, "expires_hours": 1,
                                "max_downloads": 1})
        assert status == 200 and sh["url"].startswith("/share/"), sh
        anon = Client(admin.port)
        status, body = anon.req("GET", sh["url"])
        assert status == 200 and body, status
        status, body = anon.req("GET", sh["url"])  # 次数用完
        assert status == 410, status
        status, links = admin.req("GET", "/api/admin/share-links")
        assert links["links"][0]["state"] == "exhausted", links
        # 普通用户不能生成分享
        status, _ = admin.req("POST", "/api/admin/users",
                              {"username": "AB", "password": "user-pass-123",
                               "role": "user"})
        assert status in (200, 201), status
        user = Client(admin.port)
        status, _ = user.req("POST", "/api/login",
                             {"username": "AB", "password": "user-pass-123"})
        assert status == 200, status
        status, _ = user.req("POST", "/api/admin/share-links",
                             {"file_id": fid})
        assert status == 403, status
        status, _ = user.req("GET", "/api/admin/overview")
        assert status == 403, status
        # 一键下载未绑定：1.6.6 起后端同步拒绝（400），不再异步报错
        status, r = admin.req("POST", "/api/admin/apps/update-download",
                              {"app_key": "app:bowel"})
        assert status == 400 and "未绑定" in str(r), (status, r)
    finally:
        proc.terminate()
    print("test_v160 OK")


if __name__ == "__main__":
    main()
