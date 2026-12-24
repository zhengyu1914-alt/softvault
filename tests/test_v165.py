"""v1.6.5：bug15 一键下载资产变体挑选 + 确认弹窗预览文件名。

在镜像 rootfs 里跑：python tests/test_v165.py
"""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
sys.path.insert(0, str(Path(__file__).parent))
from test_auth import seed_old_db, start_server, wait_scan_done  # noqa: E402

ROOT = Path(__file__).parent.parent


def unit_checks():
    from app.version_sources import _pick_asset, fetch_download_asset

    def asset(name, size=100):
        return {"name": name, "size": size,
                "browser_download_url": f"https://example.com/{name}"}

    # clash-party 实案：win7 排前面也不能选，必须选 windows 标准版
    assets = [asset("clash-party-win7-2.0.6-x64-setup.exe", 170_000_000),
              asset("clash-party-windows-2.0.6-x64-setup.exe", 199_000_000),
              asset("clash-party-macos-2.0.6-arm64.dmg"),
              asset("clash-party-linux-2.0.6-amd64.deb")]
    got = _pick_asset(assets, "windows", "x64",
                      existing_name="clash-party-windows-1.8.8-x64-setup.exe")
    assert got["name"] == "clash-party-windows-2.0.6-x64-setup.exe", got
    # 无现有文件名时同样优先标准版
    got = _pick_asset(assets, "windows", "x64")
    assert "windows-2.0.6" in got["name"], got
    # 库内现有就是 win7 变体时才下 win7
    got = _pick_asset(assets, "windows", "x64",
                      existing_name="clash-party-win7-1.8.8-x64-setup.exe")
    assert "win7" in got["name"], got
    # legacy/old/win8 降权
    assets2 = [asset("app-legacy-3.0-win64.exe"), asset("app-old-3.0-win64.exe"),
               asset("app-win8-3.0-x64.exe"), asset("app-3.0-win64-setup.exe")]
    got = _pick_asset(assets2, "windows", "x64",
                      existing_name="app-2.9-win64-setup.exe")
    assert got["name"] == "app-3.0-win64-setup.exe", got
    # portable 与 setup 按库内现有类型偏好
    assets3 = [asset("tool-2.0-windows-x64-portable.zip"),
               asset("tool-2.0-windows-x64-setup.exe")]
    got = _pick_asset(assets3, "windows", "x64",
                      existing_name="tool-1.0-windows-x64-portable.zip")
    assert "portable" in got["name"], got
    got = _pick_asset(assets3, "windows", "x64",
                      existing_name="tool-1.0-windows-x64-setup.exe")
    assert "setup" in got["name"], got
    # 无偏好默认 setup
    got = _pick_asset(assets3, "windows", "x64")
    assert "setup" in got["name"], got

    # fetch_download_asset 全链路（mock GitHub release）
    def fetcher(url, proxy="", timeout=10, headers=None):
        assert "releases/latest" in url
        return {"tag_name": "v2.0.6", "assets": assets}
    a = fetch_download_asset(
        "github", "mihomo-party-org/clash-party", platform="windows",
        arch="x64", fetcher=fetcher,
        existing_name="clash-party-windows-1.8.8-x64-setup.exe")
    assert a["name"] == "clash-party-windows-2.0.6-x64-setup.exe", a
    assert a["version"] == "2.0.6" and a["size"] == 199_000_000, a

    # winget 多 InstallerUrl 同规则：win7 不选
    def wf(url, proxy="", timeout=10, headers=None):
        if url.endswith(".yaml"):
            return ("Installers:\n"
                    "- Architecture: x64\n"
                    "  InstallerUrl: https://example.com/app-win7-3.0-x64.exe\n"
                    "- Architecture: x64\n"
                    "  InstallerUrl: https://example.com/app-windows-3.0-x64-setup.exe\n")
        if "/manifests/" in url and url.rstrip("/").endswith("3.0"):
            return [{"name": "Pub.App.installer.yaml",
                     "download_url": "https://example.com/x.installer.yaml"}]
        return [{"name": "3.0", "type": "dir"}]
    a = fetch_download_asset("winget", "Pub.App", platform="windows",
                             arch="x64", fetcher=wf,
                             existing_name="app-windows-2.9-x64-setup.exe")
    assert a["url"].endswith("app-windows-3.0-x64-setup.exe"), a


def main():
    html = (ROOT / "app" / "static" / "index.html").read_text()
    # 确认弹窗预览：先查预览接口，弹窗显示文件名/大小/来源版本
    for token in ("/api/admin/apps/update-download/preview",
                  "将下载：${pv.filename}", "来源版本：${pv.version",
                  "库内最新：${pv.current_version",
                  "white-space:pre-line"):
        assert token in html, token
    unit_checks()

    tmp = Path(tempfile.mkdtemp(prefix="il165-"))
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
        # 预览接口：未绑定软件返回 400 人话错误；缺 app_key 400
        status, apps = admin.req("GET", "/api/apps")
        app_key = apps["apps"][0]["app_key"]
        status, r = admin.req(
            "POST", "/api/admin/apps/update-download/preview",
            {"app_key": app_key})
        assert status in (400, 502), (status, r)
        status, r = admin.req(
            "POST", "/api/admin/apps/update-download/preview", {})
        assert status == 400, (status, r)
    finally:
        proc.terminate()
    print("test_v165 ok")


if __name__ == "__main__":
    main()
