"""v1.6.7：bug17 先按库内平台/类型过滤资产再挑选（CamDeck 实案）。

在镜像 rootfs 里跑：python tests/test_v167.py
"""
import sqlite3
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
sys.path.insert(0, str(Path(__file__).parent))
from test_auth import seed_old_db, start_server, wait_scan_done  # noqa: E402

ROOT = Path(__file__).parent.parent

CAMDECK_ASSETS = [
    {"name": "CamDeck-1.0.901.apk", "size": 85_100_000,
     "browser_download_url": "https://example.com/CamDeck-1.0.901.apk"},
    {"name": "CamDeck-1.0.901-Win10-x64-Setup.exe", "size": 60_000_000,
     "browser_download_url": "https://example.com/win.exe"},
    {"name": "CamDeck-1.0.901-macos-arm64.dmg", "size": 70_000_000,
     "browser_download_url": "https://example.com/mac.dmg"},
    {"name": "CamDeck-1.0.901-linux-x64.deb", "size": 65_000_000,
     "browser_download_url": "https://example.com/linux.deb"},
    {"name": "CamDeck-1.0.901.ipa", "size": 80_000_000,
     "browser_download_url": "https://example.com/ios.ipa"},
]


def unit_checks():
    from app.version_sources import (VersionSourceError, _pick_asset,
                                     fetch_download_asset,
                                     platform_mismatch_message)

    # CamDeck 实案：多平台 release，库内 Windows exe 必须选 exe 不是 apk
    existing = "CamDeck-0.4.4-Win10-x64-Setup.exe"
    got = _pick_asset(CAMDECK_ASSETS, "windows", "x64",
                      existing_name=existing)
    assert got["name"].endswith("-Setup.exe"), got
    # 各平台子组各选各的
    assert _pick_asset(CAMDECK_ASSETS, "android")["name"].endswith(".apk")
    assert _pick_asset(CAMDECK_ASSETS, "android-tv")["name"].endswith(".apk")
    assert _pick_asset(CAMDECK_ASSETS, "macos", "arm64")["name"].endswith(".dmg")
    assert _pick_asset(CAMDECK_ASSETS, "linux", "x64")["name"].endswith(".deb")
    assert _pick_asset(CAMDECK_ASSETS, "ios")["name"].endswith(".ipa")

    # GitHub 全链路：apk 排第一也不选，选 Windows exe
    def gh(url, proxy="", timeout=10, headers=None):
        return {"tag_name": "v1.0.901", "assets": CAMDECK_ASSETS}
    a = fetch_download_asset("github", "MenachemErps/CamDeck",
                             platform="windows", arch="x64",
                             existing_name=existing, fetcher=gh)
    assert a["name"].endswith("-Setup.exe") and a["version"] == "1.0.901", a
    assert not platform_mismatch_message("github", "windows", a["name"])

    # 过滤后无该平台资产才报不匹配（只有 apk 时 Windows 目标）
    def gh_apk_only(url, proxy="", timeout=10, headers=None):
        return {"tag_name": "v1.0.901", "assets": CAMDECK_ASSETS[:1]}
    try:
        fetch_download_asset("github", "o/camdeck", platform="windows",
                             fetcher=gh_apk_only)
        raise AssertionError("只有 apk 时 windows 应报无匹配资产")
    except VersionSourceError as e:
        assert "没有匹配平台" in str(e) and "Windows" in str(e), e

    # zip 规则：Windows 只收带 windows 标识的 zip，macOS 不收 zip
    zips = [{"name": "app-1.0-x64.zip", "size": 1,
             "browser_download_url": "https://example.com/z.zip"},
            {"name": "app-1.0-macos.zip", "size": 1,
             "browser_download_url": "https://example.com/m.zip"},
            {"name": "app-1.0-windows-x64.zip", "size": 1,
             "browser_download_url": "https://example.com/w.zip"}]
    assert _pick_asset(zips, "windows", "x64")["name"] == \
        "app-1.0-windows-x64.zip"
    assert _pick_asset(zips, "macos") is None
    # 文件名明确写别平台的 exe 也不进 Windows 候选
    assert _pick_asset(
        [{"name": "app-linux-x64-setup.exe", "size": 1,
          "browser_download_url": "https://example.com/x.exe"}],
        "windows", "x64") is None
    # Linux 不收 tar.gz、macOS 只收 dmg/pkg
    assert _pick_asset(
        [{"name": "app-1.0-linux-x64.tar.gz", "size": 1,
          "browser_download_url": "https://example.com/x.tgz"}],
        "linux", "x64") is None

    # PixPin 仍拦：Windows 版绑 Homebrew 只有 mac dmg
    def brew(url, proxy="", timeout=10, headers=None):
        return {"token": "pixpin", "version": "3.7.4.8",
                "url": "https://example.com/PixPin_mac_3.7.4.8_uni.dmg"}
    try:
        fetch_download_asset("homebrew", "pixpin", platform="windows",
                             fetcher=brew)
        raise AssertionError("PixPin homebrew+windows 应被拒绝")
    except VersionSourceError as e:
        assert "平台不匹配" in str(e), e


def static_checks():
    html = (ROOT / "app/static/index.html").read_text()
    # 多平台分别按钮 + 按平台请求预览/下载
    for token in ("updateDlBtn", "data-platform", "wantPlatform",
                  "platform:wantPlatform", "绑定源没有该平台的安装包资产"):
        assert token in html, token
    if (ROOT / "docker-compose.yml").exists():
        compose = (ROOT / "docker-compose.yml").read_text()
        assert "subnet: 192.168.213.0/24" in compose
        assert "image: installer-library:1.6.8" in compose
    if (ROOT / "install.sh").exists():
        install = (ROOT / "install.sh").read_text()
        assert "installer-library-1.6.8.tar" in install


def main():
    unit_checks()
    static_checks()
    tmp = Path(tempfile.mkdtemp(prefix="il167-"))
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
        # bowel 是 Windows 版：按 macos 平台下载应被后端拒绝（库内无 mac 包）
        conn = sqlite3.connect(data / "library.db")
        conn.execute(
            "INSERT OR REPLACE INTO version_sources"
            "(app_key,provider,external_id,latest_version,status)"
            " VALUES('app:bowel','github','o/bowel','9.9.9','bound')")
        conn.commit(); conn.close()
        status, r = admin.req("POST", "/api/admin/apps/update-download",
                              {"app_key": "app:bowel", "platform": "macos"})
        assert status == 400 and "平台不匹配" in str(r), (status, r)
        status, pv = admin.req(
            "POST", "/api/admin/apps/update-download/preview",
            {"app_key": "app:bowel", "platform": "macos"})
        assert status == 200 and pv["platform_mismatch"] \
            and not pv["can_download"] and not pv["filename"], pv
        status, st = admin.req("GET", "/api/admin/update-download/status")
        assert not st["running"], st
    finally:
        proc.terminate()
    print("test_v167 ok")


if __name__ == "__main__":
    main()
