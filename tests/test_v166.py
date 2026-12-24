"""v1.6.6：bug16 一键下载平台校验（PixPin 实案）+ 删除弹窗文案。

在镜像 rootfs 里跑：python tests/test_v166.py
"""
import sqlite3
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
sys.path.insert(0, str(Path(__file__).parent))
from test_auth import seed_old_db, start_server, wait_scan_done  # noqa: E402

ROOT = Path(__file__).parent.parent


def unit_checks():
    from app.version_sources import (VersionSourceError, asset_platform,
                                     fetch_download_asset,
                                     platform_mismatch_message)

    # PixPin 实案：库内 Windows 版绑 Homebrew，预览能看到 mac dmg，
    # 但正式下载必须拒绝并建议改绑 winget/GitHub
    def brew_fetcher(url, proxy="", timeout=10, headers=None):
        assert "formulae.brew.sh" in url
        return {"token": "pixpin", "version": "3.7.4.8",
                "url": "https://example.com/PixPin_mac_3.7.4.8_uni.dmg"}
    a = fetch_download_asset("homebrew", "pixpin", platform="windows",
                             arch="x86", fetcher=brew_fetcher,
                             allow_platform_mismatch=True)
    assert a["name"] == "PixPin_mac_3.7.4.8_uni.dmg", a
    msg = platform_mismatch_message("homebrew", "windows", a["name"])
    assert "平台不匹配" in msg and "macOS" in msg and "winget" in msg, msg
    try:
        fetch_download_asset("homebrew", "pixpin", platform="windows",
                             fetcher=brew_fetcher)
        raise AssertionError("homebrew+windows 应被拒绝")
    except VersionSourceError as e:
        assert "平台不匹配" in str(e), e
    # 库内有 macOS 包时 Homebrew 正常下
    a = fetch_download_asset("homebrew", "pixpin", platform="macos",
                             fetcher=brew_fetcher)
    assert a["name"].endswith(".dmg"), a
    assert not platform_mismatch_message("homebrew", "macos", a["name"])

    # winget 只下 Windows、F-Droid 只下 Android
    for provider, plat in (("winget", "macos"), ("winget", "linux"),
                           ("fdroid", "windows"), ("fdroid", "ios")):
        m = platform_mismatch_message(provider, plat)
        assert "平台不匹配" in m, (provider, plat, m)
    assert not platform_mismatch_message("winget", "windows")
    assert not platform_mismatch_message("fdroid", "android-tv")
    try:
        fetch_download_asset("fdroid", "org.example.app", platform="windows",
                             fetcher=lambda *a, **k: {})
        raise AssertionError("fdroid+windows 应被拒绝")
    except VersionSourceError as e:
        assert "平台不匹配" in str(e), e

    # GitHub：只有 mac 资产时 Windows 目标不下 mac 包
    def gh_fetcher(url, proxy="", timeout=10, headers=None):
        return {"tag_name": "v3.7.4.8", "assets": [
            {"name": "PixPin_mac_3.7.4.8_uni.dmg", "size": 10,
             "browser_download_url": "https://example.com/x.dmg"}]}
    try:
        fetch_download_asset("github", "o/pixpin", platform="windows",
                             fetcher=gh_fetcher)
        raise AssertionError("github 只有 mac 资产时 windows 应被拒绝")
    except VersionSourceError as e:
        assert "没有匹配平台" in str(e), e
    # GitHub zip 资产名带 mac 标识也不能下给 Windows
    # 1.6.7 bug17：过滤阶段就排除，报没有匹配平台资产
    def gh_zip(url, proxy="", timeout=10, headers=None):
        return {"tag_name": "v1.0", "assets": [
            {"name": "app-macos-1.0.zip", "size": 10,
             "browser_download_url": "https://example.com/app-macos.zip"}]}
    try:
        fetch_download_asset("github", "o/app", platform="windows",
                             fetcher=gh_zip)
        raise AssertionError("mac zip 不应下给 windows")
    except VersionSourceError as e:
        assert "没有匹配平台" in str(e), e
    assert asset_platform("github", "app-1.0-win64-setup.exe") == "windows"
    assert asset_platform("homebrew", "whatever.zip") == "macos"


def static_checks():
    html = (ROOT / "app/static/index.html").read_text()
    # 删除弹窗新文案
    for token in ('showGeneric("删除安装包"',
                  "将永久删除 ${deleteSourceLabel()}上的原文件，删除后无法恢复。",
                  '"SMB 共享"', 'showGeneric("确认删除？"',
                  ">继续删除</button>", ">永久删除</button>",
                  "files.length>1?"):
        assert token in html, token
    for gone in ("删除安装包（第一步）", "再次确认删除（第二步）",
                 "将真删除来源", "我知道了，继续", "确认真删除"):
        assert gone not in html, gone
    # 预览平台不匹配：红色警告 + 禁用开始下载
    for token in ("confirmWarn", "okDisabled: !!pv.platform_mismatch",
                  "pv.warning"):
        assert token in html, token
    # compose/install.sh 只在源码树/离线包里，镜像 rootfs 内没有则跳过
    if (ROOT / "docker-compose.yml").exists():
        compose = (ROOT / "docker-compose.yml").read_text()
        assert "subnet: 192.168.213.0/24" in compose
        assert "image: installer-library:1.6.8" in compose
    if (ROOT / "install.sh").exists():
        install = (ROOT / "install.sh").read_text()
        for token in ("installer-library-1.6.8.tar", "运行镜像",
                      "/api/health", "健康检查通过"):
            assert token in install, token


def main():
    unit_checks()
    static_checks()
    tmp = Path(tempfile.mkdtemp(prefix="il166-"))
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
        # bowel 是 Windows 版，绑 Homebrew 后下载接口同步拒绝（防绕过）
        conn = sqlite3.connect(data / "library.db")
        conn.execute(
            "INSERT OR REPLACE INTO version_sources"
            "(app_key,provider,external_id,latest_version,status)"
            " VALUES('app:bowel','homebrew','pixpin','3.7.4.8','bound')")
        conn.commit(); conn.close()
        status, r = admin.req("POST", "/api/admin/apps/update-download",
                              {"app_key": "app:bowel"})
        assert status == 400, (status, r)
        assert "平台不匹配" in str(r) and "winget" in str(r), r
        status, st = admin.req("GET", "/api/admin/update-download/status")
        assert not st["running"], st
    finally:
        proc.terminate()
    print("test_v166 ok")


if __name__ == "__main__":
    main()
