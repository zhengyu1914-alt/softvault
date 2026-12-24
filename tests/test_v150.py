"""v1.5.0 测试：回顶按钮/壳识别/文件名提取/图标合并/刮削三层/分类迁移。

在镜像 rootfs 里跑：python tests/test_v150.py
"""
import json
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
sys.path.insert(0, str(Path(__file__).parent))
from app.parsers import (  # noqa: E402
    base_result, detect_package_type, filename_display_name, filename_version,
    icon_phash, is_shell_name, is_timestamp_name, phash_distance)
from app.version_sources import search_candidates  # noqa: E402
from test_auth import seed_old_db, start_server, wait_scan_done  # noqa: E402

ROOT = Path(__file__).parent.parent


def test_filename_and_shell():
    # HD Tune Pro 例：中英混排文件名提取名称+版本，壳名不当软件名
    name = "硬盘坏道检测工具HDTunePro-v5.75-Chs.exe"
    assert filename_display_name(name) == "HD Tune Pro"
    assert filename_version(name) == "5.75"
    assert is_shell_name("7ZSfxNew") and is_shell_name("Inno Setup")
    assert not is_shell_name("DaVinci Resolve")
    assert detect_package_type(name, "7ZSfxNew", {"7zsfx"}) == "single"
    assert detect_package_type("x.exe", "", {"nsis"}) == "installer"
    assert detect_package_type("x.exe", "", {"inno"}) == "installer"
    assert detect_package_type("x-setup.exe") == "installer"
    assert detect_package_type("putty.exe", "PuTTY") == "portable"
    assert detect_package_type("tool-便携版.exe") == "portable"
    # 豹图例：时间戳文件名无名无版本
    ts = "1720-2026-01-05050359-1767603839650.exe"
    assert is_timestamp_name(ts)
    assert filename_display_name(ts) == "" and filename_version(ts) == ""
    r = base_result(ts)
    assert r["app_name"] == "待识别" and r["unnamed"] and r["version"] == ""
    # 图标感知哈希：同图距离 0
    from PIL import Image
    import io
    buf = io.BytesIO()
    Image.new("RGB", (32, 32), (200, 30, 30)).save(buf, "PNG")
    h = icon_phash(buf.getvalue())
    assert h and phash_distance(h, h) == 0


def test_scrape_layers():
    def fetcher(url, proxy="", timeout=10, headers=None):
        if "search/repositories" in url:
            return {"items": []}
        if "formulae.brew.sh" in url:
            if "davinci-resolve" in url:
                return {"token": "davinci-resolve",
                        "name": ["DaVinci Resolve"], "version": "20.2.1",
                        "desc": "Video editing software",
                        "homepage": "https://www.blackmagicdesign.com/"
                                    "products/davinciresolve"}
            return None
        if "winget-pkgs/contents" in url:
            return None  # 猜路径 404 -> 清单索引搜索
        if "search/code" in url:
            return {"items": [{"path":
                    "manifests/b/Blackmagic/DaVinciResolve/20.2.1/"
                    "Blackmagic.DaVinciResolve.yaml"}]}
        if "wikipedia.org" in url:
            return {"query": {"pages": {"1": {
                "title": "DaVinci Resolve",
                "extract": "DaVinci Resolve 是视频编辑软件。",
                "fullurl": "https://zh.wikipedia.org/wiki/DaVinci_Resolve",
                "pageprops": {"wikibase_item": "Q1"}}}}}
        if "wikidata.org" in url:
            return {"entities": {"Q1": {"claims": {"P856": [
                {"mainsnak": {"datavalue": {
                    "value": "https://www.blackmagicdesign.com"}}}]}}}}
        if "bing.com" in url:
            return ('<li class="b_algo"><h2><a href="https://example.com">'
                    '官网</a></h2><p>简介</p></li>')
        raise AssertionError(url)

    cands = search_candidates("DaVinci Resolve", "Blackmagic Design",
                              fetcher=fetcher, include_web=True)
    providers = [c["provider"] for c in cands]
    assert "homebrew" in providers, cands  # cask 跨平台借简介/官网
    assert "winget" in providers, cands    # 清单索引搜索命中
    assert "wikipedia" in providers, cands
    wiki = [c for c in cands if c["provider"] == "wikipedia"][0]
    assert "视频编辑" in wiki["description"]
    assert wiki["homepage"] == "https://www.blackmagicdesign.com"
    assert wiki["confidence"] <= 0.85  # 不自动绑定
    # 高置信结构化候选存在时不走 Bing 兜底
    assert "bing" not in providers, cands

    # 无任何结构化/Wiki 候选时 Bing 兜底
    def fetcher2(url, proxy="", timeout=10, headers=None):
        if "bing.com" in url:
            return ('<li class="b_algo"><h2><a href="https://baotu.example">'
                    '豹图官网</a></h2><p>CAD看图软件</p></li>')
        if "search/repositories" in url or "search/code" in url:
            return {"items": []}
        if "wikipedia.org" in url:
            return {"query": {"pages": {}}}
        return None

    cands = search_candidates("豹图", "佛山小图科技有限公司",
                              fetcher=fetcher2, include_web=True)
    assert cands and cands[0]["provider"] == "bing", cands
    assert cands[0]["homepage"] == "https://baotu.example"
    assert cands[0]["confidence"] < 0.75  # 点选确认才填充
    # 自动匹配模式不走网页搜索
    cands = search_candidates("豹图", "佛山小图科技有限公司",
                              fetcher=fetcher2, include_web=False)
    assert all(c["provider"] != "bing" for c in cands), cands


def test_integration():
    html = (ROOT / "app" / "static" / "index.html").read_text()
    assert 'id="backTop"' in html and "回到顶部" in html
    assert "backTopCheck" in html and "window.scrollY" in html  # 1.6.1 全局回顶
    assert "终端与远程" in html and "视频编辑" in html and "安全防护" in html
    assert "单文件" in html and "便携版" in html

    tmp = Path(tempfile.mkdtemp(prefix="il150-"))
    data, installers = tmp / "data", tmp / "installers"
    seed_old_db(data, installers)
    # 预置：豹图两版无名同厂商同图标（不同 app_key）、PuTTY、DaVinci、
    # 手动旧分类“安全”
    rows = [
        ("1720-2026-01-05050359-1767603839650.msi", "app:unnamed-a",
         "待识别", "佛山小图科技有限公司", "9.3"),
        ("1827-2025-01-02093435-1735781675564.msi", "app:unnamed-b",
         "待识别", "佛山小图科技有限公司", "8.0"),
        ("putty.msi", "app:putty", "PuTTY", "Simon Tatham", "0.81"),
        ("DaVinci_Resolve_20.2.1_Windows.msi", "app:davinciresolve",
         "DaVinci Resolve", "Blackmagic Design Pty. Ltd.", "20.2.1.6"),
        ("photoshop.msi", "app:adobephotoshop", "Adobe Photoshop",
         "Adobe", "2024"),
        ("huorong.msi", "app:huorong", "火绒安全", "火绒", "6.0"),
    ]
    conn = sqlite3.connect(data / "library.db")
    for rel, key, name, pub, ver in rows:
        p = installers / rel
        p.write_bytes(b"fake-" + rel.encode())
        st = p.stat()
        conn.execute(
            "INSERT INTO files(rel_path,name,ext,platform,size,mtime,app_key,"
            "app_name,publisher,version,version_code,arch,channel,identity,"
            "icon_file,parse_status,parse_error,updated_at,category)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (rel, rel, ".msi", "windows", st.st_size, st.st_mtime, key, name,
             pub, ver, 0, "x64", "stable", "", "", "partial", "",
             1111111111.0, ""))
    conn.commit(); conn.close()

    env = {"DATA_DIR": str(data), "INSTALLERS_DIR": str(installers),
           "SOURCE_TYPE": "local", "ACCESS_PASSWORD": "admin-pass-123",
           "ADMIN_USERNAME": "admin", "SCAN_INTERVAL_MINUTES": "0"}
    proc, admin = start_server(env, ROOT)
    try:
        status, _ = admin.req("POST", "/api/login",
                              {"username": "admin",
                               "password": "admin-pass-123"})
        assert status == 200, status
        wait_scan_done(admin)  # 等启动扫描结束，避免与手动扫描撞车
        # 给无名两行补同图标哈希后触发扫描 -> 自动合并
        conn = sqlite3.connect(data / "library.db")
        conn.execute("UPDATE files SET icon_hash='0123456789abcdef'"
                     " WHERE app_name='待识别'")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS app_categories(app_key TEXT PRIMARY KEY,"
            " category TEXT NOT NULL, manual INTEGER NOT NULL DEFAULT 1,"
            " updated_at REAL, updated_by TEXT DEFAULT '')")
        conn.execute("INSERT OR REPLACE INTO app_categories VALUES"
                     "('app:火绒安全','安全',1,?, 'admin')", (time.time(),))
        conn.commit(); conn.close()
        _, before = admin.req("GET", "/api/apps")
        last_at = before["scan"]["last_at"]
        status, _ = admin.req("POST", "/api/scan")
        assert status == 200, status
        deadline = time.time() + 30
        while True:  # 等这一轮扫描真正结束（last_at 更新）
            _, data_out = admin.req("GET", "/api/apps")
            if (not data_out["scan"]["running"]
                    and data_out["scan"]["last_at"] != last_at):
                break
            assert time.time() < deadline, "扫描超时"
            time.sleep(0.3)
        _, data_out = admin.req("GET", "/api/apps")  # 扫描后重新拉取
        apps = {a["app_name"]: a for a in data_out["apps"]}
        # 豹图两版合并为一张卡，显示厂商+待识别
        unnamed = [a for a in data_out["apps"] if "待识别" in a["app_name"]]
        assert len(unnamed) == 1, [a['app_name'] for a in data_out['apps']]
        assert unnamed[0]["app_name"].startswith("佛山小图科技有限公司")
        assert unnamed[0]["file_count"] == 2, unnamed[0]
        versions = sorted(f["version"] for f in unnamed[0]["files"])
        assert versions == ["8.0", "9.3"], versions
        # 分类：达芬奇视频编辑、Photoshop 图像设计、PuTTY 手动旧“安全”迁移
        assert apps["DaVinci Resolve"]["software_category"] == "视频编辑", apps
        assert apps["Adobe Photoshop"]["software_category"] == "图像设计", apps
        assert apps["PuTTY"]["software_category"] == "终端与远程", apps["PuTTY"]
        assert apps["火绒安全"]["software_category"] == "安全防护", apps
        assert apps["火绒安全"]["category_manual"] is True, apps["火绒安全"]
        cats = {c["name"] for c in data_out["categories"]}
        assert "视频编辑" in cats and "图像设计" in cats, cats
        # 类型徽标数据 + 手动改类型
        putty_file = apps["PuTTY"]["files"][0]
        assert putty_file["package_type"] == "installer", putty_file
        status, r = admin.req("PUT", f"/api/admin/files/{putty_file['id']}",
                              {"package_type": "portable"})
        assert status == 200, r
        status, r = admin.req("GET", "/api/apps/detail?app_key=app%3Aputty")
        assert r["files"][0]["package_type"] == "portable", r["files"]
        # 合并建议接口可用
        status, r = admin.req("GET", "/api/admin/merge-suggestions")
        assert status == 200 and "suggestions" in r, r
        status, me = admin.req("GET", "/api/me")
        assert me["version"] == "1.6.8", me
    finally:
        proc.terminate()
    print("test_v150 OK")


def main():
    test_filename_and_shell()
    test_scrape_layers()
    test_integration()


if __name__ == "__main__":
    main()
