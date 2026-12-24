"""v1.6.4：站内确认弹窗/刮削弹窗布局与候选相关性/弹窗统一关闭。

在镜像 rootfs 里跑：python tests/test_v164.py
"""
import base64
import re
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
sys.path.insert(0, str(Path(__file__).parent))
from test_auth import seed_old_db, start_server, wait_scan_done  # noqa: E402

ROOT = Path(__file__).parent.parent


def unit_checks():
    from app.version_sources import (_bing_real_url, _filter_candidates,
                                     _parse_bing_html, search_candidates)

    # Bing 跳转链接解真实网址 + 去重 + 摘要去长链接
    real = "https://fastgestures.example.com/download"
    enc = "a1" + base64.urlsafe_b64encode(
        real.encode()).decode().rstrip("=")
    jump = f"https://www.bing.com/ck/a?p=x&u={enc}&ntb=1"
    assert _bing_real_url(jump) == real
    html = (
        f'<li class="b_algo"><h2><a href="{jump}">FastGestures 官网</a></h2>'
        f"<p>鼠标手势软件 {real}</p></li>"
        f'<li class="b_algo"><h2><a href="{jump}">重复</a></h2><p>x</p></li>'
        '<li class="b_algo"><h2><a href="https://www.bilibili.com/">'
        "bilibili</a></h2><p>视频</p></li>")
    rows = _parse_bing_html(html)
    assert [r["url"] for r in rows] == [real, "https://www.bilibili.com/"], rows
    assert "http" not in rows[0]["description"], rows

    # 相关性过滤：无关低置信候选丢弃，相关/高置信保留
    cands = [
        {"provider": "wikipedia", "external_id": "en:Gesture drawing",
         "title": "Gesture drawing", "confidence": 0.6,
         "homepage": "", "url": ""},
        {"provider": "bing", "external_id": "https://www.bilibili.com/",
         "title": "bilibili", "confidence": 0.55,
         "homepage": "https://www.bilibili.com/", "url": ""},
        {"provider": "bing", "external_id": real,
         "title": "FastGestures 官网下载", "confidence": 0.65,
         "homepage": real, "url": real},
        {"provider": "github", "external_id": "a/FastGestures",
         "title": "FastGestures", "confidence": 0.9,
         "homepage": "", "url": ""},
    ]
    kept = _filter_candidates(cands, "FastGestures")
    assert [c["title"] for c in kept] == [
        "FastGestures 官网下载", "FastGestures"], kept

    # search_candidates(include_web) 全链路 mock：维基/Bing 无关结果不返回，
    # Bing 查询带限定词、候选网址为真实目标
    seen = []

    def fetcher(url, proxy="", timeout=10, headers=None):
        seen.append(url)
        if "wikipedia.org" in url:
            return {"query": {"pages": {"1": {
                "title": "Gesture drawing",
                "extract": "A gesture drawing is a laying in of the action.",
                "fullurl": "https://en.wikipedia.org/wiki/Gesture_drawing",
                "pageprops": {}}}}}
        if "bing.com/search" in url:
            return html
        from app.version_sources import VersionSourceError
        raise VersionSourceError("未找到（404）", status=404)

    got = search_candidates("FastGestures", "", "", fetcher=fetcher,
                            include_web=True)
    assert [c["provider"] for c in got] == ["bing"], got
    assert got[0]["external_id"] == real and got[0]["homepage"] == real, got
    bing_q = next(u for u in seen if "bing.com/search" in u)
    assert "%E8%BD%AF%E4%BB%B6" in bing_q, bing_q  # 查询含「软件」限定词


def main():
    html = (ROOT / "app" / "static" / "index.html").read_text()
    # bug13：无浏览器原生 confirm/alert/prompt，站内确认弹窗齐全
    assert not re.search(r"(?<![\w.])confirm\s*\(", html)
    assert not re.search(r"(?<![\w.])alert\s*\(", html)
    assert not re.search(r"(?<![\w.])prompt\s*\(", html)
    for token in ('id="confirmModal"', "siteConfirm", "settleConfirm",
                  "一键下载官网新版", "开始下载"):
        assert token in html, token
    # 1.6.8 新增刮削错平台确认 + 错绑修复确认，共 10 处站内确认
    assert html.count("await siteConfirm") == 10, html.count("await siteConfirm")
    # bug14：弹窗居中限宽/无横溢/候选断行省略
    for token in ("max-width:min(640px,calc(100vw - 36px))",
                  "overflow-x:hidden", ".cand-main{flex:1;min-width:0}",
                  ".cand-desc", "text-overflow:ellipsis", "cand-meta"):
        assert token in html, token
    # 所有弹窗统一关闭：❌（pwd/user/generic/confirm 各一）+ 遮罩 + Esc
    assert html.count("data-close-modal") >= 4
    assert html.count('class="modal-close"') >= 4
    for token in ('querySelectorAll(".modal")', 'e.key !== "Escape"',
                  "closeModalEl"):
        assert token in html, token

    unit_checks()

    tmp = Path(tempfile.mkdtemp(prefix="il164-"))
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
    finally:
        proc.terminate()
    print("test_v164 ok")


if __name__ == "__main__":
    main()
