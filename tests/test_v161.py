"""v1.6.1 修复：头部重构/容量条/全局回顶/登录日志 IP/名称截断根因。

在镜像 rootfs 里跑：python tests/test_v161.py
"""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
sys.path.insert(0, str(Path(__file__).parent))
from app.parsers import clean_name  # noqa: E402
from test_auth import seed_old_db, start_server, wait_scan_done  # noqa: E402

ROOT = Path(__file__).parent.parent


def main():
    # bug6 根因：产品名里的 "for Windows" 不再被平台词剥掉
    assert clean_name("Clash for Windows") == "Clash for Windows", \
        clean_name("Clash for Windows")
    assert clean_name("Clash.for.Windows.Setup.0.20.39.exe") \
        .startswith("Clash"), clean_name("Clash.for.Windows.Setup.0.20.39.exe")
    assert clean_name("foo-windows-x64-setup.exe") == "foo"
    assert clean_name("CPU-Z x32,") == "CPU-Z x32", clean_name("CPU-Z x32,")
    assert clean_name("Some App for") == "Some App"

    html = (ROOT / "app" / "static" / "index.html").read_text()
    # 头部结构：名称行全宽 + 元信息第二行，无右侧固定列
    assert 'class="head-row head-main"' in html
    assert 'class="head-row head-meta app-meta"' in html
    assert 'class="card-side"' not in html
    assert ".head-main .app-name{flex:1 1 auto;min-width:0" in html
    assert "text-overflow:ellipsis" in html
    # 容量条形图 + 阈值变色
    assert 'class="disk-bar ${diskCls}"' in html
    assert "diskPct > 95" in html and "diskPct > 85" in html
    assert ".disk-bar.warn i" in html and ".disk-bar.danger i" in html
    # 全局回顶：后台/抽屉滚动容器都监听
    assert '["adminView","appDrawer","userDrawer"]' in html
    assert "backTopScroller" in html
    # 日志 IP 空显示 -
    assert 'esc(l.ip||"-")' in html and 'esc(a.ip||"-")' in html

    tmp = Path(tempfile.mkdtemp(prefix="il161-"))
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
        assert me["version"] == "1.6.8" and me["ip"], me
        # bug7：登录日志带 IP（直连 127.0.0.1）
        status, logs = admin.req("GET", "/api/admin/login-logs?limit=10")
        assert status == 200 and logs["logs"], logs
        assert logs["logs"][0]["ip"] == "127.0.0.1", logs["logs"][0]
        status, audit = admin.req("GET", "/api/admin/audit-logs?limit=10")
        assert any(a["ip"] for a in audit["logs"]), audit["logs"]
        # 统计概览磁盘数据供容量条渲染
        status, ov = admin.req("GET", "/api/admin/overview")
        disk = ov["stats"]["disk"]
        assert disk.get("total", 0) > 0 and disk["used"] >= 0 \
            and disk["free"] > 0, disk
    finally:
        proc.terminate()
    print("test_v161 OK")


if __name__ == "__main__":
    main()
