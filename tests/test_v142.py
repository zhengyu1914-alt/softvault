"""v1.4.2 修复测试：卡片/详情头部图标错位（bug3）静态断言 + 版本。

在镜像 rootfs 里跑：python tests/test_v142.py
"""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from test_auth import seed_old_db, start_server  # noqa: E402

ROOT = Path(__file__).parent.parent


def main():
    html = (ROOT / "app" / "static" / "index.html").read_text()
    # 头部固定 flex 顶对齐，图标固定尺寸不收缩
    assert ".card-head{align-items:flex-start}" in html
    assert ".card-head .app-icon{flex:none;width:46px;height:46px}" in html
    assert ".card-head .titles{flex:1 1 auto;min-width:0" in html
    # 长名省略截断
    assert ".card-head .app-name{white-space:nowrap;overflow:hidden;text-overflow:ellipsis" in html
    # 元信息两行：类别/厂商一行，版本源/软件组一行，不换行挤压
    assert "const meta = [], meta2 = [];" in html
    assert 'meta2.push' in html and '${meta2.join("")}' in html
    assert ".card-head .app-meta{margin-top:0;flex-wrap:nowrap;overflow:hidden" in html
    # 1.6.1 bug5/6：名称独占一行全宽，取消右侧固定列，元信息第二行
    assert 'class="head-row head-main"' in html
    assert 'class="head-row head-meta app-meta"' in html
    assert 'class="card-side"' not in html
    assert ".head-main .app-name{flex:1 1 auto;min-width:0" in html
    # 详情抽屉头部同规则
    assert ".detail-head .titles{flex:1 1 auto;min-width:0" in html
    assert '<div class="titles"><h3 title=' in html
    assert ".detail-head h3{white-space:nowrap;overflow:hidden;text-overflow:ellipsis" in html
    # 手机单列头部收紧
    assert ".card-head .app-icon{width:42px;height:42px" in html

    tmp = Path(tempfile.mkdtemp(prefix="il142-"))
    data, installers = tmp / "data", tmp / "installers"
    seed_old_db(data, installers)
    env = {"DATA_DIR": str(data), "INSTALLERS_DIR": str(installers),
           "SOURCE_TYPE": "local", "ACCESS_PASSWORD": "admin-pass-123",
           "ADMIN_USERNAME": "admin", "SCAN_INTERVAL_MINUTES": "0"}
    proc, admin = start_server(env, ROOT)
    try:
        status, _ = admin.req("POST", "/api/login",
                              {"username": "admin", "password": "admin-pass-123"})
        assert status == 200, status
        status, me = admin.req("GET", "/api/me")
        assert me["authenticated"] and me["version"] == "1.6.8", me
        status, page = admin.req("GET", "/")
        assert status == 200 and b"SoftVault" in page
    finally:
        proc.terminate()
    print("test_v142 OK")


if __name__ == "__main__":
    main()
