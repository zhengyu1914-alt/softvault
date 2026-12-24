"""v1.4.1 修复测试：卡片错位 CSS、登录页记住账号、会话无操作超时。

在镜像 rootfs 里跑：python tests/test_v141.py
"""
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from test_auth import Client, seed_old_db, start_server  # noqa: E402

ROOT = Path(__file__).parent.parent


def main():
    # ---- 静态修复断言（bug1 列宽封顶 / bug2 图标分离 + 记住账号）----
    html = (ROOT / "app" / "static" / "index.html").read_text()
    assert ".grid-col{flex:1 1 0;max-width:560px}" in html
    assert "main.grid{justify-content:flex-start}" in html
    assert 'id="rememberMe"' in html and "记住账号并保持登录" in html
    assert "sv-remember-user" in html and "applyRemembered" in html
    assert "padding-left:46px" in html
    assert '<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M2.5 12S6 5' not in html
    assert 'autocomplete="off"' in html
    assert "session_idle_timeout_minutes" in html and "stIdle" in html
    assert "armIdleTimer" in html

    tmp = Path(tempfile.mkdtemp(prefix="il141-"))
    data, installers = tmp / "data", tmp / "installers"
    seed_old_db(data, installers)
    env = {"DATA_DIR": str(data), "INSTALLERS_DIR": str(installers),
           "SOURCE_TYPE": "local", "ACCESS_PASSWORD": "admin-pass-123",
           "ADMIN_USERNAME": "admin", "SCAN_INTERVAL_MINUTES": "0"}
    proc, admin = start_server(env, ROOT)
    try:
        # 不勾记住：12 小时会话、remember=0
        status, _ = admin.req("POST", "/api/login",
                              {"username": "admin", "password": "admin-pass-123"})
        assert status == 200, status
        status, me = admin.req("GET", "/api/me")
        assert me["authenticated"] and me["version"] == "1.6.8", me
        assert me["session_idle_timeout_minutes"] == 0, me  # 默认关闭
        conn = sqlite3.connect(data / "library.db")
        row = conn.execute(
            "SELECT remember, expires_at-created_at, last_seen_at FROM sessions").fetchone()
        assert row[0] == 0 and abs(row[1] - 12 * 3600) < 5 and row[2], row
        conn.close()

        # 普通用户不能改会话超时（仅管理员）
        status, _ = admin.req("POST", "/api/admin/users",
                              {"username": "AB", "password": "ab-pass-1234", "role": "user"})
        assert status in (200, 201), status
        ab = Client(admin.port)
        status, _ = ab.req("POST", "/api/login",
                           {"username": "AB", "password": "ab-pass-1234", "remember": True})
        assert status == 200, status
        status, _ = ab.req("PUT", "/api/admin/settings",
                           {"session_idle_timeout_minutes": "60"})
        assert status == 403, status
        # 勾记住：长会话 remember=1（默认 30 天）
        conn = sqlite3.connect(data / "library.db")
        row = conn.execute(
            "SELECT s.remember, s.expires_at-s.created_at FROM sessions s"
            " JOIN users u ON u.id=s.user_id WHERE u.username='AB'").fetchone()
        assert row[0] == 1 and row[1] > 29 * 86400, row
        conn.close()

        # 管理员设 60 分钟超时；非法值拒绝
        status, _ = admin.req("PUT", "/api/admin/settings",
                              {"session_idle_timeout_minutes": "abc"})
        assert status == 400, status
        status, _ = admin.req("PUT", "/api/admin/settings",
                              {"session_idle_timeout_minutes": "60"})
        assert status == 200, status
        status, d = admin.req("GET", "/api/admin/settings")
        assert d["settings"]["session_idle_timeout_minutes"] == "60", d
        status, me = admin.req("GET", "/api/me")
        assert me["session_idle_timeout_minutes"] == 60, me

        # 活动时间回拨 61 分钟 -> 服务端判定超时，登录态失效
        conn = sqlite3.connect(data / "library.db")
        conn.execute("UPDATE sessions SET last_seen_at=?", (time.time() - 61 * 60,))
        conn.commit(); conn.close()
        status, me = admin.req("GET", "/api/me")
        assert status == 200 and not me["authenticated"], me
        status, _ = admin.req("GET", "/api/apps")
        assert status == 401, status

        # 重新登录后活动正常；关掉超时后回拨也不失效
        status, _ = admin.req("POST", "/api/login",
                              {"username": "admin", "password": "admin-pass-123",
                               "remember": True})
        assert status == 200, status
        status, _ = admin.req("PUT", "/api/admin/settings",
                              {"session_idle_timeout_minutes": "0"})
        assert status == 200, status
        conn = sqlite3.connect(data / "library.db")
        conn.execute("UPDATE sessions SET last_seen_at=?", (time.time() - 999 * 60,))
        conn.commit(); conn.close()
        status, me = admin.req("GET", "/api/me")
        assert me["authenticated"], me
        print("test_v141 ALL PASSED")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


if __name__ == "__main__":
    main()
