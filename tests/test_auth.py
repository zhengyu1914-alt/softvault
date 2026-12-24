"""账号权限测试（1.1.0）：种子管理员、建用户、按软件隐藏、锁定、日志、旧库迁移。

真实起 uvicorn 子进程用 HTTP 验证（镜像内无 httpx，不依赖 TestClient）。
在镜像 rootfs 里跑：python tests/test_auth.py
"""
import http.client
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).parent.parent


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Client:
    def __init__(self, port):
        self.port = port
        self.cookie = ""

    def req(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        hdrs = {"User-Agent": "il-test/1.0"}
        if body is not None:
            hdrs["Content-Type"] = "application/json"
            body = json.dumps(body)
        if self.cookie:
            hdrs["Cookie"] = self.cookie
        if headers:
            hdrs.update(headers)
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        set_cookie = resp.getheader("Set-Cookie") or ""
        if "il_session=" in set_cookie:
            token = set_cookie.split("il_session=", 1)[1].split(";")[0]
            self.cookie = f"il_session={token}" if token else ""
        conn.close()
        try:
            data = json.loads(raw)
        except Exception:
            data = raw
        return resp.status, data


def start_server(env_extra, cwd):
    port = free_port()
    env = dict(os.environ)
    env.update(env_extra)
    env["PYTHONPATH"] = str(ROOT)
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app",
         "--host", "127.0.0.1", "--port", str(port)],
        cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    client = Client(port)
    for _ in range(100):
        if proc.poll() is not None:
            raise RuntimeError("uvicorn 启动失败:\n" + proc.stdout.read())
        try:
            status, _ = client.req("GET", "/api/health")
            if status == 200:
                return proc, client
        except OSError:
            pass
        time.sleep(0.2)
    proc.kill()
    raise RuntimeError("uvicorn 启动超时")


def seed_old_db(data_dir: Path, installers: Path):
    """预置 1.0.3 旧库：files 表（无账号表）+ 图标缓存 + 与磁盘一致的 size/mtime。"""
    data_dir.mkdir(parents=True)
    (data_dir / "icons").mkdir()
    (data_dir / "icons" / "flclash.png").write_bytes(b"\x89PNG\r\n\x1a\nfake")
    files = [
        ("proxy-test/FlClash-0.9.7-linux-amd64.deb", "app:flclash", "FlClash",
         "linux", "0.9.7", "x64", ".deb", "flclash.png", "proxy-test"),
        ("proxy-test/bowel-setup-0.5.11-amd64.exe", "app:bowel", "bowel",
         "windows", "0.5.11", "x64", ".exe", "", "proxy-test"),
    ]
    conn = sqlite3.connect(data_dir / "library.db")
    conn.execute(
        """CREATE TABLE files(
            id INTEGER PRIMARY KEY, rel_path TEXT UNIQUE NOT NULL,
            name TEXT, ext TEXT, platform TEXT, size INTEGER, mtime REAL,
            app_key TEXT, app_name TEXT, publisher TEXT, version TEXT,
            version_code INTEGER, arch TEXT, channel TEXT, identity TEXT,
            icon_file TEXT, parse_status TEXT, parse_error TEXT,
            updated_at REAL, category TEXT DEFAULT '')""")
    for rel, key, name, plat, ver, arch, ext, icon, cat in files:
        p = installers / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"fake-installer-" + rel.encode())
        st = p.stat()
        conn.execute(
            "INSERT INTO files(rel_path,name,ext,platform,size,mtime,app_key,app_name,"
            "publisher,version,version_code,arch,channel,identity,icon_file,"
            "parse_status,parse_error,updated_at,category)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (rel, Path(rel).name, ext, plat, st.st_size, st.st_mtime, key, name,
             "", ver, 0, arch, "stable", "", icon, "ok", "", 1111111111.0, cat))
    conn.commit()
    conn.close()


def wait_scan_done(client, timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        status, data = client.req("GET", "/api/apps")
        if status == 200 and not data["scan"]["running"] and data["scan"]["last_result"]:
            return data
        time.sleep(0.3)
    raise AssertionError("扫描未在超时内完成")


def test_auth_flow():
    tmp = Path(tempfile.mkdtemp(prefix="il-auth-test-"))
    data_dir, installers = tmp / "data", tmp / "installers"
    seed_old_db(data_dir, installers)
    proc, admin = start_server({
        "DATA_DIR": str(data_dir),
        "INSTALLERS_DIR": str(installers),
        "SOURCE_TYPE": "local",
        "SCAN_INTERVAL_MINUTES": "0",
        "ADMIN_USERNAME": "admin",
        "ACCESS_PASSWORD": "seed-pass-123",
        "SITE_NAME": "SoftVault",
        "SITE_SUBTITLE": "软件分发平台",
    }, cwd=ROOT)
    try:
        # 未登录：列表 401，me 显示来访 IP
        anon = Client(admin.port)
        status, _ = anon.req("GET", "/api/apps")
        assert status == 401, status
        status, me = anon.req("GET", "/api/me")
        assert status == 200 and not me["authenticated"] and me["ip"] == "127.0.0.1", me
        assert me["version"] == "1.6.8", me
        # 1.2.0 站点名：未登录的 /api/me 也带名称（登录页要用），且不泄露数据
        assert me["site_name"] == "SoftVault" and me["site_subtitle"] == "软件分发平台", me

        # 种子管理员登录（用户名 admin + ACCESS_PASSWORD 初始密码）
        status, data = admin.req("POST", "/api/login",
                                 {"username": "admin", "password": "wrong-pass"})
        assert status == 401, (status, data)
        status, data = admin.req("POST", "/api/login",
                                 {"username": "admin", "password": "seed-pass-123"})
        assert status == 200 and data["role"] == "admin" and data["ip"] == "127.0.0.1", data
        status, me = admin.req("GET", "/api/me")
        assert me["authenticated"] and me["username"] == "admin" and me["ip"], me

        # 旧库迁移：1.5.0 解析规则升级，旧缓存 exe 重新识别一次（deb 走缓存），
        # 数据保留（重解析失败保留旧识别结果）
        data = wait_scan_done(admin)
        assert data["total_files"] == 2 and data["total_apps"] == 2, data
        assert data["scan"]["last_result"]["skipped_cached"] == 1, data["scan"]
        assert data["scan"]["last_result"]["parsed"] == 1, data["scan"]
        # 1.2.0 平台筛选下沉到条目级：选 linux 只剩 FlClash 的 deb，计数随筛选走
        status, d = admin.req("GET", "/api/apps?platform=linux")
        assert status == 200 and d["total_apps"] == 1 and d["total_files"] == 1, d
        assert [f["platform"] for f in d["apps"][0]["files"]] == ["linux"], d
        assert d["apps"][0]["file_count"] == 1 and d["apps"][0]["total_file_count"] == 1, d
        status, d = admin.req("GET", "/api/apps?platform=android")
        assert status == 200 and d["total_apps"] == 0 and d["total_files"] == 0, d
        # 搜索+平台组合：linux 下搜 bowel 无结果，全部下搜 bowel 有结果
        status, d = admin.req("GET", "/api/apps?platform=linux&q=bowel")
        assert d["total_apps"] == 0, d
        status, d = admin.req("GET", "/api/apps?q=bowel")
        assert d["total_apps"] == 1, d
        conn = sqlite3.connect(data_dir / "library.db")
        assert conn.execute("SELECT COUNT(*) FROM files WHERE updated_at=1111111111.0").fetchone()[0] == 1  # deb 走缓存；exe 1.5.0 重识别一次
        # 密码哈希入库、无明文
        stored = conn.execute(
            "SELECT password_hash FROM users WHERE username='admin'").fetchone()[0]
        assert stored.startswith("pbkdf2_sha256$") and "seed-pass" not in stored, stored
        conn.close()
        flclash_id = next(f["id"] for g in data["apps"] if g["app_key"] == "app:flclash"
                          for f in g["files"])
        bowel_id = next(f["id"] for g in data["apps"] if g["app_key"] == "app:bowel"
                        for f in g["files"])

        # 建 A / AB 两用户
        for name in ("A", "AB"):
            status, data = admin.req("POST", "/api/admin/users",
                                     {"username": name, "password": f"{name}-pass-1234",
                                      "role": "user"})
            assert status == 200, (name, status, data)
        status, users = admin.req("GET", "/api/admin/users")
        ids = {u["username"]: u["id"] for u in users["users"]}
        assert set(ids) == {"admin", "A", "AB"}, users

        # 对 AB 隐藏 FlClash
        status, _ = admin.req("PUT", f"/api/admin/users/{ids['AB']}/visibility",
                              {"hidden_apps": ["app:flclash"],
                               "hidden_categories": [], "hidden_platforms": []})
        assert status == 200, status

        def login_as(name):
            c = Client(admin.port)
            status, data = c.req("POST", "/api/login",
                                 {"username": name, "password": f"{name}-pass-1234"})
            assert status == 200, (name, status, data)
            return c

        ab = login_as("AB")
        status, data = ab.req("GET", "/api/apps")
        names = [g["app_name"] for g in data["apps"]]
        assert names == ["bowel"], names
        assert data["total_apps"] == 1 and data["total_files"] == 1, data
        status, data = ab.req("GET", "/api/apps?q=flclash")
        assert data["total_apps"] == 0, data
        status, data = ab.req("GET", "/api/apps?platform=linux")
        assert data["total_apps"] == 0, data
        for path in (f"/api/files/{flclash_id}/download", f"/api/files/{flclash_id}/icon"):
            status, _ = ab.req("GET", path)
            assert status == 404, (path, status)
        # AB 能下载可见的 bowel，且产生下载审计
        status, raw = ab.req("GET", f"/api/files/{bowel_id}/download")
        assert status == 200 and b"fake-installer" in raw, status
        # 普通用户不能进后台、不能触发扫描
        for method, path in (("GET", "/api/admin/overview"), ("GET", "/api/admin/users"),
                             ("POST", "/api/scan")):
            status, _ = ab.req(method, path)
            assert status == 403, (method, path, status)

        # A 与管理员可见 FlClash；管理员 as_user 预览 AB 视角
        a = login_as("A")
        status, data = a.req("GET", "/api/apps")
        assert data["total_apps"] == 2, data
        status, _ = a.req("GET", f"/api/files/{flclash_id}/icon")
        assert status == 200, status
        status, data = admin.req("GET", f"/api/apps?as_user={ids['AB']}")
        assert [g["app_name"] for g in data["apps"]] == ["bowel"], data

        # 按平台批量隐藏叠加：对 A 隐藏 linux
        admin.req("PUT", f"/api/admin/users/{ids['A']}/visibility",
                  {"hidden_apps": [], "hidden_categories": [], "hidden_platforms": ["linux"]})
        status, data = a.req("GET", "/api/apps")
        assert [g["app_name"] for g in data["apps"]] == ["bowel"], data
        admin.req("PUT", f"/api/admin/users/{ids['A']}/visibility",
                  {"hidden_apps": [], "hidden_categories": [], "hidden_platforms": []})

        # 后台概览/日志：版本、最近登录 IP、登录与下载审计
        status, ov = admin.req("GET", "/api/admin/overview")
        assert ov["version"] == "1.6.8" and ov["total_users"] == 3 and ov["total_files"] == 2, ov
        status, users = admin.req("GET", "/api/admin/users")
        ab_row = next(u for u in users["users"] if u["username"] == "AB")
        assert ab_row["last_login_ip"] == "127.0.0.1" and ab_row["last_login_at"], ab_row
        assert ab_row["hidden_count"] == 1, ab_row
        status, logs = admin.req("GET", "/api/admin/login-logs")
        assert any(l["username"] == "AB" and l["success"] for l in logs["logs"]), logs
        assert any(l["username"] == "admin" and not l["success"] for l in logs["logs"]), logs
        status, dlogs = admin.req("GET", "/api/admin/download-logs")
        assert any(l["username"] == "AB" and "bowel" in l["rel_path"] for l in dlogs["logs"]), dlogs

        # 自助改密：旧密码失效、新密码可登录
        status, _ = a.req("POST", "/api/change-password",
                          {"old_password": "A-pass-1234", "new_password": "A-new-pass-5678"})
        assert status == 200, status
        c = Client(admin.port)
        status, _ = c.req("POST", "/api/login", {"username": "A", "password": "A-pass-1234"})
        assert status == 401, status
        status, _ = c.req("POST", "/api/login", {"username": "A", "password": "A-new-pass-5678"})
        assert status == 200, status

        # 管理员重置 AB 密码：旧会话失效
        status, _ = admin.req("POST", f"/api/admin/users/{ids['AB']}/reset-password",
                              {"password": "AB-reset-9999"})
        assert status == 200, status
        status, _ = ab.req("GET", "/api/apps")
        assert status == 401, status

        # 禁用 A：会话失效且不能登录；启用后恢复
        admin.req("PATCH", f"/api/admin/users/{ids['A']}", {"disabled": True})
        status, _ = a.req("GET", "/api/apps")
        assert status == 401, status
        c = Client(admin.port)
        status, _ = c.req("POST", "/api/login", {"username": "A", "password": "A-new-pass-5678"})
        assert status == 403, status
        admin.req("PATCH", f"/api/admin/users/{ids['A']}", {"disabled": False})

        # 不能删除/禁用自己
        status, _ = admin.req("DELETE", f"/api/admin/users/{ids['admin']}")
        assert status == 400, status
        status, _ = admin.req("PATCH", f"/api/admin/users/{ids['admin']}", {"disabled": True})
        assert status == 400, status

        # 删除 AB 后不能登录
        status, _ = admin.req("DELETE", f"/api/admin/users/{ids['AB']}")
        assert status == 200, status
        c = Client(admin.port)
        status, _ = c.req("POST", "/api/login", {"username": "AB", "password": "AB-reset-9999"})
        assert status == 401, status

        # 登录失败锁定：同 IP+用户名连续失败 5 次后 429（正确密码也被拒）
        admin.req("POST", "/api/admin/users",
                  {"username": "lockme", "password": "lock-pass-1234", "role": "user"})
        c = Client(admin.port)
        for _ in range(5):
            status, _ = c.req("POST", "/api/login",
                              {"username": "lockme", "password": "bad-pass-0000"})
            assert status == 401, status
        status, _ = c.req("POST", "/api/login",
                          {"username": "lockme", "password": "lock-pass-1234"})
        assert status == 429, status

        # 登出后会话失效
        status, _ = admin.req("POST", "/api/logout")
        assert status == 200, status
        status, _ = admin.req("GET", "/api/apps")
        assert status == 401, status
        print("test_auth_flow OK")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


def test_setup_required():
    """ACCESS_PASSWORD 为空且无用户：不建默认账号，接口 403 待初始化。"""
    tmp = Path(tempfile.mkdtemp(prefix="il-setup-test-"))
    (tmp / "installers").mkdir()
    proc, client = start_server({
        "DATA_DIR": str(tmp / "data"),
        "INSTALLERS_DIR": str(tmp / "installers"),
        "SOURCE_TYPE": "local",
        "SCAN_INTERVAL_MINUTES": "0",
        "ADMIN_USERNAME": "admin",
        "ACCESS_PASSWORD": "",
    }, cwd=ROOT)
    try:
        status, me = client.req("GET", "/api/me")
        assert status == 200 and me["setup_required"] and not me["authenticated"], me
        status, data = client.req("GET", "/api/apps")
        assert status == 403, (status, data)
        status, data = client.req("POST", "/api/login",
                                  {"username": "admin", "password": "admin"})
        assert status == 403, (status, data)
        print("test_setup_required OK")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    test_auth_flow()
    test_setup_required()
    print("ALL AUTH TESTS PASSED")
