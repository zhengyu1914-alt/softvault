"""1.4.0 测试：登录策略(IP/MAC/时间)、UA 解析、审计、软件类别、旧库迁移。

单元部分直接 import app.main 的纯函数；HTTP 部分真实起 uvicorn 验证。
在镜像 rootfs 里跑：python tests/test_user_policy.py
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
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="il-policy-unit-"))
os.environ.setdefault("SOURCE_TYPE", "local")
os.environ.setdefault("INSTALLERS_DIR", tempfile.mkdtemp(prefix="il-policy-inst-"))

from app import main  # noqa: E402

CHROME_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
             "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
EDGE_UA = CHROME_UA + " Edg/131.0.0.0"
WECHAT_UA = ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) "
             "AppleWebKit/605.1.15 MicroMessenger/8.0.49")


def test_units():
    # IP 白名单：单 IP / CIDR / 空=不限 / 非法格式报错
    assert main.normalize_ip_rules("192.168.1.100, 192.168.1.0/24\n10.0.0.1") \
        == "192.168.1.100,192.168.1.0/24,10.0.0.1"
    assert main.ip_allowed("1.2.3.4", "")
    assert main.ip_allowed("192.168.1.100", "192.168.1.0/24")
    assert not main.ip_allowed("192.168.125.1", "192.168.1.0/24")
    assert main.ip_allowed("127.0.0.1", "127.0.0.1")
    try:
        main.normalize_ip_rules("999.1.1.1")
        raise AssertionError("非法 IP 应报错")
    except Exception as e:
        assert getattr(e, "status_code", None) == 400

    # MAC 归一化与校验
    assert main.normalize_macs("aa-bb-cc-dd-ee-ff") == "AA:BB:CC:DD:EE:FF"
    try:
        main.normalize_macs("not-a-mac")
        raise AssertionError("非法 MAC 应报错")
    except Exception as e:
        assert getattr(e, "status_code", None) == 400

    # 时间段/星期：普通段、跨夜段、星期限制（2026-12-23 是周三 weekday=2）
    wed_10 = datetime(2026, 12, 23, 10, 0)
    assert wed_10.weekday() == 2
    assert main.time_allowed(wed_10, "", "08:00-18:00")
    assert not main.time_allowed(wed_10, "", "18:00-23:00")
    assert main.time_allowed(wed_10, "0,1,2,3,4", "")
    assert not main.time_allowed(wed_10, "5,6", "")
    # 跨夜：周三 22:00-06:00，周四凌晨 02:00 仍属周三的段
    thu_02 = datetime(2026, 12, 24, 2, 0)
    assert main.time_allowed(thu_02, "2", "22:00-06:00")
    assert not main.time_allowed(thu_02, "3", "22:00-06:00")
    assert main.time_allowed(datetime(2026, 12, 23, 23, 30), "2", "22:00-06:00")
    assert not main.time_allowed(wed_10, "", "22:00-06:00")
    assert main.normalize_time_ranges("8:00-18:00,22:00-6:00") == "08:00-18:00,22:00-06:00"

    # UA 解析
    assert main.parse_ua(CHROME_UA)["label"] == "Chrome 131 / Windows"
    assert main.parse_ua(EDGE_UA)["browser"] == "Edge"
    assert main.parse_ua(WECHAT_UA)["label"].startswith("微信")
    assert main.parse_ua(WECHAT_UA)["os"] == "iOS"
    assert "Android" in main.parse_ua(
        "Mozilla/5.0 (Linux; Android 14) AppleWebKit Chrome/120.0 Mobile")["label"]
    assert "macOS" in main.parse_ua(
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Version/17.0 Safari/605")["label"]
    assert "Firefox" in main.parse_ua(
        "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Firefox/121.0")["label"]

    # 自动分类
    assert main.classify_app("Google Chrome") == "浏览器"
    assert main.classify_app("迅雷") == "下载工具"
    assert main.classify_app("微信", "", ["安卓"]) == "通讯社交"
    assert main.classify_app("搜狗输入法") == "输入法"
    assert main.classify_app("WinRAR") == "解压缩"
    assert main.classify_app("驱动总裁") == "驱动"
    assert main.classify_app("FlClash") == "网络工具"
    assert main.classify_app("MobaXterm") == "终端与远程"
    assert main.classify_app("SomeRandomThing") == "其他"
    print("unit OK")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Client:
    def __init__(self, port, ua=CHROME_UA):
        self.port, self.cookie, self.ua = port, "", ua

    def req(self, method, path, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        hdrs = {"User-Agent": self.ua}
        if body is not None:
            hdrs["Content-Type"] = "application/json"
            body = json.dumps(body)
        if self.cookie:
            hdrs["Cookie"] = self.cookie
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        sc = resp.getheader("Set-Cookie") or ""
        if "il_session=" in sc:
            token = sc.split("il_session=", 1)[1].split(";", 1)[0]
            self.cookie = f"il_session={token}" if token else ""
        conn.close()
        try:
            data = json.loads(raw)
        except Exception:
            data = raw.decode("utf-8", "ignore")
        return resp.status, data


def start_server(env_extra):
    port = free_port()
    env = dict(os.environ)
    env.update(env_extra)
    env["PYTHONPATH"] = str(ROOT)
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app",
         "--host", "127.0.0.1", "--port", str(port)],
        cwd=ROOT, env=env, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True)
    client = Client(port)
    for _ in range(100):
        if proc.poll() is not None:
            raise RuntimeError("uvicorn 启动失败:\n" + proc.stdout.read())
        try:
            if client.req("GET", "/api/health")[0] == 200:
                return proc, client
        except OSError:
            pass
        time.sleep(0.2)
    proc.kill()
    raise RuntimeError("uvicorn 启动超时")


def seed_old_db(data_dir: Path, installers: Path):
    """1.2.x 旧库：files + users(无策略列) + login_logs(无 mac 列)，验证迁移。"""
    data_dir.mkdir(parents=True)
    (data_dir / "icons").mkdir()
    files = [
        ("浏览器/GoogleChrome-131-x64.exe", "app:chrome", "Google Chrome",
         "windows", "131.0", ".exe", "浏览器"),
        ("proxy-test/FlClash-0.9.7-linux-amd64.deb", "app:flclash", "FlClash",
         "linux", "0.9.7", ".deb", "proxy-test"),
        ("微信/WeChat-4.1-x64.exe", "app:wechat", "微信",
         "windows", "4.1", ".exe", "微信"),
    ]
    conn = sqlite3.connect(data_dir / "library.db")
    conn.execute(
        """CREATE TABLE files(id INTEGER PRIMARY KEY, rel_path TEXT UNIQUE NOT NULL,
            name TEXT, ext TEXT, platform TEXT, size INTEGER, mtime REAL,
            app_key TEXT, app_name TEXT, publisher TEXT, version TEXT,
            version_code INTEGER, arch TEXT, channel TEXT, identity TEXT,
            icon_file TEXT, parse_status TEXT, parse_error TEXT,
            updated_at REAL, category TEXT DEFAULT '')""")
    for rel, key, name, plat, ver, ext, cat in files:
        p = installers / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"fake-" + rel.encode())
        st = p.stat()
        conn.execute(
            "INSERT INTO files(rel_path,name,ext,platform,size,mtime,app_key,"
            "app_name,publisher,version,version_code,arch,channel,identity,"
            "icon_file,parse_status,parse_error,updated_at,category)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (rel, Path(rel).name, ext, plat, st.st_size, st.st_mtime, key, name,
             "", ver, 0, "x64", "stable", "", "", "ok", "", 1111111111.0, cat))
    conn.execute(
        """CREATE TABLE users(id INTEGER PRIMARY KEY,
            username TEXT UNIQUE NOT NULL COLLATE NOCASE,
            password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user',
            disabled INTEGER NOT NULL DEFAULT 0,
            created_at REAL, last_login_at REAL, last_login_ip TEXT DEFAULT '')""")
    conn.execute(
        """CREATE TABLE login_logs(id INTEGER PRIMARY KEY, ts REAL,
            username TEXT, user_id INTEGER, ip TEXT DEFAULT '',
            user_agent TEXT DEFAULT '', success INTEGER, reason TEXT DEFAULT '')""")
    conn.commit()
    conn.close()


def test_http():
    tmp = Path(tempfile.mkdtemp(prefix="il-policy-test-"))
    data_dir, installers = tmp / "data", tmp / "installers"
    seed_old_db(data_dir, installers)
    # 假 ARP 表：127.0.0.1 对应 AA:BB:CC:DD:EE:FF
    arp = tmp / "arp"
    arp.write_text("IP address       HW type     Flags       HW address            Mask     Device\n"
                   "127.0.0.1        0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0\n")
    proc, admin = start_server({
        "DATA_DIR": str(data_dir), "INSTALLERS_DIR": str(installers),
        "SOURCE_TYPE": "local", "SCAN_INTERVAL_MINUTES": "0",
        "ADMIN_USERNAME": "admin", "ACCESS_PASSWORD": "seed-pass-123",
        "ARP_TABLE_PATH": str(arp),
    })
    try:
        status, me = admin.req("GET", "/api/me")
        assert me["version"] == "1.6.8", me
        status, _ = admin.req("POST", "/api/login",
                              {"username": "admin", "password": "seed-pass-123"})
        assert status == 200, status
        # 等扫描（旧缓存不重解析）
        for _ in range(60):
            status, data = admin.req("GET", "/api/apps")
            if status == 200 and not data["scan"]["running"] and data["scan"]["last_result"]:
                break
            time.sleep(0.3)
        assert data["total_apps"] == 3, data
        assert data["scan"]["last_result"]["skipped_cached"] == 1, data["scan"]  # 1.5.0 exe 重识别一次
        # 自动分类 + 类别计数
        cats = {g["app_name"]: g["software_category"] for g in data["apps"]}
        assert cats == {"Google Chrome": "浏览器", "FlClash": "网络工具",
                        "微信": "通讯社交"}, cats
        assert {c["name"]: c["count"] for c in data["categories"]} == \
            {"浏览器": 1, "网络工具": 1, "通讯社交": 1}, data["categories"]
        # 类别筛选 + 平台叠加
        status, d = admin.req("GET", "/api/apps?category=" + quote("浏览器"))
        assert [g["app_name"] for g in d["apps"]] == ["Google Chrome"], d
        status, d = admin.req("GET", "/api/apps?category=" + quote("浏览器")
                              + "&platform=linux")
        assert d["total_apps"] == 0, d
        status, d = admin.req("GET", "/api/apps?category=" + quote("网络工具")
                              + "&platform=linux")
        assert d["total_apps"] == 1, d
        # 手动改类别持久化 + 恢复自动
        status, _ = admin.req("PUT", "/api/admin/apps/category",
                              {"app_key": "app:flclash", "category": "系统工具"})
        assert status == 200, status
        status, d = admin.req("GET", "/api/apps?category=" + quote("系统工具"))
        assert [g["app_name"] for g in d["apps"]] == ["FlClash"], d
        assert d["apps"][0]["category_manual"] is True
        status, _ = admin.req("PUT", "/api/admin/apps/category",
                              {"app_key": "app:flclash", "category": ""})
        assert status == 200
        status, d = admin.req("GET", "/api/apps?q=flclash")
        assert d["apps"][0]["software_category"] == "网络工具", d

        # 建带 IP 白名单的用户：不在名单拒绝
        status, u = admin.req("POST", "/api/admin/users", {
            "username": "ipuser", "password": "ip-pass-1234", "role": "user",
            "remark": "测试", "allowed_ips": "192.168.1.0/24"})
        assert status == 200, (status, u)
        c = Client(admin.port)
        status, d = c.req("POST", "/api/login",
                          {"username": "ipuser", "password": "ip-pass-1234"})
        assert status == 403 and "IP" in d["detail"], (status, d)
        # 改为允许 127.0.0.1 后可登录；再收紧策略，已有会话下次请求失效
        status, users = admin.req("GET", "/api/admin/users?page_size=50")
        ids = {x["username"]: x["id"] for x in users["users"]}
        assert users["stats"]["total"] == 2 and users["stats"]["admins"] == 1, users
        assert users["server_time"], users
        admin.req("PATCH", f"/api/admin/users/{ids['ipuser']}",
                  {"allowed_ips": "127.0.0.0/8"})
        status, _ = c.req("POST", "/api/login",
                          {"username": "ipuser", "password": "ip-pass-1234"})
        assert status == 200, status
        assert c.req("GET", "/api/apps")[0] == 200
        admin.req("PATCH", f"/api/admin/users/{ids['ipuser']}",
                  {"allowed_ips": "10.0.0.0/8"})
        assert c.req("GET", "/api/apps")[0] == 401
        admin.req("PATCH", f"/api/admin/users/{ids['ipuser']}", {"allowed_ips": ""})

        # 时间策略：只允许明天星期 -> 拒绝；允许今天+全天 -> 放行
        today = datetime.now().weekday()
        tomorrow = (today + 1) % 7
        admin.req("POST", "/api/admin/users", {
            "username": "timeuser", "password": "time-pass-1234",
            "allowed_weekdays": [tomorrow]})
        c2 = Client(admin.port)
        status, d = c2.req("POST", "/api/login",
                           {"username": "timeuser", "password": "time-pass-1234"})
        assert status == 403 and "时间" in d["detail"], (status, d)
        status, users = admin.req("GET", "/api/admin/users?page_size=50")
        ids = {x["username"]: x["id"] for x in users["users"]}
        now = datetime.now()
        start = (now - timedelta(hours=1)).strftime("%H:%M")
        end = (now + timedelta(hours=1)).strftime("%H:%M")
        rng = f"{start}-{end}" if start < end else "00:00-23:59"
        admin.req("PATCH", f"/api/admin/users/{ids['timeuser']}",
                  {"allowed_weekdays": [today], "allowed_time_ranges": rng})
        status, _ = c2.req("POST", "/api/login",
                           {"username": "timeuser", "password": "time-pass-1234"})
        assert status == 200, status

        # MAC：绑定匹配放行；绑定不匹配拒绝
        admin.req("POST", "/api/admin/users", {
            "username": "macok", "password": "mac-pass-1234",
            "mac_addresses": "AA:BB:CC:DD:EE:FF"})
        c3 = Client(admin.port)
        assert c3.req("POST", "/api/login",
                      {"username": "macok", "password": "mac-pass-1234"})[0] == 200
        admin.req("POST", "/api/admin/users", {
            "username": "macbad", "password": "mac-pass-1234",
            "mac_addresses": "11:22:33:44:55:66"})
        c4 = Client(admin.port)
        status, d = c4.req("POST", "/api/login",
                           {"username": "macbad", "password": "mac-pass-1234"})
        assert status == 200, (status, d)  # 1.4.0 起 MAC 校验已去掉

        # MAC 查不到：默认放行+日志标注；强制模式拒绝（把 ARP 表清空后新用户）
        arp.write_text("IP address       HW type     Flags       HW address            Mask     Device\n")
        admin.req("POST", "/api/admin/users", {
            "username": "macfree", "password": "mac-pass-1234",
            "mac_addresses": "11:22:33:44:55:66"})
        c5 = Client(admin.port)
        assert c5.req("POST", "/api/login",
                      {"username": "macfree", "password": "mac-pass-1234"})[0] == 200
        admin.req("POST", "/api/admin/users", {
            "username": "macstrict", "password": "mac-pass-1234",
            "mac_addresses": "11:22:33:44:55:66", "mac_strict": True})
        c6 = Client(admin.port)
        status, d = c6.req("POST", "/api/login",
                           {"username": "macstrict", "password": "mac-pass-1234"})
        assert status == 200, (status, d)  # 强制 MAC 同样已去掉
        # 恢复 ARP，避免已有会话复检时 macok 被踢（查不到默认放行其实没事）
        arp.write_text("IP address       HW type     Flags       HW address            Mask     Device\n"
                       "127.0.0.1        0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0\n")

        # 非法策略输入 400
        status, _ = admin.req("POST", "/api/admin/users", {
            "username": "badip", "password": "bad-pass-1234",
            "allowed_ips": "not-an-ip"})
        assert status == 400, status
        status, _ = admin.req("POST", "/api/admin/users", {
            "username": "badtime", "password": "bad-pass-1234",
            "allowed_time_ranges": "25:00-26:00"})
        assert status == 400, status

        # 下载 + 复制路径产生审计；用户详情含登录/下载/操作日志与浏览器
        status, d = c3.req("GET", "/api/apps?q=chrome")
        fid = d["apps"][0]["files"][0]["id"]
        assert c3.req("GET", f"/api/files/{fid}/download")[0] == 200
        assert c3.req("POST", f"/api/files/{fid}/copy-path-log")[0] == 200
        status, users = admin.req("GET", "/api/admin/users?page_size=50&q=macok")
        assert users["total"] == 1, users
        macok_id = users["users"][0]["id"]
        assert users["users"][0]["last_login_browser"] == "Chrome 131 / Windows", users
        status, detail = admin.req("GET", f"/api/admin/users/{macok_id}/detail")
        assert status == 200, detail
        assert "mac_addresses" not in detail["user"], detail
        assert any(l["success"] and l["browser"] == "Chrome 131 / Windows"
                   for l in detail["login_logs"]), detail["login_logs"]
        assert any("Chrome" in (x["app_name"] or "") for x in detail["downloads"]), detail
        actions = {a["action"] for a in detail["audit_logs"]}
        assert {"login_success", "download", "copy_smb_path",
                "admin_create_user"} <= actions, actions

        # 审计日志筛选：按类型 + 按用户；策略拒绝有记录
        status, logs = admin.req("GET", "/api/admin/audit-logs?action=login_policy_denied")
        assert logs["logs"] and all(
            l["action"] == "login_policy_denied" for l in logs["logs"]), logs
        status, logs = admin.req("GET", "/api/admin/audit-logs?q=ipuser")
        assert any(l["action"] == "login_policy_denied" for l in logs["logs"]), logs
        status, llogs = admin.req("GET", "/api/admin/login-logs?q=macfree")
        assert any(l["success"] for l in llogs["logs"]), llogs

        # 分页与筛选
        status, users = admin.req("GET", "/api/admin/users?page=1&page_size=3")
        assert len(users["users"]) == 3 and users["total"] >= 7, users
        status, users = admin.req("GET", "/api/admin/users?role=admin")
        assert users["total"] == 1, users

        # 旧库迁移：策略列与新表存在，files 缓存 updated_at 未变
        conn = sqlite3.connect(data_dir / "library.db")
        ucols = {r[1] for r in conn.execute("PRAGMA table_info(users)")}
        assert {"remark", "allowed_ips", "mac_addresses", "mac_strict",
                "allowed_weekdays", "allowed_time_ranges",
                "last_login_ua"} <= ucols, ucols
        tables = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        assert {"app_categories", "audit_logs"} <= tables, tables
        assert conn.execute(
            "SELECT COUNT(*) FROM files WHERE updated_at=1111111111.0"
        ).fetchone()[0] == 1  # 1.5.0 exe 重识别一次，其余走缓存
        conn.close()
        print("http OK")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    test_units()
    test_http()
    print("ALL USER POLICY TESTS PASSED")
