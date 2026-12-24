"""UI/站点名测试（1.2.0）：独立登录页、SITE_NAME/SITE_SUBTITLE、平台条目级筛选。

真实起 uvicorn 子进程用 HTTP 验证。在镜像 rootfs 里跑：python tests/test_ui.py
"""
import http.client
import json
import os
import socket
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

    def req(self, method, path, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        hdrs = {"User-Agent": "il-ui-test/1.0"}
        if body is not None:
            hdrs["Content-Type"] = "application/json"
            body = json.dumps(body)
        if self.cookie:
            hdrs["Cookie"] = self.cookie
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        set_cookie = resp.getheader("Set-Cookie") or ""
        if "il_session=" in set_cookie:
            token = set_cookie.split("il_session=")[1].split(";")[0]
            self.cookie = f"il_session={token}" if token else ""
        conn.close()
        try:
            data = json.loads(raw)
        except Exception:
            data = raw.decode("utf-8", "replace")
        return resp.status, data


def start_server(env_extra):
    port = free_port()
    env = dict(os.environ)
    env.update(env_extra)
    env["PYTHONPATH"] = str(ROOT)
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app",
         "--host", "127.0.0.1", "--port", str(port)],
        cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True)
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


def main():
    tmp = Path(tempfile.mkdtemp(prefix="il-ui-test-"))
    data_dir, installers = tmp / "data", tmp / "installers"
    (installers / "proxy-test").mkdir(parents=True)
    (installers / "proxy-test" / "FlClash-0.9.7-linux-amd64.deb").write_bytes(b"fake-deb")
    (installers / "proxy-test" / "FlClash-0.9.7-android-arm64.apk").write_bytes(b"fake-apk")
    proc, admin = start_server({
        "DATA_DIR": str(data_dir),
        "INSTALLERS_DIR": str(installers),
        "SOURCE_TYPE": "local",
        "SCAN_INTERVAL_MINUTES": "0",
        "ADMIN_USERNAME": "admin",
        "ACCESS_PASSWORD": "seed-pass-123",
        "SITE_NAME": "MyVault",
        "SITE_SUBTITLE": "",
    })
    try:
        anon = Client(admin.port)
        # 未登录：主界面数据 401；首页是独立登录页结构，主界面默认隐藏，
        # 不再出现旧名称「安装包库」，且无任何外部资源引用
        status, _ = anon.req("GET", "/api/apps")
        assert status == 401, status
        status, html = anon.req("GET", "/")
        assert status == 200 and 'id="loginView"' in html, status
        assert 'id="appView" class="hidden"' in html
        assert "安装包库" not in html
        assert 'src="http' not in html and "src='http" not in html and 'href="http' not in html  # 无外部资源加载（placeholder 示例除外）
        # 1.2.1：未登录也可访问 logo/favicon（权限修复回归）
        for path, ctype in [("/logo.svg", "image/svg+xml"), ("/favicon.svg", "image/svg+xml"),
                            ("/favicon.ico", "image/"), ("/apple-touch-icon.png", "image/png")]:
            conn = http.client.HTTPConnection("127.0.0.1", anon.port, timeout=15)
            conn.request("GET", path); resp = conn.getresponse(); resp.read(); conn.close()
            assert resp.status == 200, (path, resp.status)
            assert ctype in (resp.getheader("Content-Type") or ""), (path, resp.getheader("Content-Type"))
        assert "max-width:1760px" in html and "normVer" in html
        # 1.4.0：类别筛选、瀑布流紧凑卡片、用户弹窗/详情抽屉、手机适配
        for marker in ['id="catTabs"', "renderCatTabs", "grid-col", "cat-chip",
                       'id="userModal"', 'id="userDrawer"', "openUserDetail",
                       "ufGroups", "openDetail", "adminSettings", "adminVersions", "@media (max-width:820px)"]:
            assert marker in html, marker
        # 1.4.0：四家官方 logo 样式内联 SVG + 主题三档切换
        for marker in ["#0078D4", "#2EAB66", "#F5A623", "data-theme-seg",
                       'data-theme-val="light"', 'data-theme-val="dark"',
                       'data-theme-val="system"', "sv-theme",
                       ':root[data-theme="dark"]']:
            assert marker in html, marker
        # 自定义站点名生效、副标题可留空
        status, me = anon.req("GET", "/api/me")
        assert me["site_name"] == "MyVault" and me["site_subtitle"] == "", me
        assert me["version"] == "1.6.8", me

        status, data = admin.req("POST", "/api/login",
                                 {"username": "admin", "password": "seed-pass-123"})
        assert status == 200 and data["site_name"] == "MyVault", data
        # 等启动扫描完成
        for _ in range(60):
            status, data = admin.req("GET", "/api/apps")
            if status == 200 and not data["scan"]["running"] and data["scan"]["last_result"]:
                break
            time.sleep(0.3)
        assert data["total_files"] == 2, data
        # 平台筛选条目级：android 只显示 apk 条目
        status, d = admin.req("GET", "/api/apps?platform=android")
        assert d["total_apps"] == 1 and d["total_files"] == 1, d
        assert [f["platform"] for f in d["apps"][0]["files"]] == ["android"], d
        assert d["apps"][0]["total_file_count"] == 2, d
        # 下载与后台可用
        fid = d["apps"][0]["files"][0]["id"]
        status, body = admin.req("GET", f"/api/files/{fid}/download")
        assert status == 200 and body == "fake-apk", (status, body)
        status, ov = admin.req("GET", "/api/admin/overview")
        assert status == 200 and ov["site_name"] == "MyVault" and ov["version"] == "1.6.8", ov
        print("UI TESTS OK")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    main()
