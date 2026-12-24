"""v1.4.0 测试：组权限/详情/来源设置/OpenList mock/下载去重/编辑刮削/版本状态。

在镜像 rootfs 里跑：python tests/test_v140.py
"""
import json
import os
import sqlite3
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse

sys.path.insert(0, str(Path(__file__).parent))
from test_auth import Client, seed_old_db, start_server, wait_scan_done  # noqa: E402

ROOT = Path(__file__).parent.parent


class OpenListMock(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, obj):
        raw = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        if self.path == "/api/auth/login":
            assert body["username"] == "ol" and body["password"] == "ol-pass"
            return self._json({"code": 200, "data": {"token": "tok123"}})
        assert self.headers.get("Authorization") == "tok123", self.headers
        if self.path == "/api/fs/list":
            if body["path"] == "/soft":
                return self._json({"code": 200, "data": {"total": 1, "content": [
                    {"name": "OlApp-2.0.0-setup.exe", "size": 1234, "is_dir": False,
                     "modified": "2026-12-01T10:00:00Z"}]}})
            return self._json({"code": 200, "data": {"total": 0, "content": []}})
        if self.path == "/api/fs/get":
            return self._json({"code": 200, "data": {
                "raw_url": f"http://127.0.0.1:{self.server.server_port}/d"
                           + body["path"]}})
        return self._json({"code": 404, "message": "nf"})

    def do_GET(self):
        path = unquote(urlparse(self.path).path)
        if path.startswith("/d/"):
            data = b"ol-fake-installer" * 100
            rng = self.headers.get("Range", "")
            if rng.startswith("bytes="):
                a, b = rng[6:].split("-")
                start, end = int(a or 0), int(b) if b else len(data) - 1
                chunk = data[start:end + 1]
                self.send_response(206)
                self.send_header("Content-Range", f"bytes {start}-{end}/{len(data)}")
            else:
                chunk = data
                self.send_response(200)
            self.send_header("Content-Length", str(len(chunk)))
            self.end_headers()
            self.wfile.write(chunk)
            return
        self.send_response(404); self.end_headers()


def main():
    tmp = Path(tempfile.mkdtemp(prefix="il140-"))
    data, installers = tmp / "data", tmp / "installers"
    seed_old_db(data, installers)
    env = {"DATA_DIR": str(data), "INSTALLERS_DIR": str(installers),
           "SOURCE_TYPE": "local", "ACCESS_PASSWORD": "admin-pass-123",
           "ADMIN_USERNAME": "admin", "SCAN_INTERVAL_MINUTES": "0"}
    proc, admin = start_server(env, ROOT)
    mock = HTTPServer(("127.0.0.1", 0), OpenListMock)
    threading.Thread(target=mock.serve_forever, daemon=True).start()
    try:
        st, d = admin.req("POST", "/api/login",
                          {"username": "admin", "password": "admin-pass-123"})
        assert st == 200, d
        wait_scan_done(admin)
        st, d = admin.req("GET", "/api/apps")
        assert st == 200 and d["total_apps"] == 2, d
        fl = next(a for a in d["apps"] if a["app_name"] == "FlClash")
        assert fl["version_status"]["state"] == "unbound", fl

        # 详情
        st, det = admin.req("GET", "/api/apps/detail?app_key=app%3Aflclash&platform=linux")
        assert st == 200 and det["platforms"][0]["platform"] == "linux", det
        assert det["description"] == "" and det["total_files"] == 1

        # 用户 + 用户组 + 软件组：组对组隐藏
        st, u = admin.req("POST", "/api/admin/users",
                          {"username": "AB", "password": "ab-pass-1234"})
        assert st == 200, u
        ab_id = u["id"]
        st, sg = admin.req("POST", "/api/admin/software-groups",
                           {"name": "代理工具", "app_keys": ["app:flclash"]})
        assert st == 200, sg
        st, ug = admin.req("POST", "/api/admin/user-groups",
                           {"name": "普通员工", "member_ids": [ab_id],
                            "hidden_software_groups": [str(sg["id"])]})
        assert st == 200, ug
        ab = Client(admin.port)
        st, d = ab.req("POST", "/api/login", {"username": "AB", "password": "ab-pass-1234"})
        assert st == 200, d
        st, d = ab.req("GET", "/api/apps")
        names = [a["app_name"] for a in d["apps"]]
        assert names == ["bowel"], names
        st, d = ab.req("GET", "/api/apps/detail?app_key=app%3Aflclash")
        assert st == 404, (st, d)
        st, eff = admin.req("GET", f"/api/admin/users/{ab_id}/effective-visibility")
        assert st == 200 and eff["hidden_count"] == 1, eff
        assert any("代理工具" in r for a in eff["apps"] for r in a["reasons"]), eff
        # 普通用户不能看来源设置
        st, d = ab.req("GET", "/api/admin/settings")
        assert st == 403, (st, d)

        # 下载去重：多次 start=0 只记一条
        st, d = admin.req("GET", "/api/apps")
        bowel = next(a for a in d["apps"] if a["app_name"] == "bowel")
        fid = bowel["files"][0]["id"]
        for _ in range(3):
            st, raw = admin.req("GET", f"/api/files/{fid}/download")
            assert st == 200
        st, raw = admin.req("GET", f"/api/files/{fid}/download",
                            headers={"Range": "bytes=2-5"})
        assert st == 206, st
        st, logs = admin.req("GET", "/api/admin/download-logs?limit=50")
        mine = [l for l in logs["logs"] if l["file_id"] == fid]
        assert len(mine) == 1, mine

        # 手动编辑 + 锁定 + 刮削应用（候选直传，不联网的部分）
        st, d = admin.req("PUT", "/api/admin/apps/meta",
                          {"app_key": "app:bowel", "display_name": "Bowel 工具",
                           "description": "手动简介", "open_source": "是",
                           "license": "MIT"})
        assert st == 200, d
        st, det = admin.req("GET", "/api/apps/detail?app_key=app%3Abowel")
        assert det["app_name"] == "Bowel 工具" and det["description"] == "手动简介", det
        st, d = admin.req("POST", "/api/admin/apps/scrape/apply",
                          {"app_key": "app:bowel", "candidate": {
                              "provider": "github", "external_id": "x/bowel",
                              "title": "Scraped Name", "description": "刮削简介",
                              "homepage": "https://example.com", "license": "GPL-3.0",
                              "repo_url": "https://github.com/x/bowel", "url": ""}})
        assert st == 200, d  # refresh 会联网失败但不影响绑定
        st, det = admin.req("GET", "/api/apps/detail?app_key=app%3Abowel")
        assert det["app_name"] == "Bowel 工具", det  # 锁定字段不被刮削覆盖
        assert det["homepage"] == "https://example.com", det

        # 版本状态：直接写绑定结果验证卡片/有更新筛选
        conn = sqlite3.connect(data / "library.db")
        conn.execute("UPDATE version_sources SET latest_version='9.9.9', status='ok'"
                     " WHERE app_key='app:bowel'")
        conn.commit(); conn.close()
        st, d = admin.req("GET", "/api/apps?has_update=1")
        assert [a["app_key"] for a in d["apps"]] == ["app:bowel"], d
        assert d["apps"][0]["version_status"]["state"] == "update"

        # 合并 + 文件级拆分
        st, d = admin.req("POST", "/api/admin/apps/merge",
                          {"from_key": "app:flclash", "to_key": "app:bowel"})
        assert st == 200 and d["moved"] == 1, d
        st, det = admin.req("GET", "/api/apps/detail?app_key=app%3Abowel")
        assert det["total_files"] == 2, det
        fl_file = next(f for f in det["files"] if "FlClash" in f["name"])
        st, d = admin.req("PUT", f"/api/admin/files/{fl_file['id']}",
                          {"app_name": "FlClash", "platform": "android-tv"})
        assert st == 200, d
        st, d = admin.req("GET", "/api/apps?platform=android-tv")
        assert d["total_apps"] == 1, d

        # 来源设置：UNC 拆分（只测 test 失败路径不保存）+ OpenList 保存生效
        st, d = admin.req("POST", "/api/admin/settings/test",
                          {"source_type": "openlist",
                           "openlist_url": f"http://127.0.0.1:{mock.server_port}",
                           "openlist_username": "ol", "openlist_password": "ol-pass",
                           "openlist_root": "/soft"})
        assert st == 200 and d["ok"] and d["files"] == 1, d
        st, d = admin.req("PUT", "/api/admin/settings",
                          {"source_type": "openlist",
                           "openlist_url": f"http://127.0.0.1:{mock.server_port}",
                           "openlist_username": "ol", "openlist_password": "ol-pass",
                           "openlist_root": "/soft", "rescan": True})
        assert st == 200 and d["source"] == "openlist", d
        # 密码不回显
        st, d = admin.req("GET", "/api/admin/settings")
        assert d["settings"]["openlist_password"] == "" and \
            d["settings"]["openlist_password_set"], d
        wait_scan_done(admin)
        st, d = admin.req("GET", "/api/apps")
        names = [a["app_name"] for a in d["apps"]]
        assert any("OlApp" in n for n in names), names
        # OpenList 下载代理 + Range
        ol = next(a for a in d["apps"] if "OlApp" in a["app_name"])
        fid = ol["files"][0]["id"]
        st, raw = admin.req("GET", f"/api/files/{fid}/download",
                            headers={"Range": "bytes=0-9"})
        assert st == 206 and len(raw) == 10, (st, raw)
        # UNC 解析
        sys.path.insert(0, str(ROOT))
        os.environ["DATA_DIR"] = str(data)
        from app.main import parse_unc
        assert parse_unc(r"\\192.168.1.10\共享名\软件") == {
            "smb_host": "192.168.1.10", "smb_share": "共享名",
            "smb_subpath": "软件"}
        print("test_v140 ALL PASSED")
    finally:
        proc.kill()
        mock.shutdown()


if __name__ == "__main__":
    main()
