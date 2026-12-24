"""v1.6.3：真删除二级确认/日志列宽/筛选对齐/顶栏去来源。

在镜像 rootfs 里跑：python tests/test_v162.py
"""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
sys.path.insert(0, str(Path(__file__).parent))
from test_auth import Client, seed_old_db, start_server, wait_scan_done  # noqa: E402

ROOT = Path(__file__).parent.parent


def main():
    html = (ROOT / "app" / "static" / "index.html").read_text()
    # bug8：类别行无文字标签，与平台行左对齐
    assert '<span class="row-lbl">类别</span>' not in html
    assert '$("catTabs").innerHTML = chips.join("");' in html
    # 顶栏去来源
    assert "个安装包${platTxt} · 来源" not in html
    assert "来源只在后台显示" in html
    # 日志列宽：固定布局+时间不折行+colgroup
    assert "table.log-table{table-layout:fixed" in html
    assert "table.log-table td.log-time{white-space:nowrap" in html
    assert html.count('class="log-table"') == 3
    assert '<col class="col-time">' in html
    # 删除二级确认前端流程
    assert "deleteFilesConfirm" in html and "deleteFilesStep2" in html
    # 1.6.6 删除弹窗文案优化：确认删除？/永久删除/无法恢复
    assert "确认删除？" in html and "永久删除" in html and "无法恢复" in html
    assert "cleanup-check" in html and "deleteCleanupChecked" in html

    tmp = Path(tempfile.mkdtemp(prefix="il162-"))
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
        apps = wait_scan_done(admin)
        assert apps["total_files"] == 2, apps
        ids = {g["app_key"]: g["files"][0]["id"] for g in apps["apps"]}
        bowel = installers / "proxy-test/bowel-setup-0.5.11-amd64.exe"
        flclash = installers / "proxy-test/FlClash-0.9.7-linux-amd64.deb"
        assert bowel.exists() and flclash.exists()

        # 未二级确认（无 confirm）拒绝，文件不动
        status, r = admin.req("POST", "/api/admin/files/delete",
                              {"file_ids": [ids["app:bowel"]]})
        assert status == 400 and bowel.exists(), (status, r)
        # 普通用户无权删除
        status, _ = admin.req("POST", "/api/admin/users",
                              {"username": "AB", "password": "AB-pass-1234",
                               "role": "user"})
        assert status == 200, status
        user = Client(admin.port)
        status, _ = user.req("POST", "/api/login",
                             {"username": "AB", "password": "AB-pass-1234"})
        assert status == 200, status
        status, r = user.req("POST", "/api/admin/files/delete",
                             {"file_ids": [ids["app:bowel"]], "confirm": True})
        assert status == 403 and bowel.exists(), (status, r)
        # 未登录拒绝
        anon = Client(admin.port)
        status, _ = anon.req("POST", "/api/admin/files/delete",
                             {"file_ids": [ids["app:bowel"]], "confirm": True})
        assert status == 401 and bowel.exists(), status

        # 失败保留：原文件已不在时报错且 DB 记录保留
        flclash.unlink()
        status, r = admin.req("POST", "/api/admin/files/delete",
                              {"file_ids": [ids["app:flclash"]],
                               "confirm": True})
        assert status == 200 and not r["deleted"] and r["failed"], r
        status, d = admin.req("GET", "/api/apps")
        assert d["total_files"] == 2, d  # 记录保留

        # 真删除成功：原文件消失、DB 清除、审计有记录
        status, r = admin.req("POST", "/api/admin/files/delete",
                              {"file_ids": [ids["app:bowel"]],
                               "confirm": True})
        assert status == 200 and len(r["deleted"]) == 1 \
            and not r["failed"] and r["freed_size"] > 0, r
        assert not bowel.exists()
        status, d = admin.req("GET", "/api/apps")
        assert d["total_files"] == 1, d
        status, audit = admin.req(
            "GET", "/api/admin/audit-logs?action=admin_delete_file")
        assert audit["logs"] and "bowel" in audit["logs"][0]["detail"], audit
        assert audit["actions"]["admin_delete_file"] == "删除安装包"

        status, me = admin.req("GET", "/api/me")
        assert me["version"] == "1.6.8", me
    finally:
        proc.terminate()
    print("test_v162 OK")


if __name__ == "__main__":
    main()
