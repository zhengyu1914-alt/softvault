"""v1.5.1 UI 预览已回滚：断言 1.6.0 恢复 1.5.0 视觉（无 Linear 覆盖层）。"""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from test_auth import seed_old_db, start_server  # noqa: E402

ROOT = Path(__file__).parent.parent


def main():
    html = (ROOT / "app" / "static" / "index.html").read_text()
    assert "1.5.1 UI 预览" not in html
    assert "--bg:#f7f8fa" not in html
    assert 'class="search-kbd"' not in html
    assert "--bg:#f3f5f9" in html
    assert ".card-head{align-items:flex-start}" in html
    tmp = Path(tempfile.mkdtemp(prefix="il151-"))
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
    print("test_v151 OK")


if __name__ == "__main__":
    main()
