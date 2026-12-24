"""扫描健壮性测试：单文件失败不中断整轮、失败文件兜底入库、重扫走缓存。

需要 fastapi 等依赖（在镜像 rootfs 里跑）：python tests/test_scan_robustness.py
"""
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

_TMP = Path(tempfile.mkdtemp(prefix="il-robust-"))
os.environ.update({
    "DATA_DIR": str(_TMP / "data"),
    "SOURCE_TYPE": "local",
    "INSTALLERS_DIR": str(_TMP),
    "SCAN_INTERVAL_MINUTES": "0",
})

from app import main  # noqa: E402
from app.parsers import _run, base_result, to_png  # noqa: E402
from app.sources import FileEntry  # noqa: E402


class FakeSource:
    name = "fake"

    def __init__(self, entries):
        self.entries = entries
        self.materialize_calls = []

    def list_files(self, progress_cb=None):
        if progress_cb:
            progress_cb({"dirs": 1, "files_seen": len(self.entries),
                         "matched": len(self.entries), "current": "/"})
        yield from self.entries

    def materialize(self, rel_path):
        self.materialize_calls.append(rel_path)
        if "bad-read" in rel_path:
            raise OSError("SMB 读取失败（模拟）")
        return Path("/nonexistent"), False


def fake_parse(path, filename):
    if "bad-parse" in filename:
        raise RuntimeError("解析器爆炸（模拟）")
    meta = base_result(filename)
    meta["parse_status"] = "ok"
    meta["app_name"] = Path(filename).stem
    meta["version"] = "1.0"
    if "bad-icon" in filename:
        meta["icon_png"] = object()  # 写图标时 TypeError
    if "bad-meta" in filename:
        meta["version"] = object()  # 入库绑定参数时报错
    return meta


def main_test():
    now = time.time()
    names = ["good1-1.0.exe", "bad-read-1.0.exe", "bad-parse-1.0.exe",
             "bad-icon-1.0.exe", "bad-meta-1.0.exe", "huge-1.0.exe", "good2-1.0.exe"]
    entries = [FileEntry(n, 1000, now) for n in names]
    entries[5] = FileEntry("huge-1.0.exe", 3 * 1024 * 1024 * 1024, now)  # >2GB 阈值
    fake = FakeSource(entries)
    main.source = fake
    main.parse_file = fake_parse

    result = main.do_scan()
    print("result:", {k: v for k, v in result.items() if k != "failed_files"})
    print("failed_files:", result["failed_files"])
    assert result["status"] == "ok", result
    assert result["seen"] == 7 and result["parsed"] == 7, result
    assert result["failed_count"] == 4, result
    failed_paths = {f["rel_path"] for f in result["failed_files"]}
    assert failed_paths == {"bad-read-1.0.exe", "bad-parse-1.0.exe",
                            "bad-icon-1.0.exe", "bad-meta-1.0.exe"}, failed_paths
    assert "huge-1.0.exe" not in fake.materialize_calls, "超大文件不应下载"
    assert main.scan_state["progress"]["failed"] == 4
    assert main.scan_state["last_error"] == ""

    from contextlib import closing
    with closing(main.db()) as conn:
        rows = {r["rel_path"]: dict(r) for r in conn.execute("SELECT * FROM files")}
    assert len(rows) == 7, rows.keys()
    for n in failed_paths:
        assert rows[n]["parse_status"] == "fallback", rows[n]
        assert rows[n]["parse_error"], rows[n]
    assert "超过解析阈值" in rows["huge-1.0.exe"]["parse_error"]
    assert rows["good1-1.0.exe"]["parse_status"] == "ok"

    # 重扫：全部走缓存，失败文件不再重试 materialize（不形成崩溃循环）
    calls_before = list(fake.materialize_calls)
    result2 = main.do_scan()
    assert result2["status"] == "ok" and result2["skipped_cached"] == 7, result2
    assert result2["failed_count"] == 0, result2
    assert fake.materialize_calls == calls_before, fake.materialize_calls

    # /api/health 与 /api/apps 的 scan 字段（失败计数/耗时字段存在）
    import asyncio
    h = asyncio.run(main.health())
    assert h["ok"] and h["version"] == main.VERSION, h
    # 1.1.0 起 list_apps 需要登录用户；此处以管理员身份直调（权限细节见 test_auth.py）
    main.require_user = lambda request: {"id": 0, "username": "test-admin", "role": "admin"}
    d = main.list_apps(None)
    assert d["total_files"] == 7, d["total_files"]
    assert "current_elapsed_sec" in d["scan"]["progress"]
    assert "current_size" in d["scan"]["progress"]
    print("ROBUSTNESS OK")


def subprocess_test():
    t0 = time.time()
    assert _run(["sleep", "5"], timeout=1) == b""
    assert time.time() - t0 < 3, "子进程超时未生效"
    assert _run([sys.executable, "-c", "print('x' * 100000)"], timeout=10,
                max_bytes=1024) == b"", "输出上限未生效"
    assert _run([sys.executable, "-c", "print('hi')"], timeout=10) == b"hi\n"
    assert to_png(b"x" * (33 * 1024 * 1024)) is None
    print("SUBPROCESS OK")


if __name__ == "__main__":
    try:
        subprocess_test()
        main_test()
    finally:
        shutil.rmtree(_TMP, ignore_errors=True)
