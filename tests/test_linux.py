"""Linux 安装包识别测试：deb/rpm 真解析、AppImage 兜底、跨平台分组、缓存兼容。

python tests/test_linux.py（缓存兼容部分需要 fastapi，在镜像 rootfs 里跑）
"""
import io
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from app.parsers import base_result, group_key, normalize_arch, parse_file  # noqa: E402
from app.sources import is_installer_file  # noqa: E402

PROXY_TEST_FILES = [
    "7z2606-x64.exe",
    "bowel_0.5.11_amd64.deb",
    "bowel-0.5.11-1.x86_64.rpm",
    "bowel-0.5.11-android-arm64.apk",
    "bowel-0.5.11-android-armv7.apk",
    "bowel-0.5.11-arm64.dmg",
    "bowel-setup-0.5.11-amd64.exe",
    "bowel-setup-0.5.11-arm64.exe",
    "Capptivo_1.0.4_x64-setup.exe",
    "FlClash-0.9.7-android-arm64.apk",
    "FlClash-0.9.7-android-armv7.apk",
    "FlClash-0.9.7-linux-amd64.AppImage",
    "FlClash-0.9.7-linux-amd64.deb",
    "FlClash-0.9.7-macos-amd64.dmg",
    "FlClash-0.9.7-macos-arm64.dmg",
    "FlClash-0.9.7-windows-amd64-setup.exe",
    "LocalServiceComponents.exe",
    "tailscale-setup-1.106.6-amd64.msi",
]


def test_filename_grouping():
    groups = {}
    for fn in PROXY_TEST_FILES:
        assert is_installer_file(fn), fn
        r = base_result(fn)
        groups.setdefault(group_key(r), []).append((fn, r))
    bowel = groups["app:bowel"]
    flclash = groups["app:flclash"]
    assert len(bowel) == 7, bowel
    assert len(flclash) == 7, flclash
    expect = {
        "bowel_0.5.11_amd64.deb": ("linux", "x64", "0.5.11"),
        "bowel-0.5.11-1.x86_64.rpm": ("linux", "x64", "0.5.11"),
        "bowel-0.5.11-android-arm64.apk": ("android", "arm64", "0.5.11"),
        "bowel-0.5.11-android-armv7.apk": ("android", "armv7", "0.5.11"),
        "bowel-0.5.11-arm64.dmg": ("macos", "arm64", "0.5.11"),
        "bowel-setup-0.5.11-amd64.exe": ("windows", "x64", "0.5.11"),
        "bowel-setup-0.5.11-arm64.exe": ("windows", "arm64", "0.5.11"),
        "FlClash-0.9.7-linux-amd64.AppImage": ("linux", "x64", "0.9.7"),
        "FlClash-0.9.7-linux-amd64.deb": ("linux", "x64", "0.9.7"),
        "FlClash-0.9.7-macos-amd64.dmg": ("macos", "x64", "0.9.7"),
        "FlClash-0.9.7-windows-amd64-setup.exe": ("windows", "x64", "0.9.7"),
        "7z2606-x64.exe": ("windows", "x64", "26.06"),
    }
    by_name = {fn: r for fn, r in bowel + flclash}
    by_name.update({fn: base_result(fn) for fn in expect if fn not in by_name})
    for fn, (platform, arch, version) in expect.items():
        r = by_name[fn]
        assert (r["platform"], r["arch"], r["version"]) == (platform, arch, version), (fn, r)
    assert normalize_arch("amd64") == normalize_arch("x86_64") == "x64"
    assert normalize_arch("aarch64") == "arm64"
    assert normalize_arch("armhf") == normalize_arch("armhfp") == "armv7"
    assert normalize_arch("all") == normalize_arch("noarch") == ""
    print("FILENAME GROUPING OK")


def _png(size: int) -> bytes:
    from PIL import Image

    buf = io.BytesIO()
    Image.new("RGBA", (size, size), (200, 30, 30, 255)).save(buf, "PNG")
    return buf.getvalue()


def _tar_bytes(members: dict[str, bytes], mode: str) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode) as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _ar_bytes(members: list[tuple[str, bytes]]) -> bytes:
    out = bytearray(b"!<arch>\n")
    for name, data in members:
        header = f"{name + '/':<16}{0:<12}{0:<6}{0:<6}{0o100644:<8}{len(data):<10}`\n"
        out += header.encode()
        out += data
        if len(data) % 2:
            out += b"\n"
    return bytes(out)


def make_deb(path: Path, control_mode="w:gz", data_mode="w:xz"):
    control = (
        "Package: bowel\n"
        "Version: 1:0.5.11-2\n"
        "Architecture: amd64\n"
        "Maintainer: Bowel Team <team@example.com>\n"
        "Description: test\n"
    ).encode()
    data = _tar_bytes({
        "./usr/share/icons/hicolor/48x48/apps/bowel.png": _png(48),
        "./usr/share/icons/hicolor/256x256/apps/bowel.png": _png(256),
        "./usr/bin/bowel": b"#!/bin/sh\n",
    }, data_mode)
    path.write_bytes(_ar_bytes([
        ("debian-binary", b"2.0\n"),
        (f"control.tar.{'gz' if control_mode == 'w:gz' else 'xz'}",
         _tar_bytes({"./control": control}, control_mode)),
        (f"data.tar.{'gz' if data_mode == 'w:gz' else 'xz'}", data),
    ]))


def test_deb(tmp: Path):
    deb = tmp / "bowel_0.5.11_amd64.deb"
    make_deb(deb)
    r = parse_file(deb, deb.name)
    assert r["parse_status"] == "ok", r
    assert r["app_name"] == "bowel" and r["identity"] == "bowel", r
    assert r["version"] == "0.5.11", r  # epoch 与修订号已去掉
    assert r["platform"] == "linux" and r["arch"] == "x64", r
    assert r["publisher"] == "Bowel Team", r
    assert r["icon_png"] and r["icon_png"][:8] == b"\x89PNG\r\n\x1a\n", "deb 图标未取到"

    # dpkg-deb 真造的 zstd 压缩 deb（镜像内有 zstd 工具时应能解析）
    if shutil.which("dpkg-deb"):
        root = tmp / "debroot"
        (root / "DEBIAN").mkdir(parents=True)
        (root / "usr/share/icons/hicolor/128x128/apps").mkdir(parents=True)
        (root / "DEBIAN/control").write_text(
            "Package: flclash\nVersion: 0.9.7\nArchitecture: arm64\n"
            "Maintainer: FlClash <a@b.c>\nDescription: test\n")
        (root / "usr/share/icons/hicolor/128x128/apps/flclash.png").write_bytes(_png(128))
        for d in [root, root / "DEBIAN", root / "usr", root / "usr/share",
                  root / "usr/share/icons", root / "usr/share/icons/hicolor",
                  root / "usr/share/icons/hicolor/128x128",
                  root / "usr/share/icons/hicolor/128x128/apps"]:
            d.chmod(0o755)
        out = tmp / "FlClash-0.9.7-linux-arm64.deb"
        subprocess.run(["dpkg-deb", "--root-owner-group", "-Zzstd", "--build",
                        str(root), str(out)], check=True, capture_output=True)
        r = parse_file(out, out.name)
        assert r["parse_status"] == "ok", r
        assert r["app_name"] == "FlClash" and r["version"] == "0.9.7", r
        assert r["arch"] == "arm64" and r["platform"] == "linux", r
        assert r["icon_png"], "zstd deb 图标未取到"
    print("DEB OK")


def _rpm_header(entries: list[tuple[int, int, object]]) -> bytes:
    """entries: (tag, type, value)；type 6=string 8=string array 4=int32"""
    store = bytearray()
    index = bytearray()
    for tag, typ, value in entries:
        offset = len(store)
        if typ == 6:
            data = value.encode() + b"\x00"
            count = 1
        elif typ == 8:
            data = b"".join(v.encode() + b"\x00" for v in value)
            count = len(value)
        elif typ == 4:
            data = struct.pack(">I", value)
            count = 1
        else:
            raise ValueError(typ)
        store += data
        index += struct.pack(">IIII", tag, typ, offset, count)
    return (b"\x8e\xad\xe8\x01" + b"\x00" * 4
            + struct.pack(">II", len(entries), len(store)) + bytes(index) + bytes(store))


def make_rpm(path: Path):
    lead = b"\xed\xab\xee\xdb" + bytes([3, 0]) + struct.pack(">HH", 0, 1)
    lead += b"bowel-0.5.11-1".ljust(66, b"\x00") + struct.pack(">HH", 1, 5) + b"\x00" * 16
    assert len(lead) == 96
    sig = _rpm_header([(1000, 4, 12345)])
    sig += b"\x00" * ((8 - len(sig) % 8) % 8)
    main = _rpm_header([
        (1000, 6, "bowel"),
        (1001, 6, "0.5.11"),
        (1002, 6, "1"),
        (1011, 6, "Bowel Team"),
        (1022, 6, "x86_64"),
    ])
    path.write_bytes(lead + sig + main + b"\x00" * 64)


def test_rpm(tmp: Path):
    rpm = tmp / "bowel-0.5.11-1.x86_64.rpm"
    make_rpm(rpm)
    r = parse_file(rpm, rpm.name)
    assert r["parse_status"] == "ok", r
    assert r["app_name"] == "bowel" and r["identity"] == "bowel", r
    assert r["version"] == "0.5.11", r  # 不拼 release
    assert r["platform"] == "linux" and r["arch"] == "x64", r
    assert r["publisher"] == "Bowel Team", r
    # 损坏 rpm 文件名兜底
    bad = tmp / "broken-1.2.3-aarch64.rpm"
    bad.write_bytes(b"not an rpm")
    r = parse_file(bad, bad.name)
    assert r["parse_status"] == "fallback" and r["platform"] == "linux", r
    assert r["arch"] == "arm64" and r["version"] == "1.2.3", r
    print("RPM OK")


def test_appimage(tmp: Path):
    app = tmp / "FlClash-0.9.7-linux-amd64.AppImage"
    app.write_bytes(b"\x7fELF" + b"\x00" * 1024)  # 非完整 AppImage，走文件名兜底
    r = parse_file(app, app.name)
    assert r["platform"] == "linux" and r["arch"] == "x64", r
    assert r["app_name"] == "FlClash" and r["version"] == "0.9.7", r
    assert group_key(r) == "app:flclash"
    print("APPIMAGE OK")


def test_cache_compat(tmp: Path):
    """旧库（1.0.2 分组键）文件不重解析，扫描时重算 app_key 并入跨平台卡片。"""
    os.environ.update({
        "DATA_DIR": str(tmp / "data"),
        "SOURCE_TYPE": "local",
        "INSTALLERS_DIR": str(tmp),
        "SCAN_INTERVAL_MINUTES": "0",
    })
    try:
        from app import main
    except ImportError as e:
        print(f"CACHE COMPAT SKIP（无 fastapi：{e}）")
        return
    from app.sources import FileEntry

    now = time.time()
    deb = tmp / "bowel_0.5.11_amd64.deb"
    make_deb(deb)
    with main.db() as conn:
        conn.execute(
            "INSERT INTO files(rel_path,name,ext,platform,size,mtime,app_key,app_name,"
            "publisher,version,arch,channel,identity,icon_file,parse_status,parse_error,"
            "updated_at,category) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            ("bowel-setup-0.5.11-amd64.exe", "bowel-setup-0.5.11-amd64.exe", ".exe",
             "windows", 1000, now, "windows:bowel|bowelteam", "bowel", "Bowel Team",
             "0.5.11", "x64", "stable", "", "", "ok", "", now, "proxy-test"))
        conn.commit()

    calls = []

    class FakeSource:
        name = "fake"

        def list_files(self, progress_cb=None):
            yield FileEntry("bowel-setup-0.5.11-amd64.exe", 1000, now)
            yield FileEntry("proxy-test/bowel_0.5.11_amd64.deb",
                            deb.stat().st_size, deb.stat().st_mtime)

        def materialize(self, rel_path):
            calls.append(rel_path)
            return deb, False

    main.source = FakeSource()
    result = main.do_scan()
    assert result["status"] == "ok", result
    # 1.5.0 解析规则升级：旧缓存 exe 重新识别一次，deb 新解析
    assert result["skipped_cached"] == 0 and result["parsed"] == 2, result
    assert calls == ["bowel-setup-0.5.11-amd64.exe",
                     "proxy-test/bowel_0.5.11_amd64.deb"], calls
    # 第二轮扫描恢复全缓存，不再重解析
    calls.clear()
    result2 = main.do_scan()
    assert result2["skipped_cached"] == 2 and result2["parsed"] == 0, result2
    assert calls == [], calls
    # 1.1.0 起 list_apps 需要登录用户；此处以管理员身份直调（权限细节见 test_auth.py）
    main.require_user = lambda request: {"id": 0, "username": "test-admin", "role": "admin"}
    d = main.list_apps(None, platform="linux")
    assert d["total_apps"] == 1, d
    card = d["apps"][0]
    # 1.2.0 平台筛选下沉到条目级：linux 视图只剩 deb，file_count 随筛选，
    # total_file_count 保留全卡片计数，platforms 仍列全部平台
    assert card["app_key"] == "app:bowel" and card["file_count"] == 1, card
    assert card["total_file_count"] == 2, card
    assert [f["platform"] for f in card["files"]] == ["linux"], card
    assert set(card["platforms"]) == {"windows", "linux"}, card
    print("CACHE COMPAT OK")


if __name__ == "__main__":
    test_filename_grouping()
    with tempfile.TemporaryDirectory(prefix="il-linux-") as td:
        tmp = Path(td)
        test_deb(tmp)
        test_rpm(tmp)
        test_appimage(tmp)
        test_cache_compat(tmp)
    print("LINUX TESTS OK")
