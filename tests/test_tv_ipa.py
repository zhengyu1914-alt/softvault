"""Android TV（leanback）与 iOS IPA 解析测试（v1.4.0 §14/§15）。

合成 IPA zip + TV 判定函数测试，不依赖样本文件；
真实 APK 解析需 androguard（镜像内有），本机无则只测判定函数与文件名兜底不误判。
python3 tests/test_tv_ipa.py 或 python -m pytest tests/test_tv_ipa.py
"""
import io
import plistlib
import random
import struct
import sys
import tempfile
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from app import parsers  # noqa: E402
from app.parsers import (  # noqa: E402
    INNER_EXTS, PARSERS, SUPPORTED_EXTS, base_result, detect_android_tv,
    group_key, parse_archive, parse_file, parse_ipa,
)

try:
    from PIL import Image
except Exception:  # pragma: no cover
    Image = None


def _png_bytes(size: int) -> bytes:
    if Image is None:  # 1x1 透明 PNG 兜底（此时不校验图标尺寸）
        import base64
        return base64.b64decode(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=")
    # 噪声图保证大图文件也大（纯色图压缩后大小不可靠）
    raw = random.Random(size).randbytes(size * size * 3)
    img = Image.frombytes("RGB", (size, size), raw)
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return buf.getvalue()


def _make_ipa(path: Path, info: dict, extra: dict | None = None) -> Path:
    app = "Payload/FlClash.app"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr(f"{app}/Info.plist", plistlib.dumps(info))
        z.writestr(f"{app}/FlClash", b"\xcf\xfa\xed\xfe fake mach-o")
        for name, data in (extra or {}).items():
            z.writestr(f"{app}/{name}", data)
    return path


def test_ipa_parse():
    with tempfile.TemporaryDirectory() as td:
        ipa = _make_ipa(Path(td) / "FlClash-0.9.7.ipa", {
            "CFBundleDisplayName": "FlClash",
            "CFBundleName": "FlClashApp",
            "CFBundleShortVersionString": "0.9.7",
            "CFBundleVersion": "2023122301",
            "CFBundleIdentifier": "com.example.flclash",
            "CFBundleIcons": {"CFBundlePrimaryIcon": {"CFBundleIconFiles": ["AppIcon60x60"]}},
        }, {
            "AppIcon60x60@2x.png": _png_bytes(120),
            "AppIcon60x60@3x.png": _png_bytes(180),
            "AppIcon29x29@2x.png": _png_bytes(58),
        })
        r = parse_file(ipa, ipa.name)
        assert r["platform"] == "ios", r
        assert r["app_name"] == "FlClash", r
        assert r["version"] == "0.9.7", r  # ShortVersionString 优先于 build 号
        assert r["identity"] == "com.example.flclash", r
        assert r["arch"] == "arm64", r
        assert r["parse_status"] == "ok", r
        assert r["icon_png"], "应取到 AppIcon 图标"
        if Image is not None:  # 最大者（180）被选中
            assert Image.open(io.BytesIO(r["icon_png"])).size == (180, 180)
        # 与同软件其他平台同卡
        exe = {"app_name": "FlClash", "identity": ""}
        assert group_key(r) == group_key(exe) == "app:flclash"
    print("IPA PARSE OK")


def test_ipa_fallbacks():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        # 无 DisplayName/ShortVersion/Identifier：退 BundleName + CFBundleVersion，partial
        ipa = _make_ipa(td / "x.ipa", {
            "CFBundleName": "OnlyName",
            "CFBundleVersion": "1.2.3",
        })
        r = parse_ipa(ipa, "x.ipa")
        assert (r["app_name"], r["version"], r["platform"]) == ("OnlyName", "1.2.3", "ios"), r
        assert r["parse_status"] == "partial" and r["icon_png"] is None, r

        # 只有 CgBI 优化 PNG 且 PIL 打不开：无图标，但名称/版本照常
        cgbi = (b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 4) + b"CgBI"
                + b"\x00\x00\x00\x00" + b"\x00\x00\x00\x00")
        ipa = _make_ipa(td / "y.ipa", {
            "CFBundleDisplayName": "CgBIApp",
            "CFBundleShortVersionString": "2.0",
            "CFBundleIdentifier": "com.example.cgbi",
        }, {"AppIcon60x60@3x.png": cgbi})
        r = parse_ipa(ipa, "y.ipa")
        assert r["app_name"] == "CgBIApp" and r["icon_png"] is None, r

        # 损坏文件 / 无 Info.plist：降级文件名兜底，平台仍 ios
        bad = td / "Broken-3.1.ipa"
        bad.write_bytes(b"not a zip")
        r = parse_file(bad, bad.name)
        assert r["platform"] == "ios" and r["parse_status"] == "fallback" and r["parse_error"], r
        assert r["app_name"] == "Broken" and r["version"] == "3.1", r
        empty = td / "Empty-1.0.ipa"
        with zipfile.ZipFile(empty, "w") as z:
            z.writestr("readme.txt", "hi")
        r = parse_file(empty, empty.name)
        assert r["platform"] == "ios" and r["parse_status"] == "fallback", r
    print("IPA FALLBACK OK")


def test_ipa_filename_and_exts():
    assert ".ipa" in SUPPORTED_EXTS and ".ipa" in PARSERS and ".ipa" in INNER_EXTS
    r = base_result("FlClash-0.9.7-ios-arm64.ipa")
    assert (r["platform"], r["arch"], r["app_name"], r["version"]) == \
        ("ios", "arm64", "FlClash", "0.9.7"), r
    r = base_result("SomeApp-1.0.ipa")  # 文件名没写架构也统一 arm64
    assert r["platform"] == "ios" and r["arch"] == "arm64", r
    # 压缩包文件名猜平台
    assert base_result("FlClash-0.9.7-ios.zip")["platform"] == "ios"
    assert base_result("FlClash-0.9.7-iphone.zip")["platform"] == "ios"
    print("IPA FILENAME OK")


TV_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.tv">
  <uses-feature android:name="android.software.leanback" android:required="false"/>
  <uses-feature android:name="android.hardware.touchscreen" android:required="false"/>
  <application android:label="ExampleTV">
    <activity android:name=".MainActivity">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LEANBACK_LAUNCHER"/>
      </intent-filter>
    </activity>
  </application>
</manifest>"""

PHONE_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.phone">
  <uses-feature android:name="android.hardware.touchscreen"/>
  <application android:label="Example">
    <activity android:name=".MainActivity">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
  </application>
</manifest>"""


def test_android_tv_detect():
    # manifest XML：leanback feature / LEANBACK_LAUNCHER 任一命中
    assert detect_android_tv(manifest_xml=TV_MANIFEST)
    assert detect_android_tv(manifest_xml=TV_MANIFEST.encode())
    only_category = PHONE_MANIFEST.replace(
        "android.intent.category.LAUNCHER", "android.intent.category.LEANBACK_LAUNCHER")
    assert detect_android_tv(manifest_xml=only_category)
    only_feature = PHONE_MANIFEST.replace(
        "android.hardware.touchscreen", "android.software.leanback")
    assert detect_android_tv(manifest_xml=only_feature)
    # uses-feature / category 列表（androguard 各种返回形态）
    assert detect_android_tv(uses_features=["android.software.leanback",
                                           "android.hardware.touchscreen"])
    assert detect_android_tv(uses_features=[{"name": "android.software.leanback",
                                             "required": False}])
    assert detect_android_tv(uses_features=[("android.software.leanback", False)])
    assert detect_android_tv(categories=["android.intent.category.LEANBACK_LAUNCHER"])
    # 普通手机 APK 不误判
    assert not detect_android_tv(manifest_xml=PHONE_MANIFEST)
    assert not detect_android_tv(uses_features=["android.hardware.touchscreen",
                                                "android.hardware.camera"])
    assert not detect_android_tv(categories=["android.intent.category.LAUNCHER"])
    assert not detect_android_tv()
    assert not detect_android_tv(manifest_xml="", uses_features=[], categories=[])
    print("ANDROID TV DETECT OK")


def test_apk_filename_not_tv():
    # 文件名含 tv/leanback 不猜 TV，以 manifest 为准；兜底一律 android
    assert base_result("ExampleTV-1.0-tv.apk")["platform"] == "android"
    assert base_result("app-leanback-2.0.apk")["platform"] == "android"
    assert base_result("FlClash-0.9.7-android-arm64.apk")["platform"] == "android"
    # TV 与手机版同名同卡（卡内按 platform 分子组）
    tv = {"app_name": "Example", "identity": "com.example.tv", "platform": "android-tv"}
    phone = {"app_name": "Example", "identity": "com.example.phone", "platform": "android"}
    assert group_key(tv) == group_key(phone)
    print("APK FILENAME OK")


def test_archive_inner_ipa_and_tv():
    """压缩包内含 IPA/TV-APK：platform 随内含解析结果合并（7z 层用桩替代）。"""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        ipa = _make_ipa(td / "inner.ipa", {
            "CFBundleDisplayName": "FlClash",
            "CFBundleShortVersionString": "0.9.7",
            "CFBundleIdentifier": "com.example.flclash",
        }, {"AppIcon60x60@3x.png": _png_bytes(180)})
        ipa_bytes = ipa.read_bytes()

        orig_list = parsers._7z_list_detailed
        orig_extract = parsers._7z_extract_to_file
        orig_apk = parsers.PARSERS[".apk"]
        try:
            parsers._7z_list_detailed = lambda p: [
                {"path": "FlClash.ipa", "size": len(ipa_bytes)}]
            parsers._7z_extract_to_file = lambda p, m, dest, maxb: (
                dest.write_bytes(ipa_bytes) or True)
            r = parse_archive(td / "dummy.zip", "FlClash-0.9.7-ios.zip")
            assert r["platform"] == "ios" and r["app_name"] == "FlClash", r
            assert r["version"] == "0.9.7" and r["identity"] == "com.example.flclash", r
            assert r["icon_png"], r

            # 内含 TV APK：parse_apk 判 android-tv 后合并逻辑原样带出
            # （真实 leanback 判定见 test_android_tv_detect；此处桩掉 androguard 依赖）
            def fake_tv_apk(path, filename):
                rr = base_result(filename)
                rr.update(platform="android-tv", app_name="Example",
                          version="1.0", identity="com.example.tv",
                          parse_status="ok")
                return rr
            parsers.PARSERS[".apk"] = fake_tv_apk
            parsers._7z_list_detailed = lambda p: [
                {"path": "Example-tv.apk", "size": 12345}]
            parsers._7z_extract_to_file = lambda p, m, dest, maxb: (
                dest.write_bytes(b"fake apk") or True)
            r = parse_archive(td / "dummy2.zip", "Example-1.0.zip")
            assert r["platform"] == "android-tv" and r["identity"] == "com.example.tv", r
        finally:
            parsers._7z_list_detailed = orig_list
            parsers._7z_extract_to_file = orig_extract
            parsers.PARSERS[".apk"] = orig_apk
    print("ARCHIVE INNER OK")


if __name__ == "__main__":
    test_ipa_parse()
    test_ipa_fallbacks()
    test_ipa_filename_and_exts()
    test_android_tv_detect()
    test_apk_filename_not_tv()
    test_archive_inner_ipa_and_tv()
    print("tv/ipa tests ok")
