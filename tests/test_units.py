"""不依赖样本文件的单元测试：python -m pytest tests/ 或直接运行。"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from app.parsers import (  # noqa: E402
    clean_name, detect_arch, detect_channel, filename_version, group_key, normalize_version, version_key,
)


def test_filename_fallback():
    assert filename_version("WeChat-4.1.2-x64.exe") == "4.1.2"
    assert detect_arch("app-1.0-arm64.apk") == "arm64"
    assert detect_arch("fate.apk") == ""  # fate 里的 fat 不是架构
    assert detect_channel("app-2.0-beta.exe") == "beta"
    assert detect_channel("app-2.0.exe") == "stable"
    assert clean_name("7-Zip 26.05 (x64)") == "7-Zip"


def test_version_compare():
    assert version_key("26.05") > version_key("24.09")
    assert version_key("1.2", 8) > version_key("9.9", 7)  # APK 以 versionCode 为准
    assert version_key("2.0") > version_key("2.0-beta")
    assert version_key("") == (0, (), 0)


def test_grouping():
    exe = {"platform": "windows", "app_name": "7-Zip", "publisher": "Igor Pavlov", "identity": ""}
    msi = {"platform": "windows", "app_name": "7-Zip", "publisher": "Igor Pavlov",
           "identity": "{23170F69-40C1-2702-2605-000001000000}"}
    assert group_key(exe) == group_key(msi)  # EXE 与 MSI 同卡片
    apk = {"platform": "android", "app_name": "X", "publisher": "", "identity": "com.example.x"}
    deb = {"platform": "linux", "app_name": "x", "publisher": "", "identity": "x"}
    assert group_key(apk) == group_key(deb) == "app:x"  # 跨平台同名同卡片



def test_archive_and_exclude():
    from app.parsers import base_result, clean_name
    from app.sources import dir_excluded, is_installer_file, parse_exclude_keywords

    assert is_installer_file("Adobe Photoshop.rar")
    assert is_installer_file("app.7z.001") and not is_installer_file("app.7z.002")
    assert is_installer_file("app.part1.rar") and not is_installer_file("app.part2.rar")
    assert not is_installer_file("readme.txt")
    kw = parse_exclude_keywords("adobe, 插件")
    assert dir_excluded("Adobe", kw) and dir_excluded("ADOBE插件包", kw)
    assert not dir_excluded("macOS 软件", kw)
    r = base_result("Adobe Photoshop 2024.rar")
    assert r["app_name"] == "Adobe Photoshop" and r["version"] == "2024"
    assert clean_name("MobaXterm_Installer_v25.0.zip") == "MobaXterm"

if __name__ == "__main__":
    test_filename_fallback()
    test_version_compare()
    test_grouping()
    test_archive_and_exclude()
    print("unit tests ok")



def test_normalize_version_commas():
    assert normalize_version({"version": "1, 2, 0, 715"})["version"] == "1.2.0.715"
    assert normalize_version({"version": "4, 45, 0, 0"})["version"] == "4.45.0.0"
    assert normalize_version({"version": "1.2.3"})["version"] == "1.2.3"
    assert normalize_version({"version": ""})["version"] == ""
