"""安装包元数据解析：APK（含 Android TV leanback 识别）/ IPA / EXE / MSI /
DMG / PKG / DEB / RPM / AppImage，只读解析，绝不执行安装包。"""
from __future__ import annotations

import io
import os
import plistlib
import re
import select
import struct
import subprocess
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path

# ---------- 通用：文件名兜底 ----------

ARCH_PATTERNS = [
    (r"(?<![a-z0-9])(arm64|aarch64)(?![a-z0-9])", "arm64"),
    (r"(?<![a-z0-9])(x86_64|amd64|x64|win64|64bit|64-bit)(?![a-z0-9])", "x64"),
    (r"(?<![a-z0-9])(armv7l?|armeabi(?:-v7a)?|armhf|armhfp|arm32)(?![a-z0-9])", "armv7"),
    (r"(?<![a-z0-9])(x86|i386|i686|win32|32bit|32-bit)(?![a-z0-9])", "x86"),
    (r"(?<![a-z0-9])(universal)(?![a-z0-9])", "universal"),
]
CHANNEL_PATTERNS = [
    (r"(nightly|canary|dev)", "nightly"),
    (r"(alpha)", "alpha"),
    (r"(beta|preview|insider)", "beta"),
    (r"(rc\d*|release[-_ ]?candidate)", "rc"),
    (r"(lts)", "lts"),
]
VERSION_RE = re.compile(r"(?<!\d)v?(\d+(?:\.\d+){1,4})(?!\d)", re.I)


def detect_arch(text: str) -> str:
    t = (text or "").lower()
    for pat, arch in ARCH_PATTERNS:
        if re.search(pat, t):
            return arch
    return ""


def normalize_arch(value: str) -> str:
    """把各平台的架构写法归一：amd64/x86_64→x64，aarch64→arm64，armhf→armv7 等。
    deb 的 all、rpm 的 noarch 表示与架构无关，归一为空。"""
    v = (value or "").strip().lower()
    if v in ("", "all", "noarch", "any", "none"):
        return ""
    return detect_arch(v) or v


def detect_channel(text: str) -> str:
    t = (text or "").lower()
    for pat, ch in CHANNEL_PATTERNS:
        if re.search(pat, t):
            return ch
    return "stable"


def filename_version(name: str) -> str:
    # 纯数字时间戳文件名（1720-2026-01-05050359-...）里的数字不是版本
    core = re.sub(r"[\s._\-+()\[\]]+", "", Path(name or "").stem)
    if core.isdigit() or (core and sum(c.isdigit() for c in core) >= 10
                          and sum(c.isdigit() for c in core) / len(core) >= 0.8):
        return ""
    # 7-Zip 官网命名 7z2606-x64.exe 表示版本 26.06
    m = re.match(r"7z(\d{2})(\d{2})(?![0-9])", name, re.I)
    if m:
        return f"{m.group(1)}.{m.group(2)}"
    m = VERSION_RE.search(name)
    if m:
        return m.group(1)
    # Adobe Photoshop 2024 这类年份版
    m = re.search(r"(?<!\d)(20\d{2})(?!\d)", name)
    return m.group(1) if m else ""


def clean_name(name: str) -> str:
    """从文件名/产品名里剥掉版本号、架构、渠道等，得到软件基础名。"""
    exts = {".apk", ".ipa", ".exe", ".msi", ".dmg", ".pkg", ".xapk", ".apks", ".msix", ".appx",
            ".zip", ".7z", ".rar", ".deb", ".rpm", ".appimage"}
    # 分卷名先剥掉卷号：foo.part1.rar / foo.7z.001 -> foo
    base = re.sub(r"^7z\d{4}(?![0-9])", "7-Zip", name, flags=re.I)
    base = re.sub(r"\.part\d+(?=\.rar$)", "", base, flags=re.I)
    base = re.sub(r"\.(7z|zip|rar)\.\d{3}$", r".\1", base, flags=re.I)
    s = Path(base).stem if Path(base).suffix.lower() in exts else base
    s = re.sub(r"[\[\(].*?[\]\)]", " ", s)
    # x86_64 先归一，避免下划线拆开后残留 64；aarch64 同理
    s = re.sub(r"x86[_-]64", "x64", s, flags=re.I)
    s = re.sub(r"aarch64", "arm64", s, flags=re.I)
    s = re.sub(r"[_+]+", " ", s)
    # 版本号连同 rpm/deb 的打包修订号一起剥（0.5.11-1 -> 空）
    s = re.sub(r"(?<!\d)v?\d+(?:\.\d+){1,4}(?:-\d+)?(?!\d)", " ", s, flags=re.I)
    s = re.sub(r"(?<!\d)20\d{2}(?!\d)", " ", s)
    for pat, _ in ARCH_PATTERNS + CHANNEL_PATTERNS:
        s = re.sub(pat, " ", s, flags=re.I)
    # "Clash for Windows" 这类产品名里的平台词是名字一部分（for + 平台），
    # 先保护起来再剥平台词，否则会截成 "Clash for"（bug6 根因）
    protected = []

    def _protect(m):
        protected.append(m.group(0))
        return f"\x00{len(protected) - 1}\x00"

    s = re.sub(r"\bfor\s+(?:windows|macos|mac|linux|android|ios)\b",
               _protect, s, flags=re.I)
    s = re.sub(
        r"\b(setup|installer|install|offline|online|full|portable|release|final|"
        r"windows|win|macos|mac|darwin|android|ios|iphone|ipad|linux|deb|rpm|appimage|zh[-_]?cn|cn|en|chs|cht|sfx)\b",
        " ", s, flags=re.I,
    )
    for i, txt in enumerate(protected):
        s = s.replace(f"\x00{i}\x00", txt)
    s = re.sub(r"单文件版|单文件|便携版|绿色版|绿色|汉化版|汉化|中文版|破解版|注册版|"
               r"免安装版|免安装|官方版|正式版|安装包|安装程序", " ", s)
    s = re.sub(r"[_+]+", " ", s)
    s = re.sub(r"\s*-\s*$", "", s)
    s = re.sub(r"\s+", " ", s).strip(" -_.,，")
    # 剥词后残留的悬空介词（"Foo for"）去掉，避免半截名字
    s = re.sub(r"\s+(?:for|on|of|the|and)$", "", s, flags=re.I).strip(" -_.,，")
    if s.lower() == "7z":  # 与 7-Zip 的 EXE/MSI 产品名归到同一张卡
        s = "7-Zip"
    return s or Path(name).stem


def normalize_key(s: str) -> str:
    return re.sub(r"[^0-9a-z\u4e00-\u9fff]+", "", (s or "").lower())


def version_key(version: str, version_code: int | None = None):
    """版本比较键：APK 优先 versionCode；其余按数字段比较，预发布版低于正式版。"""
    if version_code:
        return (2, (int(version_code),), 9)
    nums = tuple(int(x) for x in re.findall(r"\d+", version or ""))
    if not nums:
        return (0, (), 0)
    low = (version or "").lower()
    rank = 9
    for word, r in [("alpha", 1), ("beta", 2), ("preview", 2), ("rc", 3), ("dev", 0), ("nightly", 0)]:
        if word in low:
            rank = r
            break
    return (1, nums + (0,) * (6 - len(nums)), rank)


# ---------- 1.5.0：壳/安装器识别、文件名提取、时间戳名 ----------

SHELL_PRODUCT_NAMES = {
    "7zsfxnew", "7zsfx", "sfxsetup", "sfx", "setup", "install", "installer",
    "nsis", "nullsoft", "inno setup", "innosetup", "installshield",
    "wix", "wix burn", "burn", "advanced installer", "setup factory",
    "installforge", "smart install maker", "createinstall", "setup2go",
}
_NAME_ALIASES = {
    "hdtunepro": "HD Tune Pro", "hdtune": "HD Tune",
    "cpuz": "CPU-Z", "gpuz": "GPU-Z", "7zip": "7-Zip",
}


def is_shell_name(name: str) -> bool:
    """产品名是不是安装器/自解压壳自己的名字（7ZSfxNew 这类不当软件名）。"""
    low = re.sub(r"\s+", " ", (name or "").strip().lower())
    return low in SHELL_PRODUCT_NAMES or normalize_key(name) in {
        normalize_key(x) for x in SHELL_PRODUCT_NAMES}


def is_timestamp_name(name: str) -> bool:
    """纯数字/时间戳文件名（如 1720-2026-01-05050359-1767603839650）：
    没有软件名信息，不当软件名显示。"""
    stem = Path(name or "").stem
    core = re.sub(r"[\s._\-+()\[\]]+", "", stem)
    if not core:
        return True
    if core.isdigit():
        return True
    digits = sum(c.isdigit() for c in core)
    return digits >= 10 and digits / len(core) >= 0.8


def _space_camel(token: str) -> str:
    token = token.strip()
    alias = _NAME_ALIASES.get(normalize_key(token))
    if alias:
        return alias
    # 只拆 HD Tune Pro 这类“缩写+词+词”，不误拆 FlClash/WeChat
    if " " in token or not re.search(r"^[A-Z]{2,}[a-z]+[A-Z]", token):
        return token
    s = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", token)
    s = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", " ", s)
    return s


def filename_display_name(filename: str) -> str:
    """从文件名提取软件名：中英混排时优先拉丁产品名段
    （硬盘坏道检测工具HDTunePro-v5.75-Chs.exe -> HD Tune Pro），
    纯中文/纯英文走 clean_name；时间戳名返回空。"""
    if is_timestamp_name(filename):
        return ""
    cleaned = clean_name(filename)
    # 拉丁段：连续字母数字（可含空格/点/连字符），至少 3 个字母
    latin = [m.group(0).strip(" .-_") for m in
             re.finditer(r"[A-Za-z][A-Za-z0-9]*(?:[ .\-][A-Za-z0-9]+)*", cleaned)]
    latin = [x for x in latin if sum(c.isalpha() for c in x) >= 3]
    has_cjk = bool(re.search(r"[\u4e00-\u9fff]", cleaned))
    if latin and has_cjk:
        best = max(latin, key=lambda x: sum(c.isalpha() for c in x))
        return _space_camel(best)
    if latin and not has_cjk:
        return _space_camel(cleaned)
    return cleaned


def detect_package_type(filename: str, product: str = "",
                        signatures=None) -> str:
    """条目类型：installer 安装包 / portable 便携版 / single 单文件。
    signatures 为文件特征集合（nsis/inno/installshield/wix/7zsfx）。"""
    sigs = set(signatures or [])
    low = (filename or "").lower()
    if "7zsfx" in sigs or "单文件" in low or re.search(r"\bsingle\b", low):
        return "single"
    if sigs & {"nsis", "inno", "installshield", "wix"}:
        return "installer"
    if re.search(r"setup|install|安装", low) and not re.search(
            r"portable|便携|绿色|免安装", low):
        return "installer"
    if re.search(r"portable|便携|绿色|免安装", low):
        return "portable"
    if is_shell_name(product):
        return "single"
    return "portable"


def icon_phash(png: bytes | None) -> str:
    """图标感知哈希（8x8 平均哈希，16 位十六进制）：同图标不同文件
    提取结果一致或接近，供无名软件按厂商+图标合并。"""
    if not png:
        return ""
    try:
        from PIL import Image
        img = Image.open(io.BytesIO(png)).convert("L").resize((8, 8))
        px = list(img.getdata())
        avg = sum(px) / len(px)
        bits = "".join("1" if v >= avg else "0" for v in px)
        return f"{int(bits, 2):016x}"
    except Exception:
        import hashlib
        return hashlib.sha1(png).hexdigest()[:16]


def phash_distance(a: str, b: str) -> int:
    if not a or not b or len(a) != len(b):
        return 99
    try:
        return bin(int(a, 16) ^ int(b, 16)).count("1")
    except ValueError:
        return 99


def base_result(filename: str) -> dict:
    ext = Path(filename).suffix.lower()
    platform = {
        ".apk": "android", ".xapk": "android", ".apks": "android",
        ".ipa": "ios",
        ".exe": "windows", ".msi": "windows", ".msix": "windows", ".appx": "windows",
        ".dmg": "macos", ".pkg": "macos",
        ".deb": "linux", ".rpm": "linux", ".appimage": "linux",
    }.get(ext, "")
    if not platform:
        # 压缩包等：按文件名关键词猜平台，猜不到归“其他”
        # （文件名含 tv/leanback 的 APK 不猜 TV，以 manifest leanback 标记为准）
        low = filename.lower()
        if re.search(r"linux|\.deb\b|\.rpm\b|appimage", low):
            platform = "linux"
        elif re.search(r"android|\.apk\b|安卓", low):
            platform = "android"
        elif re.search(r"\bios\b|iphone|ipad|\.ipa\b", low):
            platform = "ios"
        elif re.search(r"macos|mac[-_ ]|\.dmg\b|\.pkg\b|苹果", low):
            platform = "macos"
        elif re.search(r"windows|win(dows)?[-_ ]?(7|8|10|11|32|64|x64|x86)|\.exe\b|\.msi\b", low):
            platform = "windows"
        else:
            platform = "other"
    display = filename_display_name(filename)
    r = {
        "app_name": display or "待识别",
        "unnamed": not display,
        "package_type": ("installer" if ext in (
            ".apk", ".xapk", ".apks", ".ipa", ".msi", ".msix", ".appx",
            ".dmg", ".pkg", ".deb", ".rpm", ".appimage")
            else detect_package_type(filename) if ext == ".exe" else ""),
        "publisher": "",
        "version": filename_version(filename),
        "version_code": None,
        "identity": "",
        "platform": platform,
        "arch": detect_arch(filename),
        "channel": detect_channel(filename),
        "icon_png": None,
        "parse_status": "fallback",
        "parse_error": "",
    }
    if ext == ".ipa" and r["arch"] not in ("arm64", "armv7"):
        # 现行 IPA 均为 arm64；统一标注，避免同软件因文件名有无 arm64 拆分子组
        r["arch"] = "arm64"
    return r


# ---------- 图标转换 ----------

def to_png(data: bytes) -> bytes | None:
    # 图标数据异常大时直接放弃，避免畸形文件把内存吃满
    if not data or len(data) > 32 * 1024 * 1024:
        return None
    try:
        from PIL import Image

        img = Image.open(io.BytesIO(data))
        if img.size[0] * img.size[1] > 4096 * 4096:
            return None
        # ICO/ICNS 多尺寸：选最大一帧
        try:
            sizes = img.info.get("sizes")
            if sizes:
                # ICO 的 sizes 是 (w,h)，ICNS 是 (w,h,scale)
                best = max(sizes, key=lambda t: t[0] * t[1])
                img.size = tuple(best[:2])
        except Exception:
            pass
        img = img.convert("RGBA")
        if max(img.size) > 256:
            img.thumbnail((256, 256))
        buf = io.BytesIO()
        img.save(buf, "PNG")
        return buf.getvalue()
    except Exception:
        # 本身就是 PNG
        if data[:8] == b"\x89PNG\r\n\x1a\n":
            return data
        return None


# ---------- APK（Android / Android TV） ----------

LEANBACK_FEATURE = "android.software.leanback"
LEANBACK_CATEGORY = "android.intent.category.LEANBACK_LAUNCHER"


def _manifest_tokens(values) -> list[str]:
    """把 androguard 返回的 feature/category 集合归一成字符串列表
    （元素可能是 str、bytes、{'name': ...} dict 或 tuple）。"""
    if not values:
        return []
    if isinstance(values, (str, bytes)):
        values = [values]
    if isinstance(values, dict):
        values = list(values.values())
    tokens: list[str] = []
    for v in values:
        if isinstance(v, bytes):
            tokens.append(v.decode(errors="ignore"))
        elif isinstance(v, dict):
            tokens += _manifest_tokens(v.get("name") or list(v.values()))
        elif isinstance(v, (list, tuple, set)):
            tokens += _manifest_tokens(v)
        elif v is not None:
            tokens.append(str(v))
    return tokens


def detect_android_tv(manifest_xml=None, uses_features=None, categories=None) -> bool:
    """判定 Android TV：manifest 声明 leanback feature 或 LEANBACK_LAUNCHER 入口。
    三个入参任一命中即可：manifest XML 文本（str/bytes）、uses-feature 列表、
    intent category 列表。未声明 leanback 的电视应用判为普通 Android（可手动改平台）。"""
    if manifest_xml:
        text = (manifest_xml.decode(errors="ignore")
                if isinstance(manifest_xml, bytes) else str(manifest_xml))
        if LEANBACK_FEATURE in text or "LEANBACK_LAUNCHER" in text:
            return True
    if any(LEANBACK_FEATURE in t for t in _manifest_tokens(uses_features)):
        return True
    if any("LEANBACK_LAUNCHER" in t for t in _manifest_tokens(categories)):
        return True
    return False


def _apk_is_android_tv(apk) -> bool:
    """从 androguard 对象读 leanback 标记；任一途径失败不影响主解析。"""
    try:
        features = apk.get_features() if hasattr(apk, "get_features") else None
    except Exception:
        features = None
    if detect_android_tv(uses_features=features):
        return True
    try:
        for activity in apk.get_activities() or []:
            filters = apk.get_intent_filters("activity", activity) or {}
            cats = filters.get("category") if isinstance(filters, dict) else filters
            if detect_android_tv(categories=cats):
                return True
    except Exception:
        pass
    try:
        axml = apk.get_android_manifest_axml()
        xml = axml.get_xml() if axml is not None else None
        if detect_android_tv(manifest_xml=xml):
            return True
    except Exception:
        pass
    return False


def parse_apk(path: Path, filename: str) -> dict:
    r = base_result(filename)
    try:
        from loguru import logger as _lg
        _lg.disable("androguard")
    except Exception:
        pass
    from androguard.core.apk import APK

    apk = APK(str(path))
    r["identity"] = apk.get_package() or ""
    r["app_name"] = apk.get_app_name() or r["app_name"]
    r["version"] = apk.get_androidversion_name() or r["version"]
    try:
        r["version_code"] = int(apk.get_androidversion_code())
    except (TypeError, ValueError):
        pass
    if _apk_is_android_tv(apk):
        r["platform"] = "android-tv"
    # 架构：看 lib/ 下的 ABI 目录
    abis = set()
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        for n in names:
            m = re.match(r"lib/([^/]+)/", n)
            if m:
                abis.add(m.group(1))
        icon_path = None
        try:
            icon_path = apk.get_app_icon()
        except Exception:
            pass
        candidates = []
        if icon_path and icon_path in names and not icon_path.endswith(".xml"):
            candidates.append(icon_path)
        # 自适应图标（XML）或拿不到时：在 mipmap/drawable 里找最大的启动图标图片
        if not candidates:
            pics = [
                n for n in names
                if re.search(r"res/(mipmap|drawable)[^/]*/[^/]*(ic_launcher|icon|logo)[^/]*\.(png|webp)$", n)
            ]
            pics.sort(key=lambda n: z.getinfo(n).file_size, reverse=True)
            candidates = pics[:3]
        for c in candidates:
            if z.getinfo(c).file_size > 32 * 1024 * 1024:
                continue
            png = to_png(z.read(c))
            if png:
                r["icon_png"] = png
                break
    if abis:
        if any("arm64" in a for a in abis):
            r["arch"] = "arm64"
        elif any("x86_64" in a for a in abis):
            r["arch"] = "x64"
        elif any("armeabi" in a for a in abis):
            r["arch"] = "armv7"
        elif any("x86" in a for a in abis):
            r["arch"] = "x86"
    r["parse_status"] = "ok" if r["identity"] else "partial"
    return r


# ---------- IPA（iOS） ----------

def parse_ipa(path: Path, filename: str) -> dict:
    """IPA 本质是 zip：读 Payload/*.app/Info.plist 与 AppIcon 图标。
    CFBundleIdentifier 存 identity（与 APK 包名/DMG Bundle ID 同字段）。"""
    r = base_result(filename)
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        plist_member = next(
            (n for n in names if re.match(r"Payload/[^/]+\.app/Info\.plist$", n)), None)
        if plist_member is None:  # 少数包结构不标准：退而找最浅的 *.app/Info.plist
            shallow = sorted(
                (n for n in names if re.search(r"(^|/)[^/]+\.app/Info\.plist$", n)),
                key=lambda n: n.count("/"))
            plist_member = shallow[0] if shallow else None
        if plist_member is None:
            raise ValueError("IPA 缺少 Payload/*.app/Info.plist")
        if z.getinfo(plist_member).file_size > 16 * 1024 * 1024:
            raise ValueError("IPA Info.plist 过大")
        info = plistlib.loads(z.read(plist_member))
        if not isinstance(info, dict):
            raise ValueError("IPA Info.plist 不是 dict")
        name = str(info.get("CFBundleDisplayName") or info.get("CFBundleName") or "").strip()
        if name:
            r["app_name"] = name
        # 显示版本优先 ShortVersionString；CFBundleVersion 是 build 号，
        # 不进 version_code（跨版本 train 未必单调，会带偏最新版判定）
        version = str(info.get("CFBundleShortVersionString")
                      or info.get("CFBundleVersion") or "").strip()
        if version:
            r["version"] = version
        r["identity"] = str(info.get("CFBundleIdentifier") or "").strip()
        if r["arch"] not in ("arm64", "armv7"):
            r["arch"] = "arm64"
        # 图标：.app 根目录 AppIcon*.png 取最大者；plist 声明的 IconFiles 一并候选
        app_dir = plist_member.rsplit("/", 1)[0] + "/"
        declared: list[str] = []
        try:
            primary = (info.get("CFBundleIcons") or {}).get("CFBundlePrimaryIcon") or {}
            for base in primary.get("CFBundleIconFiles") or []:
                stem = re.sub(r"\.png$", "", str(base), flags=re.I)
                declared += [f"{app_dir}{stem}{suffix}.png"
                             for suffix in ("@3x", "@2x", "")]
        except Exception:
            pass
        candidates = [
            n for n in names
            if n.startswith(app_dir) and "/" not in n[len(app_dir):]
            and re.match(r"AppIcon[^/]*\.png$", n[len(app_dir):], re.I)
        ]
        candidates += [n for n in declared if n in names and n not in candidates]
        candidates.sort(key=lambda n: z.getinfo(n).file_size, reverse=True)
        for c in candidates:
            if z.getinfo(c).file_size > 32 * 1024 * 1024:
                continue
            png = to_png(z.read(c))
            # CgBI 优化 PNG：PIL 能打开则已重编码（无 CgBI 块）；
            # 打不开时 to_png 会原样返回带 CgBI 的字节，浏览器无法显示，视为无图标
            if png and b"CgBI" not in png[:128]:
                r["icon_png"] = png
                break
    r["parse_status"] = "ok" if r["identity"] else "partial"
    return r


# ---------- EXE ----------

def _pe_icon_png(pe) -> bytes | None:
    """从 PE 资源重建 ICO 并转 PNG。"""
    try:
        rt_icon = 3
        rt_group = 14
        icons = {}
        group_data = None
        for entry in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            if entry.id == rt_icon:
                for sub in entry.directory.entries:
                    for lang in sub.directory.entries:
                        if lang.data.struct.Size > 16 * 1024 * 1024:
                            continue
                        data = pe.get_data(lang.data.struct.OffsetToData, lang.data.struct.Size)
                        icons[sub.id] = data
            elif entry.id == rt_group and group_data is None:
                for sub in entry.directory.entries:
                    for lang in sub.directory.entries:
                        if lang.data.struct.Size > 1024 * 1024:
                            continue
                        group_data = pe.get_data(lang.data.struct.OffsetToData, lang.data.struct.Size)
        if not icons:
            return None
        if group_data and len(group_data) >= 6:
            count = struct.unpack_from("<H", group_data, 4)[0]
            entries = []
            offset = 6 + count * 16
            body = b""
            for i in range(count):
                e = group_data[6 + i * 14: 6 + (i + 1) * 14]
                if len(e) < 14:
                    continue
                nid = struct.unpack_from("<H", e, 12)[0]
                data = icons.get(nid)
                if not data:
                    continue
                entries.append(e[:12] + struct.pack("<I", offset))
                body += data
                offset += len(data)
            if entries:
                ico = struct.pack("<HHH", 0, 1, len(entries)) + b"".join(entries) + body
                png = to_png(ico)
                if png:
                    return png
        # 兜底：直接拿最大的单张图标（PNG 格式的图标可直接用）
        for data in sorted(icons.values(), key=len, reverse=True):
            png = to_png(data)
            if png:
                return png
    except Exception:
        pass
    return None


def _pe_signatures(path: Path, pe) -> set:
    """安装器/壳特征：节名 + 文件头尾/overlay 采样签名，不整读大文件。"""
    sigs = set()
    try:
        sections = [sec.Name.decode(errors="ignore").strip("\x00 ").lower()
                    for sec in pe.sections]
    except Exception:
        sections = []
    if any("wixburn" in x for x in sections):
        sigs.add("wix")
    if any(x in (".ndata",) for x in sections):
        sigs.add("nsis")
    # PE 结束位置（节数据末尾），其后为 overlay（SFX 压缩数据/安装器载荷）
    pe_end = 0
    try:
        for sec in pe.sections:
            pe_end = max(pe_end, sec.PointerToRawData + sec.SizeOfRawData)
    except Exception:
        pass
    samples = []
    try:
        size = path.stat().st_size
        with open(path, "rb") as f:
            samples.append(f.read(1024 * 1024))
            if pe_end and pe_end < size:
                f.seek(pe_end)
                samples.append(f.read(1024 * 1024))
            if size > 2 * 1024 * 1024:
                f.seek(max(0, size - 1024 * 1024))
                samples.append(f.read(1024 * 1024))
    except OSError:
        pass
    blob = b"\n".join(samples)
    low = blob.lower()
    if b"nullsoftinst" in low or b"nullsoft install" in low:
        sigs.add("nsis")
    if b"inno setup" in low:
        sigs.add("inno")
    if b"installshield" in low:
        sigs.add("installshield")
    if b"wixbundle" in low or b"wix burn" in low:
        sigs.add("wix")
    # 7z 自解压：overlay 以 7z 签名开头，或文件内含 7z 签名且产品名是壳名
    if len(samples) > 1 and samples[1][:6] == b"7z\xbc\xaf'\x1c":
        sigs.add("7zsfx")
    return sigs


def _sfx_inner_meta(path: Path, filename: str):
    """7z SFX 单文件：列内含文件找主程序，提取后读其版本资源。
    失败返回 None（走文件名提取兜底）。只读提取，不执行。"""
    members = _7z_list_detailed(path)
    cands = [m for m in members
             if not m.get("folder") and not m.get("encrypted")
             and Path(m["path"]).suffix.lower() == ".exe"
             and 0 < m.get("size", 0) <= ARCHIVE_INNER_MAX_BYTES
             and not re.search(r"unins|uninstall|卸载|helper|update|crash",
                               Path(m["path"]).name, re.I)]
    if not cands:
        return None
    best = max(cands, key=lambda m: _inner_score(m, filename))
    inner_name = Path(best["path"]).name
    with tempfile.TemporaryDirectory(prefix="il-sfx-") as td:
        inner_path = Path(td) / inner_name
        if not _7z_extract_to_file(path, best["path"], inner_path,
                                   ARCHIVE_INNER_MAX_BYTES):
            return None
        return parse_exe(inner_path, inner_name, _depth=1)


def parse_exe(path: Path, filename: str, _depth: int = 0) -> dict:
    r = base_result(filename)
    import pefile

    pe = pefile.PE(str(path), fast_load=False)
    try:
        machine = pe.FILE_HEADER.Machine
        r["arch"] = r["arch"] or {0x8664: "x64", 0x14C: "x86", 0xAA64: "arm64", 0x1C0: "arm"}.get(machine, "")
        strings = {}
        if hasattr(pe, "FileInfo"):
            for file_info in pe.FileInfo:
                for entry in file_info:
                    if getattr(entry, "Key", b"") == b"StringFileInfo":
                        for table in entry.StringTable:
                            for k, v in table.entries.items():
                                ks = k.decode(errors="ignore") if isinstance(k, bytes) else str(k)
                                vs = v.decode(errors="ignore") if isinstance(v, bytes) else str(v)
                                strings.setdefault(ks, vs.strip())
        product = strings.get("ProductName", "")
        file_desc = strings.get("FileDescription", "")
        sigs = _pe_signatures(path, pe)
        shell = is_shell_name(product) or "7zsfx" in sigs
        r["package_type"] = detect_package_type(filename, product, sigs)
        r["icon_png"] = _pe_icon_png(pe)
        if shell and _depth == 0:
            # 壳的身份不当软件身份：先看内含主程序，再用文件名提取
            inner = None
            try:
                inner = _sfx_inner_meta(path, filename)
            except Exception:
                inner = None
            if inner and not inner.get("unnamed") and not is_shell_name(inner["app_name"]):
                for key in ("app_name", "publisher", "version", "identity"):
                    if inner.get(key):
                        r[key] = inner[key]
                if inner.get("icon_png"):
                    r["icon_png"] = inner["icon_png"]
                r["unnamed"] = False
                r["parse_status"] = "ok"
                return r
            display = filename_display_name(filename)
            if display:
                r["app_name"] = display
                r["unnamed"] = False
            r["version"] = filename_version(filename)
            r["publisher"] = ""
            r["identity"] = strings.get("OriginalFilename", "")
            r["parse_status"] = "partial"
            return r
        if product and not is_shell_name(product):
            r["app_name"] = clean_name(product)
            r["unnamed"] = False
        elif file_desc and not is_shell_name(file_desc) and len(file_desc) <= 60:
            r["app_name"] = clean_name(file_desc)
            r["unnamed"] = False
        # 无产品名且文件名是时间戳：保持“待识别”，靠厂商+图标合并（豹图例）
        r["publisher"] = strings.get("CompanyName", "")
        r["version"] = (
            strings.get("ProductVersion") or strings.get("FileVersion") or r["version"]
        ).strip()
        r["identity"] = strings.get("OriginalFilename", "")
        r["parse_status"] = "ok" if product and not is_shell_name(product) else "partial"
    finally:
        pe.close()
    return r


# ---------- MSI ----------

def _null_file():
    """子进程的空输入/输出：优先 /dev/null，缺失时用临时文件（chroot 测试环境）。"""
    try:
        return open(os.devnull, "wb")
    except OSError:
        return tempfile.TemporaryFile()


def _run(cmd: list[str], timeout: int = 60, max_bytes: int = 64 * 1024 * 1024) -> bytes:
    """跑子进程（msiinfo/7z）并收集 stdout：带超时和输出上限，
    畸形文件让子进程挂死或狂输出时杀掉它返回空，绝不拖死整个扫描/吃满内存。"""
    try:
        null = _null_file()
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=null, stdin=null)
        null.close()
    except Exception:
        return b""
    out = bytearray()
    deadline = time.time() + timeout
    try:
        fd = proc.stdout.fileno()
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                proc.kill()
                return b""
            ready, _, _ = select.select([fd], [], [], min(remaining, 5))
            if not ready:
                if proc.poll() is not None:
                    break
                continue
            chunk = os.read(fd, 1024 * 256)
            if not chunk:
                break
            out += chunk
            if len(out) > max_bytes:
                proc.kill()
                return b""
        proc.wait(timeout=5)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
        return b""
    return bytes(out)


def parse_msi(path: Path, filename: str) -> dict:
    r = base_result(filename)
    out = _run(["msiinfo", "export", str(path), "Property"]).decode(errors="ignore")
    props = {}
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) >= 2 and parts[0].strip():
            props[parts[0].strip()] = parts[1].strip()
    if props.get("ProductName"):
        r["app_name"] = clean_name(props["ProductName"])
    r["version"] = props.get("ProductVersion") or r["version"]
    r["publisher"] = props.get("Manufacturer", "")
    r["identity"] = props.get("UpgradeCode") or props.get("ProductCode", "")
    # 架构：SummaryInformation 的 Template 字段
    if not r["arch"]:
        summ = _run(["msiinfo", "suminfo", str(path)]).decode(errors="ignore")
        m = re.search(r"Template:\s*([^;\n]+)", summ)
        if m:
            tpl = m.group(1).strip().lower()
            r["arch"] = {"x64": "x64", "intel64": "x64", "arm64": "arm64", "intel": "x86"}.get(tpl, "")
    # 图标：ARPPRODUCTICON 指向 Icon 表的流
    icon_name = props.get("ARPPRODUCTICON", "")
    streams = _run(["msiinfo", "streams", str(path)]).decode(errors="ignore").split()
    candidates = []
    if icon_name:
        candidates.append(f"Icon.{icon_name}")
    candidates += [s for s in streams if s.startswith("Icon.")]
    for stream in candidates:
        if stream in streams:
            data = _run(["msiinfo", "extract", str(path), stream])
            png = to_png(data)
            if png:
                r["icon_png"] = png
                break
    r["parse_status"] = "ok" if props.get("ProductName") else "partial"
    return r


# ---------- DMG / PKG（尽力解析，失败文件名兜底） ----------

def _7z_list(path: Path) -> list[str]:
    out = _run(["7z", "l", "-slt", "-p-", str(path)], timeout=120).decode(errors="ignore")
    return [line[7:].strip() for line in out.splitlines() if line.startswith("Path = ")]


def _7z_extract(path: Path, member: str) -> bytes:
    return _run(["7z", "e", "-so", "-p-", str(path), member], timeout=120)


def parse_mac(path: Path, filename: str) -> dict:
    r = base_result(filename)
    try:
        members = _7z_list(path)
    except Exception:
        return r
    plist_member = next(
        (m for m in members if re.search(r"\.app/Contents/Info\.plist$", m)), None
    )
    if plist_member:
        try:
            info = plistlib.loads(_7z_extract(path, plist_member))
            r["app_name"] = (
                info.get("CFBundleDisplayName") or info.get("CFBundleName") or r["app_name"]
            )
            r["version"] = info.get("CFBundleShortVersionString") or info.get("CFBundleVersion") or r["version"]
            r["identity"] = info.get("CFBundleIdentifier", "")
            icon_file = info.get("CFBundleIconFile", "")
            if icon_file:
                if not icon_file.endswith(".icns"):
                    icon_file += ".icns"
                member = next((m for m in members if m.endswith("/" + icon_file)), None)
                if member:
                    r["icon_png"] = to_png(_7z_extract(path, member))
            r["parse_status"] = "ok" if r["identity"] else "partial"
            return r
        except Exception:
            pass
    # PKG：找 PackageInfo / Distribution 里的版本
    for member in members:
        if member.endswith(("PackageInfo", "Distribution")):
            try:
                text = _7z_extract(path, member).decode(errors="ignore")
                m = re.search(r'version="([\d.]+)"', text)
                if m:
                    r["version"] = m.group(1)
                    r["parse_status"] = "partial"
                m2 = re.search(r'identifier="([^"]+)"', text)
                if m2:
                    r["identity"] = m2.group(1)
                break
            except Exception:
                continue
    return r


# ---------- Linux：DEB / RPM / AppImage ----------

def _display_name(package: str, filename: str) -> str:
    """包名多为小写 id（bowel/flclash），文件名里有更好看的写法时优先用文件名。"""
    from_file = clean_name(filename)
    if package and normalize_key(from_file) == normalize_key(package):
        return from_file
    return clean_name(package) if package else from_file


def _strip_publisher(value: str) -> str:
    return re.sub(r"\s*<[^>]*>\s*$", "", (value or "").strip()).strip()


def _clean_pkg_version(version: str) -> str:
    """去掉 deb 的 epoch 与打包修订号（1:0.5.11-2 -> 0.5.11），
    使同一软件 deb/rpm 显示同一版本、最新版判定不被修订号带偏。"""
    v = (version or "").strip()
    v = re.sub(r"^\d+:", "", v)
    v = re.sub(r"-[0-9][0-9A-Za-z.+~]*$", "", v)
    return v


class _LimitedReader(io.RawIOBase):
    """只读文件的一段区间（ar 成员），供 tarfile 流式读取。"""

    def __init__(self, raw, start: int, length: int):
        self.raw = raw
        self.remaining = length
        raw.seek(start)

    def readable(self):
        return True

    def readinto(self, b):
        if self.remaining <= 0:
            return 0
        data = self.raw.read(min(len(b), self.remaining))
        self.remaining -= len(data)
        b[:len(data)] = data
        return len(data)


def _ar_members(f) -> list[tuple[str, int, int]]:
    """列 ar 归档成员：[(名称, 数据偏移, 大小)]。deb 即 ar 格式。"""
    if f.read(8) != b"!<arch>\n":
        raise ValueError("不是 ar/deb 归档")
    members, long_names = [], b""
    while True:
        header = f.read(60)
        if len(header) < 60:
            break
        if header[58:60] != b"`\n":
            raise ValueError("ar 成员头损坏")
        name = header[0:16].decode(errors="ignore").strip()
        try:
            size = int(header[48:58].decode(errors="ignore").strip() or 0)
        except ValueError:
            raise ValueError("ar 成员大小损坏")
        offset = f.tell()
        if name == "//":  # GNU 长文件名表
            long_names = f.read(size)
        else:
            if name.startswith("#1/"):  # BSD 长文件名：名字在数据开头
                name_len = int(name[3:])
                name = f.read(name_len).decode(errors="ignore")
                offset += name_len
                size -= name_len
            elif name.startswith("/") and name[1:].isdigit():
                start = int(name[1:])
                end = long_names.find(b"/\n", start)
                name = long_names[start:end if end >= 0 else None].decode(errors="ignore")
            members.append((name.rstrip("/"), offset, size))
        f.seek(offset + size + (size % 2))
    return members


def _zstd_decompress(data: bytes, max_bytes: int) -> bytes:
    """用镜像内的 zstd 工具解压（control.tar.zst 等）；不可用时返回空。"""
    try:
        import zstandard

        return zstandard.ZstdDecompressor().decompress(data, max_output_size=max_bytes)
    except Exception:
        pass
    with tempfile.NamedTemporaryFile(suffix=".zst", delete=False) as tf:
        tf.write(data)
        tmp = tf.name
    try:
        return _run(["zstd", "-dc", tmp], timeout=60, max_bytes=max_bytes)
    finally:
        Path(tmp).unlink(missing_ok=True)


def _tar_member_bytes(data: bytes, wanted: str, max_bytes: int = 16 * 1024 * 1024) -> bytes:
    """从（可能压缩的）tar 字节里取一个成员；zst 先解压，其余 tarfile 自动识别。"""
    if data[:4] == b"\x28\xb5\x2f\xfd":  # zstd 魔数
        data = _zstd_decompress(data, 64 * 1024 * 1024)
        if not data:
            return b""
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
        for member in tf:
            if member.isfile() and member.name.lstrip("./") == wanted:
                if member.size > max_bytes:
                    return b""
                extracted = tf.extractfile(member)
                return extracted.read() if extracted else b""
    return b""


def _deb_icon(f, members) -> bytes | None:
    """从 data.tar.* 里找 hicolor 图标（取最大的 PNG）；失败返回 None，不影响主解析。"""
    data_member = next(
        ((off, size) for name, off, size in members if name.startswith("data.tar")), None)
    if not data_member:
        return None
    offset, size = data_member
    f.seek(offset)
    magic = f.read(4)
    f.seek(offset)
    stream = None
    proc = None
    tmp = None
    try:
        if magic == b"\x28\xb5\x2f\xfd":
            # zst：落临时文件后用 zstd 流式解压，避免整包进内存
            if size > 512 * 1024 * 1024:
                return None
            with tempfile.NamedTemporaryFile(suffix=".tar.zst", delete=False) as tf:
                remaining = size
                while remaining > 0:
                    chunk = f.read(min(1024 * 512, remaining))
                    if not chunk:
                        break
                    tf.write(chunk)
                    remaining -= len(chunk)
                tmp = tf.name
            null = _null_file()
            proc = subprocess.Popen(["zstd", "-dc", tmp], stdout=subprocess.PIPE,
                                    stderr=null, stdin=null)
            null.close()
            stream = proc.stdout
            mode = "r|"
        else:
            stream = io.BufferedReader(_LimitedReader(f, offset, size))
            mode = "r|*"
        best, best_size = None, 0
        seen = 0
        with tarfile.open(fileobj=stream, mode=mode) as tf:
            for member in tf:
                seen += 1
                if seen > 20000:
                    break
                name = member.name.lstrip("./")
                if not member.isfile() or not name.lower().endswith(".png"):
                    continue
                if not re.match(r"usr/share/(icons/hicolor/[^/]+/apps|pixmaps)/[^/]+\.png$",
                                name, re.I):
                    continue
                if member.size > 4 * 1024 * 1024 or member.size <= best_size:
                    continue
                extracted = tf.extractfile(member)
                if extracted:
                    data = extracted.read()
                    if data:
                        best, best_size = data, member.size
        return to_png(best) if best else None
    except Exception:
        return None
    finally:
        if proc is not None:
            try:
                proc.kill()
            except Exception:
                pass
        if tmp:
            Path(tmp).unlink(missing_ok=True)


def parse_deb(path: Path, filename: str) -> dict:
    r = base_result(filename)
    with open(path, "rb") as f:
        members = _ar_members(f)
        control_member = next(
            ((name, off, size) for name, off, size in members
             if name.startswith("control.tar")), None)
        if not control_member:
            raise ValueError("deb 缺少 control.tar")
        _, offset, size = control_member
        if size > 64 * 1024 * 1024:
            raise ValueError("deb control 过大")
        f.seek(offset)
        control_data = _tar_member_bytes(f.read(size), "control")
        if not control_data:
            raise ValueError("deb control 无法解压（压缩格式不受支持）")
        fields: dict[str, str] = {}
        last_key = ""
        for line in control_data.decode(errors="ignore").splitlines():
            if line[:1] in (" ", "\t") and last_key:  # 续行（Description 等）
                fields[last_key] += "\n" + line.strip()
            elif ":" in line:
                last_key, value = line.split(":", 1)
                last_key = last_key.strip()
                fields[last_key] = value.strip()
        package = fields.get("Package", "")
        if package:
            r["app_name"] = _display_name(package, filename)
            r["identity"] = package
        if fields.get("Version"):
            r["version"] = _clean_pkg_version(fields["Version"]) or r["version"]
        r["arch"] = normalize_arch(fields.get("Architecture", "")) or r["arch"]
        r["publisher"] = _strip_publisher(fields.get("Maintainer", ""))
        r["icon_png"] = _deb_icon(f, members)
        r["parse_status"] = "ok" if package else "partial"
    return r


_RPM_TYPE_SIZES = {0: 0, 1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 1, 9: 1}


def _rpm_header(f, offset: int) -> tuple[dict[int, object], int]:
    """解析 RPM header 结构，返回 (tag->值, header 结束偏移)。"""
    f.seek(offset)
    head = f.read(16)
    if len(head) < 16 or head[:4] != b"\x8e\xad\xe8\x01":
        raise ValueError("RPM header 魔数不符")
    nindex, hsize = struct.unpack(">II", head[8:16])
    if nindex > 10000 or hsize > 64 * 1024 * 1024:
        raise ValueError("RPM header 过大")
    index = f.read(nindex * 16)
    store = f.read(hsize)
    if len(index) < nindex * 16 or len(store) < hsize:
        raise ValueError("RPM header 截断")
    values: dict[int, object] = {}
    for i in range(nindex):
        tag, typ, off, count = struct.unpack_from(">IIII", index, i * 16)
        if off >= len(store):
            continue
        if typ in (6, 8, 9):  # 字符串 / 字符串数组 / i18n 字符串
            strings = []
            pos = off
            for _ in range(min(count, 100)):
                end = store.find(b"\x00", pos)
                if end < 0:
                    break
                strings.append(store[pos:end].decode(errors="ignore"))
                pos = end + 1
            values[tag] = strings[0] if typ == 6 and strings else strings
        elif typ == 7:  # 二进制（如图标）
            values[tag] = store[off:off + count]
        elif typ in (3, 4, 5):
            fmt = {3: ">H", 4: ">I", 5: ">Q"}[typ]
            step = struct.calcsize(fmt)
            nums = [struct.unpack_from(fmt, store, off + j * step)[0]
                    for j in range(min(count, 100))
                    if off + (j + 1) * step <= len(store)]
            values[tag] = nums[0] if len(nums) == 1 else nums
    return values, offset + 16 + nindex * 16 + hsize


def parse_rpm(path: Path, filename: str) -> dict:
    r = base_result(filename)
    with open(path, "rb") as f:
        lead = f.read(96)
        if len(lead) < 96 or lead[:4] != b"\xed\xab\xee\xdb":
            raise ValueError("不是 RPM 文件")
        _, sig_end = _rpm_header(f, 96)  # signature header，按 8 字节对齐
        main_offset = (sig_end + 7) // 8 * 8
        tags, _ = _rpm_header(f, main_offset)
    name = str(tags.get(1000) or "")
    if name:
        r["app_name"] = _display_name(name, filename)
        r["identity"] = name
    # 只显示 VERSION 不拼 RELEASE，与 deb 去修订号后的版本对齐
    if tags.get(1001):
        r["version"] = str(tags[1001])
    r["arch"] = normalize_arch(str(tags.get(1022) or "")) or r["arch"]
    r["publisher"] = _strip_publisher(str(tags.get(1011) or tags.get(1015) or ""))
    for icon_tag in (1012, 1013):  # 旧式 GIF/XPM 图标（少见）
        data = tags.get(icon_tag)
        if isinstance(data, bytes) and data:
            r["icon_png"] = to_png(data)
            if r["icon_png"]:
                break
    r["parse_status"] = "ok" if name else "partial"
    return r


def parse_appimage(path: Path, filename: str) -> dict:
    """文件名兜底为主；能用 7z 打开内嵌 squashfs 时顺手读 .desktop 名称/图标。"""
    r = base_result(filename)
    try:
        members = _7z_list_detailed(path)
    except Exception:
        return r
    desktop = next(
        (m for m in members
         if not m.get("folder") and m["path"].lower().endswith(".desktop")
         and m.get("size", 0) <= 1024 * 1024),
        None,
    )
    if not desktop:
        return r
    try:
        text = _7z_extract(path, desktop["path"]).decode(errors="ignore")
    except Exception:
        return r
    name = re.search(r"^Name=(.+)$", text, re.M)
    icon = re.search(r"^Icon=(.+)$", text, re.M)
    if name:
        r["app_name"] = clean_name(name.group(1).strip()) or r["app_name"]
        r["parse_status"] = "partial"
    if icon:
        icon_name = Path(icon.group(1).strip()).name
        stem = re.sub(r"\.(png|svg|xpm)$", "", icon_name, flags=re.I)
        candidate = next(
            (m for m in members
             if not m.get("folder")
             and Path(m["path"]).name.lower() in (icon_name.lower(), stem.lower() + ".png")
             and m.get("size", 0) <= 4 * 1024 * 1024),
            None,
        )
        if candidate:
            r["icon_png"] = to_png(_7z_extract(path, candidate["path"]))
    return r


# ---------- 压缩包 ZIP / 7Z / RAR（提取内含主安装包解析，下载仍是原压缩包） ----------

ARCHIVE_EXTS = {".zip", ".7z", ".rar"}
INNER_EXTS = {".exe", ".msi", ".apk", ".ipa", ".dmg", ".pkg", ".deb", ".rpm", ".appimage"}
# 内含文件解压上限（防解压炸弹）；压缩包本身的大小阈值在 main 层控制（ARCHIVE_PARSE_MAX_MB）
ARCHIVE_INNER_MAX_BYTES = int(os.environ.get("ARCHIVE_INNER_MAX_MB", "2048") or 2048) * 1024 * 1024
ARCHIVE_MAX_MEMBERS = 20000


def _7z_list_detailed(path: Path) -> list[dict]:
    """7z l -slt 解析成员列表：[{path,size,folder,encrypted}]。失败返回 []。"""
    out = _run(["7z", "l", "-slt", "-p-", str(path)], timeout=120).decode(errors="ignore")
    if not out:
        return []
    members, cur, in_list = [], {}, False
    for line in out.splitlines():
        if line.strip().startswith("----------"):
            in_list = True
            continue
        if not in_list:
            continue
        if not line.strip():
            if cur.get("path"):
                members.append(cur)
            cur = {}
            continue
        if " = " in line:
            k, v = line.split(" = ", 1)
            k = k.strip().lower()
            if k == "path":
                if cur.get("path"):
                    members.append(cur)
                cur = {"path": v.strip()}
            elif k == "size":
                try:
                    cur["size"] = int(v.strip())
                except ValueError:
                    cur["size"] = 0
            elif k == "folder":
                cur["folder"] = v.strip() == "+"
            elif k == "encrypted":
                cur["encrypted"] = v.strip() == "+"
    if cur.get("path"):
        members.append(cur)
    return members


def _7z_extract_to_file(path: Path, member: str, dest: Path, max_bytes: int) -> bool:
    """流式提取单个成员到 dest，超上限立即终止。成功返回 True。"""
    try:
        proc = subprocess.Popen(
            ["7z", "e", "-so", "-p-", str(path), member],
            stdout=subprocess.PIPE, stderr=_null_file(), stdin=_null_file(),
        )
    except Exception:
        return False
    total = 0
    # 提取总时限：7z 卡住（损坏包/慢盘）时杀掉走文件名兜底，不挂死扫描
    timeout = int(os.environ.get("ARCHIVE_EXTRACT_TIMEOUT_SEC", "900") or 900)
    deadline = time.time() + timeout if timeout > 0 else None
    try:
        fd = proc.stdout.fileno()
        with open(dest, "wb") as f:
            while True:
                if deadline is not None:
                    remaining = deadline - time.time()
                    if remaining <= 0:
                        proc.kill()
                        return False
                    ready, _, _ = select.select([fd], [], [], min(remaining, 5))
                    if not ready:
                        if proc.poll() is not None:
                            break
                        continue
                chunk = os.read(fd, 1024 * 512)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    proc.kill()
                    return False
                f.write(chunk)
        proc.wait(timeout=30)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
        return False
    return proc.returncode == 0 and total > 0


def _inner_score(member: dict, archive_name: str) -> float:
    """给内含安装包打分：越像主安装包分越高。"""
    name = Path(member["path"]).name
    low = name.lower()
    score = 0.0
    # 体积：主安装包通常最大（对数计分，避免大文件碾压一切）
    import math
    score += math.log10(max(member.get("size", 1), 1))
    # 与压缩包名接近
    arch_key = normalize_key(clean_name(archive_name))
    inner_key = normalize_key(clean_name(name))
    if arch_key and inner_key:
        if arch_key == inner_key:
            score += 6
        elif arch_key in inner_key or inner_key in arch_key:
            score += 4
    if re.search(r"setup|install|安装", low):
        score += 3
    if re.search(r"unins|uninstall|卸载|helper|update|updater|crash|report|"
                 r"vc_?redist|vcredist|dotnet|runtime|redist", low):
        score -= 8
    # 层级越浅越像主程序
    score -= member["path"].count("/") + member["path"].count("\\")
    return score


def parse_archive(path: Path, filename: str) -> dict:
    r = base_result(filename)
    members = _7z_list_detailed(path)
    if not members:
        r["parse_error"] = "压缩包无法列出内容（加密/损坏/RAR 格式不受支持），已用文件名兜底"
        return r
    if len(members) > ARCHIVE_MAX_MEMBERS:
        r["parse_error"] = f"压缩包内文件过多（{len(members)}），已用文件名兜底"
        return r
    candidates = [
        m for m in members
        if not m.get("folder") and not m.get("encrypted")
        and Path(m["path"]).suffix.lower() in INNER_EXTS
        and 0 < m.get("size", 0) <= ARCHIVE_INNER_MAX_BYTES
        and not Path(m["path"]).name.startswith(".")
    ]
    if not candidates:
        # 无内含安装包：便携版/绿色版常见，按文件名兜底收录
        r["package_type"] = "portable"
        return r
    best = max(candidates, key=lambda m: _inner_score(m, filename))
    inner_name = Path(best["path"]).name
    with tempfile.TemporaryDirectory(prefix="il-archive-") as td:
        inner_path = Path(td) / inner_name
        if not _7z_extract_to_file(path, best["path"], inner_path, ARCHIVE_INNER_MAX_BYTES):
            r["parse_error"] = f"内含安装包提取失败（{best['path']}），已用文件名兜底"
            return r
        meta = parse_file(inner_path, inner_name)
    # 合并：内含安装包的元数据优先，压缩包文件名补缺
    for key in ("app_name", "publisher", "version", "version_code", "identity",
                "platform", "arch", "channel", "icon_png", "package_type"):
        if meta.get(key):
            r[key] = meta[key]
    if not r["version"]:
        r["version"] = filename_version(filename)
    if r["arch"] == "":
        r["arch"] = detect_arch(filename)
    r["parse_status"] = meta["parse_status"] if meta["parse_status"] != "fallback" else "partial"
    return r


# ---------- 入口 ----------

PARSERS = {
    ".apk": parse_apk,
    ".ipa": parse_ipa,
    ".exe": parse_exe,
    ".msi": parse_msi,
    ".dmg": parse_mac,
    ".pkg": parse_mac,
    ".deb": parse_deb,
    ".rpm": parse_rpm,
    ".appimage": parse_appimage,
    ".zip": parse_archive,
    ".7z": parse_archive,
    ".rar": parse_archive,
}
SUPPORTED_EXTS = set(PARSERS) | {".xapk", ".apks", ".msix", ".appx"}


def normalize_version(r: dict) -> dict:
    """部分 EXE 版本资源是逗号分隔（1, 2, 0, 715），统一成点号。"""
    v = r.get("version")
    if v:
        r["version"] = re.sub(r"(\d)\s*,\s*(?=\d)", r"\1.", str(v))
    return r


def parse_file(path: Path, filename: str) -> dict:
    ext = Path(filename).suffix.lower()
    if re.search(r"\.(7z|zip|rar)\.\d{3}$", filename, re.I):
        ext = "." + re.search(r"\.(7z|zip|rar)\.\d{3}$", filename, re.I).group(1).lower()
    fn = PARSERS.get(ext)
    if fn is None:
        return normalize_version(base_result(filename))
    try:
        r = normalize_version(fn(path, filename))
        if r.get("app_name") and r["app_name"] != "待识别":
            r["unnamed"] = False
        if not r.get("package_type"):
            r["package_type"] = "installer"
        return r
    except Exception as e:  # 解析失败不拖垮整个扫描，降级为文件名兜底
        r = base_result(filename)
        r["parse_error"] = f"{type(e).__name__}: {e}"[:300]
        return r


def group_key(result: dict) -> str:
    """分组键：同一软件跨平台归到一张卡片（bowel 的 deb/rpm/apk/dmg/exe 同卡），
    卡内再按平台+架构+渠道分子组判定最新版。以归一化软件名为准，
    不用各平台包名/Bundle ID（彼此对不上）；同名不同软件会被合并，是已知取舍。"""
    key = normalize_key(clean_name(result.get("app_name") or ""))
    if not key:
        key = normalize_key(result.get("identity") or "") or "unknown"
    return "app:" + key
