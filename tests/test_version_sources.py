"""version_sources 单元测试：全程 mock fetcher，不联网。

python3 tests/test_version_sources.py 直接跑，或 python -m pytest tests/。
"""
import io
import json
import sys
import urllib.error
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from app.version_sources import (  # noqa: E402
    VersionSourceError, _build_opener, compare_versions, fetch_latest,
    search_candidates,
)

PROXY = "http://127.0.0.1:7890"


class MockFetcher:
    """按 URL 子串路由的假 fetcher，记录每次调用的 proxy/timeout/headers。"""

    def __init__(self, routes):
        self.routes = routes  # [(url子串, 返回值或异常)]，先匹配先用
        self.calls = []

    def __call__(self, url, proxy="", timeout=10, headers=None):
        self.calls.append({"url": url, "proxy": proxy,
                           "timeout": timeout, "headers": headers or {}})
        for needle, payload in self.routes:
            if needle in url:
                if isinstance(payload, Exception):
                    raise payload
                return payload
        raise urllib.error.HTTPError(url, 404, "Not Found", None, None)

    def assert_proxy_passed(self, proxy=PROXY, timeout=7):
        assert self.calls, "fetcher 未被调用"
        for call in self.calls:
            assert call["proxy"] == proxy, call
            assert call["timeout"] == timeout, call
            assert "SoftVault" in call["headers"].get("User-Agent", ""), call


def http_error(code):
    return urllib.error.HTTPError("https://example.invalid/", code,
                                  "err", None, None)


# ---------- compare_versions ----------

def test_compare_versions():
    assert compare_versions("v1.2.3", "1.2.3") == 0      # v 前缀
    assert compare_versions("1.10.0", "1.9.9") == 1       # 数字段非字符串序
    assert compare_versions("1.2", "1.2.0") == 0          # 段数不等补零
    assert compare_versions("1.2+build5", "1.2") == 0     # +后缀忽略
    assert compare_versions("1,2,0,715", "1.2.0.714") == 1  # 逗号分隔
    assert compare_versions("1.0-beta", "1.0") == -1      # 预发布低于正式
    assert compare_versions("1.0-rc2", "1.0-rc10") == -1
    assert compare_versions("", "1.0") == -1
    assert compare_versions("", "") == 0
    assert compare_versions("24.09", "24.9") == 0


# ---------- fetch_latest 四源 ----------

def test_fetch_github_release():
    fetcher = MockFetcher([
        ("/repos/owner/app/releases/latest", {"tag_name": "v2.3.4"}),
        ("/repos/owner/app", {
            "description": "demo app", "homepage": "https://example.com",
            "html_url": "https://github.com/owner/app",
            "license": {"spdx_id": "MIT"},
            "owner": {"login": "owner",
                      "avatar_url": "https://avatars.example/owner.png"},
        }),
    ])
    result = fetch_latest("github", "owner/app", proxy=PROXY, timeout=7,
                          fetcher=fetcher)
    assert result == {
        "latest_version": "2.3.4",  # v 前缀已去
        "description": "demo app",
        "homepage": "https://example.com",
        "repo_url": "https://github.com/owner/app",
        "license": "MIT",
        "icon_url": "https://avatars.example/owner.png",
        "url": "https://github.com/owner/app",
    }
    fetcher.assert_proxy_passed()


def test_fetch_github_no_release_falls_back_to_tags():
    fetcher = MockFetcher([
        ("/releases/latest", http_error(404)),
        ("/repos/owner/app/tags", [{"name": "v1.9"}, {"name": "v1.8"}]),
        ("/repos/owner/app", {"description": "", "homepage": None,
                              "html_url": "https://github.com/owner/app",
                              "license": {"spdx_id": "NOASSERTION"},
                              "owner": {"login": "owner"}}),
    ])
    result = fetch_latest("github", "owner/app", fetcher=fetcher)
    assert result["latest_version"] == "1.9"
    assert result["license"] == ""  # NOASSERTION 视为未知


def test_fetch_homebrew():
    fetcher = MockFetcher([
        ("formulae.brew.sh/api/cask/firefox.json", {
            "token": "firefox", "name": ["Mozilla Firefox"],
            "desc": "Web browser", "homepage": "https://www.mozilla.org/",
            "version": "133.0",
        }),
    ])
    result = fetch_latest("homebrew", "firefox", proxy=PROXY, timeout=7,
                          fetcher=fetcher)
    assert result["latest_version"] == "133.0"
    assert result["description"] == "Web browser"
    assert result["homepage"] == "https://www.mozilla.org/"
    assert result["url"] == "https://formulae.brew.sh/cask/firefox"
    fetcher.assert_proxy_passed()


def test_fetch_fdroid():
    fetcher = MockFetcher([
        ("f-droid.org/api/v1/packages/org.example.app",
         {"packageName": "org.example.app", "suggestedVersionName": "3.2.1"}),
    ])
    result = fetch_latest("fdroid", "org.example.app", proxy=PROXY,
                          timeout=7, fetcher=fetcher)
    assert result["latest_version"] == "3.2.1"
    assert result["url"] == "https://f-droid.org/packages/org.example.app/"
    fetcher.assert_proxy_passed()

    # 旧响应形态：只有 suggestedVersionCode，靠 packages 对应取 versionName
    legacy = MockFetcher([
        ("f-droid.org/api/v1/packages/org.example.app", {
            "packageName": "org.example.app", "suggestedVersionCode": 32,
            "packages": [{"versionName": "3.2.0", "versionCode": 32},
                         {"versionName": "3.1.0", "versionCode": 31}],
        }),
    ])
    assert fetch_latest("f-droid", "org.example.app",
                        fetcher=legacy)["latest_version"] == "3.2.0"


def test_fetch_winget():
    fetcher = MockFetcher([
        ("contents/manifests/m/Microsoft/PowerToys", [
            {"name": "0.9.0", "type": "dir"},
            {"name": "0.10.0", "type": "dir"},   # 数字段比较，0.10 > 0.9
            {"name": "0.86.0", "type": "dir"},
            {"name": ".validation", "type": "dir"},
            {"name": "README.md", "type": "file"},
        ]),
    ])
    result = fetch_latest("winget", "Microsoft.PowerToys", proxy=PROXY,
                          timeout=7, fetcher=fetcher)
    assert result["latest_version"] == "0.86.0"
    assert result["url"].endswith("/manifests/m/Microsoft/PowerToys")
    fetcher.assert_proxy_passed()


def test_fetch_errors_are_readable():
    not_found = MockFetcher([])  # 全部 404
    for provider, external_id in [("homebrew", "no-such-cask"),
                                  ("fdroid", "org.no.such"),
                                  ("winget", "No.Such")]:
        try:
            fetch_latest(provider, external_id, fetcher=not_found)
        except VersionSourceError as exc:
            assert exc.status == 404
            assert external_id.split(".")[0] in str(exc) or "未找到" in str(exc)
        else:
            raise AssertionError(f"{provider} 404 应抛 VersionSourceError")
    try:
        fetch_latest("gitlab", "a/b", fetcher=not_found)
    except VersionSourceError as exc:
        assert "未知版本源" in str(exc)
    else:
        raise AssertionError("未知 provider 应抛 VersionSourceError")
    try:
        fetch_latest("github", "no-slash", fetcher=not_found)
    except VersionSourceError as exc:
        assert "owner/repo" in str(exc)
    else:
        raise AssertionError("external_id 格式错误应抛 VersionSourceError")


# ---------- search_candidates ----------

def _repo(full_name, name, owner, description=""):
    return {"full_name": full_name, "name": name, "description": description,
            "homepage": "", "html_url": f"https://github.com/{full_name}",
            "license": {"spdx_id": "Apache-2.0"},
            "owner": {"login": owner, "avatar_url": "https://avatars.example/x.png"}}


def test_search_github_confidence():
    fetcher = MockFetcher([
        ("api.github.com/search/repositories", {"items": [
            _repo("someone/flclash-fork", "flclash-fork", "someone"),
            _repo("chen08209/FlClash", "FlClash", "chen08209", "proxy client"),
            _repo("other/unrelated", "unrelated", "other"),
            _repo("a/x1", "x1", "a"), _repo("a/x2", "x2", "a"),
            _repo("a/x3", "x3", "a"),  # 第 6 个应被前 5 截断
        ]}),
        # Homebrew 猜 token 404、winget 无 publisher 不试探：只剩 GitHub
    ])
    candidates = search_candidates("FlClash", proxy=PROXY, timeout=7,
                                   fetcher=fetcher)
    # 1.6.4 bug14：无关低置信候选（unrelated/x1/x2/x3）被相关性过滤
    assert [c["provider"] for c in candidates] == ["github"] * 2
    by_id = {c["external_id"]: c for c in candidates}
    assert by_id["chen08209/FlClash"]["confidence"] == 0.90   # 名称完全匹配
    assert by_id["someone/flclash-fork"]["confidence"] == 0.70  # 包含匹配
    assert "other/unrelated" not in by_id
    assert candidates[0]["external_id"] == "chen08209/FlClash"  # 按置信度排序
    top = candidates[0]
    assert top["title"] == "FlClash" and top["license"] == "Apache-2.0"
    assert top["latest_version"] == ""  # 搜索阶段留空，fetch 时补
    assert set(top) == {"provider", "external_id", "title", "description",
                        "homepage", "repo_url", "license", "icon_url",
                        "latest_version", "confidence", "url",
                        "platform_mismatch", "platform_note"}  # 1.6.8 平台标注
    fetcher.assert_proxy_passed()
    assert "q=FlClash" in fetcher.calls[0]["url"]


def test_search_github_publisher_boost():
    fetcher = MockFetcher([
        ("api.github.com/search/repositories", {"items": [
            _repo("microsoft/PowerToys", "PowerToys", "microsoft"),
        ]}),
    ])
    candidates = search_candidates("PowerToys", publisher="Microsoft",
                                   fetcher=fetcher)
    github = [c for c in candidates if c["provider"] == "github"]
    assert github[0]["confidence"] == 0.99  # 1.6.3 名称完全匹配 + 厂商=owner 大幅加分
    assert "/repos/Microsoft/PowerToys" in fetcher.calls[0]["url"]  # 1.6.3 厂商/软件名直查优先


def test_search_fdroid_exact_package():
    fetcher = MockFetcher([
        ("f-droid.org/api/v1/packages/org.example.app",
         {"packageName": "org.example.app", "suggestedVersionName": "3.2.1"}),
    ])
    candidates = search_candidates("", package="org.example.app",
                                   proxy=PROXY, timeout=7, fetcher=fetcher)
    assert len(candidates) == 1
    candidate = candidates[0]
    assert candidate["provider"] == "fdroid"
    assert candidate["external_id"] == "org.example.app"
    assert candidate["confidence"] == 1.0  # 包名精确查
    assert candidate["latest_version"] == "3.2.1"
    fetcher.assert_proxy_passed()


def test_search_homebrew_and_winget_probe():
    fetcher = MockFetcher([
        ("api.github.com/search/repositories", {"items": []}),
        ("formulae.brew.sh/api/cask/visual-studio-code.json", {
            "token": "visual-studio-code", "name": ["Visual Studio Code"],
            "desc": "Code editor", "homepage": "https://code.visualstudio.com/",
            "version": "1.96.0",
        }),
        ("contents/manifests/m/Microsoft/VisualStudioCode", [
            {"name": "1.95.0", "type": "dir"},
            {"name": "1.96.0", "type": "dir"},
        ]),
    ])
    candidates = search_candidates("Visual Studio Code", publisher="Microsoft",
                                   proxy=PROXY, timeout=7, fetcher=fetcher)
    by_provider = {c["provider"]: c for c in candidates}
    assert by_provider["homebrew"]["external_id"] == "visual-studio-code"
    assert by_provider["homebrew"]["latest_version"] == "1.96.0"
    assert by_provider["homebrew"]["confidence"] == 0.90
    assert by_provider["winget"]["external_id"] == "Microsoft.VisualStudioCode"
    assert by_provider["winget"]["latest_version"] == "1.96.0"
    assert by_provider["winget"]["confidence"] == 0.85
    fetcher.assert_proxy_passed()


def test_search_all_miss_returns_empty():
    fetcher = MockFetcher([])  # 四源全 404
    assert search_candidates("NoSuchApp", publisher="Nobody",
                             package="org.no.such", fetcher=fetcher) == []
    assert search_candidates("", fetcher=fetcher) == []


# ---------- 代理 / opener 注入 ----------

def test_proxy_opener_construction():
    opener = _build_opener("127.0.0.1:7890")  # 无 scheme 按 http 处理
    proxy_handlers = [h for h in opener.handlers
                      if h.__class__.__name__ == "ProxyHandler"]
    assert proxy_handlers
    assert proxy_handlers[0].proxies == {
        "http": "http://127.0.0.1:7890", "https": "http://127.0.0.1:7890"}


def test_injected_opener():
    seen = {}

    class FakeOpener:
        def open(self, request, timeout=None):
            seen["url"] = request.full_url
            seen["timeout"] = timeout
            seen["ua"] = request.get_header("User-agent")
            return io.BytesIO(json.dumps(
                {"token": "firefox", "version": "133.0"}).encode())

    result = fetch_latest("homebrew", "firefox", timeout=7,
                          opener=FakeOpener())
    assert result["latest_version"] == "133.0"
    assert seen["url"].endswith("/api/cask/firefox.json")
    assert seen["timeout"] == 7
    assert "SoftVault" in seen["ua"]


if __name__ == "__main__":
    test_compare_versions()
    test_fetch_github_release()
    test_fetch_github_no_release_falls_back_to_tags()
    test_fetch_homebrew()
    test_fetch_fdroid()
    test_fetch_winget()
    test_fetch_errors_are_readable()
    test_search_github_confidence()
    test_search_github_publisher_boost()
    test_search_fdroid_exact_package()
    test_search_homebrew_and_winget_probe()
    test_search_all_miss_returns_empty()
    test_proxy_opener_construction()
    test_injected_opener()
    print("version_sources tests ok")
