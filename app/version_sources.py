"""结构化版本源（SoftVault v1.5.0，需求 §5/§16 刮削 + bug4）。

只接结构化 API，不爬官网页面。四源：

- github   GitHub Releases（搜索仓库 + releases/latest，兜底 tags）
- winget   microsoft/winget-pkgs 仓库 manifests 目录试探（无官方搜索 API）
- homebrew Homebrew Cask API（按 token 猜测试探，cask.json 全量太大不拉）
- fdroid   F-Droid API（按 Android 包名精确查，无包名不猜）

供 main.py 调用的接口：

    search_candidates(name, publisher='', package='', proxy='', timeout=10)
        -> list[dict]，每项键固定为：
           {provider, external_id, title, description, homepage, repo_url,
            license, icon_url, latest_version, confidence(0-1), url}
           按 confidence 降序。单源失败/404 只跳过该源，返回其余源结果
           （刮削要部分结果，不要一源挂全挂）；查不到不乱猜。
           GitHub 候选 latest_version 留空，由 fetch_latest 补。

    fetch_latest(provider, external_id, proxy='', timeout=10)
        -> dict {latest_version, description, homepage, repo_url,
                 license, icon_url, url}
           失败抛 VersionSourceError（带可读中文信息，HTTP 失败时 .status
           为状态码），供后台记录失败原因。
           external_id 格式：github='owner/repo'，homebrew=cask token，
           fdroid=Android 包名，winget='Publisher.Name'（多段 Id 亦可，
           如 'Microsoft.VisualStudio.2022.Community'）。

    compare_versions(a, b) -> -1/0/1
           数字段比较，容忍 v 前缀、+构建后缀、逗号分隔、预发布后缀。

网络：纯标准库 urllib。proxy 传 'http://host:port'（无 scheme 时按 http
处理），同时作用于 http/https；proxy='' 时用 urllib 默认（尊重环境变量
代理）。所有请求带 User-Agent。

可注入测试替身（两个网络函数都接受）：
    fetcher(url, proxy=..., timeout=..., headers=...) -> dict/list/str/bytes
        返回已解析 JSON 或 JSON 文本/字节；返回 None 视为未找到（404）；
        也可抛 urllib.error.HTTPError/URLError，模块统一转 VersionSourceError。
    opener  urllib OpenerDirector 或带 open(request, timeout=...) 的对象；
        传入时 proxy 不再生效（假定 opener 已自行配好代理）。
        fetcher 与 opener 同时传入时 fetcher 优先。

GitHub token（可选，github_token 参数）：只对 api.github.com 的请求带
Authorization: Bearer 头，不外发给其他源。未带 token 时限流 60 次/小时/IP，
带 token（公开仓库只读即可）5000 次/小时。限额耗尽时抛带 rate_limited
标记与中文提示的 VersionSourceError，供上层停批并提示恢复时间。
"""
from __future__ import annotations

import base64
import html as _html
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from functools import cmp_to_key

__all__ = [
    "VersionSourceError",
    "compare_versions",
    "fetch_latest",
    "github_rate_limit",
    "search_candidates",
    "PROVIDERS",
    "PROVIDER_PLATFORMS",
    "provider_platforms",
    "provider_platform_mismatch",
    "preferred_providers",
    "apply_platform_preference",
    "platform_mismatch_message",
    "fetch_download_asset",
]

PROVIDERS = ("github", "winget", "homebrew", "fdroid", "wikipedia", "bing")

_PROVIDER_ALIASES = {
    "github": "github",
    "github_releases": "github",
    "winget": "winget",
    "homebrew": "homebrew",
    "homebrew_cask": "homebrew",
    "brew": "homebrew",
    "cask": "homebrew",
    "fdroid": "fdroid",
    "f-droid": "fdroid",
    "f_droid": "fdroid",
    "wikipedia": "wikipedia",
    "wiki": "wikipedia",
    "bing": "bing",
}

USER_AGENT = "SoftVault/1.6.8 (version-source-check)"

_GITHUB_API = "https://api.github.com"
_WINGET_REPO_API = _GITHUB_API + "/repos/microsoft/winget-pkgs/contents"
_WINGET_REPO_WEB = "https://github.com/microsoft/winget-pkgs/tree/master"
_BREW_API = "https://formulae.brew.sh/api/cask"
_BREW_WEB = "https://formulae.brew.sh/cask"
_FDROID_API = "https://f-droid.org/api/v1/packages"
_FDROID_WEB = "https://f-droid.org/packages"


class VersionSourceError(Exception):
    """版本源查询失败；status 为 HTTP 状态码（非 HTTP 失败时为 None）。

    rate_limited=True 表示 GitHub API 限额耗尽，reset_at 为恢复的
    Unix 时间戳（未知时 None）；message 为可直接展示的中文提示。
    """

    def __init__(self, message: str, status: int | None = None,
                 rate_limited: bool = False, reset_at=None):
        super().__init__(message)
        self.status = status
        self.rate_limited = rate_limited
        self.reset_at = reset_at


# ---------- 版本比较 ----------

_PRERELEASE_RANKS = (
    ("dev", 0), ("nightly", 0), ("alpha", 1), ("beta", 2),
    ("preview", 2), ("pre", 2), ("rc", 3),
)


def _version_key(version) -> tuple:
    """(有无版本, 核心数字段, 预发布等级, 预发布数字段)，可直接比较。"""
    text = str(version or "").strip().lower()
    text = re.sub(r"^v(?=\d)", "", text)          # v1.2.3 -> 1.2.3
    text = text.split("+", 1)[0]                   # +build 后缀不参与比较
    text = re.sub(r"(?<=\d)\s*,\s*(?=\d)", ".", text)  # 1,2,3 -> 1.2.3
    if not re.search(r"\d", text):
        return (0, (), 9, ())
    rank = 9  # 正式版
    core, pre = text, ""
    for word, r in _PRERELEASE_RANKS:
        idx = text.find(word)
        if idx >= 0:
            rank, core, pre = r, text[:idx], text[idx + len(word):]
            break
    else:
        core, _, pre = text.partition("-")  # 1.0-2 之类无关键词后缀也低于正式版
        if pre:
            rank = 4
    core_nums = tuple(int(x) for x in re.findall(r"\d+", core))
    pre_nums = tuple(int(x) for x in re.findall(r"\d+", pre))
    pad = lambda nums: nums + (0,) * max(0, 8 - len(nums))  # noqa: E731
    return (1, pad(core_nums), rank, pad(pre_nums))


def compare_versions(a, b) -> int:
    """数字段比较：返回 -1（a<b）/ 0（相等）/ 1（a>b）。

    容忍 v 前缀（v1.2 == 1.2）、+后缀（1.2+build == 1.2）、逗号分隔
    （1,2 == 1.2）、段数不等（1.2 == 1.2.0）、预发布低于正式版
    （1.0-beta < 1.0）。空版本小于任何非空版本。
    """
    ka, kb = _version_key(a), _version_key(b)
    return (ka > kb) - (ka < kb)


def _strip_v(tag) -> str:
    return re.sub(r"^v(?=\d)", "", str(tag or "").strip())


# ---------- 网络层（urllib，可注入 fetcher/opener） ----------

def _build_opener(proxy: str = ""):
    proxy = (proxy or "").strip()
    if not proxy:
        return urllib.request.build_opener()
    if "://" not in proxy:
        proxy = "http://" + proxy
    handler = urllib.request.ProxyHandler({"http": proxy, "https": proxy})
    return urllib.request.build_opener(handler)


def _is_github_api(url: str) -> bool:
    return urllib.parse.urlparse(url).hostname == "api.github.com"


def _header_value(headers, name: str) -> str:
    if not headers:
        return ""
    try:
        value = headers.get(name) or headers.get(name.title()) or ""
    except Exception:
        value = ""
    if value:
        return str(value)
    try:
        items = headers.items()
    except Exception:
        return ""
    for k, v in items:
        if str(k).lower() == name.lower():
            return str(v)
    return ""


def _rate_limit_error(url: str, exc) -> VersionSourceError | None:
    """GitHub 403/429 限额耗尽 -> 中文提示错误；非限额返回 None。"""
    if not _is_github_api(url) or exc.code not in (403, 429):
        return None
    headers = getattr(exc, "headers", None) or getattr(exc, "hdrs", None)
    remaining = _header_value(headers, "x-ratelimit-remaining")
    reset_raw = _header_value(headers, "x-ratelimit-reset")
    retry_after = _header_value(headers, "retry-after")
    body = ""
    try:
        if getattr(exc, "fp", None) is not None:
            body = exc.read().decode("utf-8", "replace")
    except Exception:
        body = ""
    limited = (remaining == "0" or exc.code == 429
               or "rate limit" in body.lower()
               or "secondary rate" in body.lower())
    if not limited:
        return None
    reset_at = None
    try:
        reset_at = int(float(reset_raw)) if reset_raw else None
    except ValueError:
        reset_at = None
    if reset_at is None and retry_after:
        try:
            import time as _time
            reset_at = int(_time.time()) + int(float(retry_after))
        except ValueError:
            reset_at = None
    when = ""
    if reset_at:
        when = datetime.fromtimestamp(reset_at).strftime("%H:%M") + " 恢复，"
    return VersionSourceError(
        f"GitHub API 限额已用完，{when}可在后台「版本监测」配置 "
        "GitHub token 提升限额（5000 次/小时）",
        status=exc.code, rate_limited=True, reset_at=reset_at)


def _fetch_json(url: str, proxy: str = "", timeout: float = 10,
                fetcher=None, opener=None, github_token: str = ""):
    """GET url 并解析 JSON；失败统一抛 VersionSourceError（中文提示）。"""
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if github_token and _is_github_api(url):
        # token 只发给 GitHub API，绝不带到其他源
        headers["Authorization"] = f"Bearer {github_token}"
        headers["X-GitHub-Api-Version"] = "2022-11-28"
    try:
        if fetcher is not None:
            raw = fetcher(url, proxy=proxy, timeout=timeout, headers=headers)
        else:
            request = urllib.request.Request(url, headers=headers)
            active_opener = opener if opener is not None else _build_opener(proxy)
            response = active_opener.open(request, timeout=timeout)
            try:
                raw = response.read() if hasattr(response, "read") else response
            finally:
                if hasattr(response, "close"):
                    response.close()
    except VersionSourceError:
        raise
    except urllib.error.HTTPError as exc:
        limited = _rate_limit_error(url, exc)
        if limited is not None:
            raise limited from exc
        if _is_github_api(url) and exc.code == 401:
            raise VersionSourceError(
                "GitHub token 无效或已过期，请在后台「版本监测」重新配置",
                status=401) from exc
        if exc.code == 404:
            raise VersionSourceError("未找到（404）", status=404) from exc
        raise VersionSourceError(
            f"请求失败（HTTP {exc.code}），请稍后再试",
            status=exc.code) from exc
    except urllib.error.URLError as exc:
        raise VersionSourceError(f"网络请求失败：{exc.reason}") from exc
    except (TimeoutError, OSError) as exc:
        raise VersionSourceError(f"网络请求失败：{exc}") from exc
    except Exception as exc:  # 注入的 fetcher/opener 抛错也给可读信息
        raise VersionSourceError(f"请求失败：{exc}") from exc
    if raw is None:  # fetcher 约定：None = 未找到
        raise VersionSourceError("未找到（404）", status=404)
    if isinstance(raw, (dict, list)):
        return raw
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", "replace")
    try:
        return json.loads(raw)
    except (ValueError, TypeError) as exc:
        raise VersionSourceError("响应不是有效 JSON") from exc


def _get(url, proxy, timeout, fetcher, opener, github_token=""):
    return _fetch_json(url, proxy=proxy, timeout=timeout,
                       fetcher=fetcher, opener=opener,
                       github_token=github_token)


def github_rate_limit(proxy="", timeout=10, github_token="",
                      fetcher=None, opener=None) -> dict:
    """查 GitHub core 限额：{limit, remaining, used, reset_at, reset_text}。

    带 token 查到的是 token 的限额（5000/时），不带是出口 IP 的（60/时）。
    失败抛 VersionSourceError（中文）。
    """
    data = _get(f"{_GITHUB_API}/rate_limit", proxy, timeout, fetcher, opener,
                github_token)
    core = {}
    if isinstance(data, dict):
        core = (data.get("resources") or {}).get("core") or data.get("rate") or {}
    reset_at = core.get("reset")
    return {
        "limit": core.get("limit"), "remaining": core.get("remaining"),
        "used": core.get("used"), "reset_at": reset_at,
        "reset_text": (datetime.fromtimestamp(reset_at).strftime("%H:%M")
                       if reset_at else ""),
        "authenticated": bool(github_token),
    }


def _fetch_text(url: str, proxy: str = "", timeout: float = 10,
                fetcher=None, opener=None) -> str:
    """GET 网页文本（Bing 搜索兜底用）；失败抛 VersionSourceError。"""
    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                             "AppleWebKit/537.36 (KHTML, like Gecko) "
                             "Chrome/124.0 Safari/537.36",
               "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8"}
    try:
        if fetcher is not None:
            raw = fetcher(url, proxy=proxy, timeout=timeout, headers=headers)
        else:
            request = urllib.request.Request(url, headers=headers)
            active = opener if opener is not None else _build_opener(proxy)
            response = active.open(request, timeout=timeout)
            try:
                raw = response.read() if hasattr(response, "read") else response
            finally:
                if hasattr(response, "close"):
                    response.close()
    except VersionSourceError:
        raise
    except urllib.error.HTTPError as exc:
        raise VersionSourceError(f"网页搜索失败（HTTP {exc.code}）",
                                 status=exc.code) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise VersionSourceError(f"网页搜索网络失败：{exc}") from exc
    if raw is None:
        raise VersionSourceError("网页搜索未返回结果", status=404)
    if isinstance(raw, bytes):
        return raw.decode("utf-8", "replace")
    return str(raw)


# ---------- 通用小工具 ----------

def _s(value) -> str:
    return str(value).strip() if value is not None else ""


def _norm_name(text) -> str:
    """名称归一化用于匹配：小写、只留字母数字（中文保留）。"""
    return "".join(ch for ch in _s(text).lower() if ch.isalnum())


def _name_keywords(name) -> list:
    """软件名关键词：拆驼峰/分隔符，如 FastGestures -> [fast, gestures]。"""
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", _s(name))
    spaced = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", " ", spaced)
    toks = [t.lower() for t in re.split(r"[^0-9A-Za-z\u4e00-\u9fff]+", spaced)
            if len(t) >= 2]
    return toks or ([_norm_name(name)] if _norm_name(name) else [])


def _kw_hit(token: str, hay_norm: str) -> bool:
    variants = {token, token.rstrip("s"), token + "s"}
    return any(v and _norm_name(v) in hay_norm for v in variants)


def _candidate_relevant(cand: dict, name, publisher="") -> bool:
    """1.6.4 bug14：候选相关性——标题/标识须含完整软件名或全部关键词，
    避免 FastGestures 刮出手势绘画/乐队/bilibili 这类无关结果。"""
    name_norm = _norm_name(name)
    if not name_norm:
        return True
    head = _norm_name(" ".join([cand.get("title", ""),
                                cand.get("external_id", "")]))
    if name_norm in head:
        return True
    kws = _name_keywords(name)
    if kws and all(_kw_hit(k, head) for k in kws):
        return True
    # 标题对不上但官网/仓库域名就是软件名（如 fastgestures.com）也算相关
    host = urllib.parse.urlparse(
        cand.get("homepage") or cand.get("url") or "").hostname or ""
    return bool(host) and name_norm in _norm_name(host)


def _filter_candidates(cands, name, publisher=""):
    """低置信且不相关的候选不展示；同 provider+标识/同网址去重。"""
    out, seen = [], set()
    for c in cands:
        key = (c.get("provider"), _norm_name(c.get("external_id")))
        if key in seen:
            continue
        seen.add(key)
        if c.get("confidence", 0) < 0.75 and not _candidate_relevant(
                c, name, publisher):
            continue
        out.append(c)
    return out


def _candidate(provider, external_id, title="", description="", homepage="",
               repo_url="", license_="", icon_url="", latest_version="",
               confidence=0.0, url="") -> dict:
    return {
        "provider": provider,
        "external_id": _s(external_id),
        "title": _s(title),
        "description": _s(description),
        "homepage": _s(homepage),
        "repo_url": _s(repo_url),
        "license": _s(license_),
        "icon_url": _s(icon_url),
        "latest_version": _s(latest_version),
        "confidence": max(0.0, min(1.0, float(confidence))),
        "url": _s(url),
    }


def _result(latest_version="", description="", homepage="", repo_url="",
            license_="", icon_url="", url="") -> dict:
    return {
        "latest_version": _s(latest_version),
        "description": _s(description),
        "homepage": _s(homepage),
        "repo_url": _s(repo_url),
        "license": _s(license_),
        "icon_url": _s(icon_url),
        "url": _s(url),
    }


def _license_of(repo: dict) -> str:
    lic = repo.get("license") if isinstance(repo, dict) else None
    if isinstance(lic, dict):
        spdx = _s(lic.get("spdx_id"))
        return "" if spdx.upper() in ("", "NOASSERTION") else spdx
    return _s(lic)


def _normalize_provider(provider) -> str:
    key = _s(provider).lower()
    if key not in _PROVIDER_ALIASES:
        raise VersionSourceError(
            f"未知版本源: {provider!r}（支持 {', '.join(PROVIDERS)}）")
    return _PROVIDER_ALIASES[key]


# ---------- GitHub ----------

def _github_confidence(repo_name: str, owner: str, name: str,
                       publisher: str, repo: dict | None = None) -> float:
    repo_norm, name_norm = _norm_name(repo_name), _norm_name(name)
    if repo_norm and repo_norm == name_norm:
        confidence = 0.90
    elif repo_norm and name_norm and (name_norm in repo_norm
                                      or repo_norm in name_norm):
        confidence = 0.70
    else:
        confidence = 0.40
    owner_norm, pub_norm = _norm_name(owner), _norm_name(publisher)
    if owner_norm and pub_norm and owner_norm == pub_norm:
        # 1.6.3 bug10：厂商与仓库 owner 完全一致是官方仓库强信号，大幅加分
        confidence = min(0.99, confidence + 0.15)
    elif owner_norm and pub_norm and (pub_norm in owner_norm
                                      or owner_norm in pub_norm):
        confidence = min(0.98, confidence + 0.08)
    if isinstance(repo, dict):
        # 官方仓库启发式：fork 明显降权（7zip-dev 这类 fork 不该排第一），
        # 高 star / 官网域名与软件名呼应小幅加分；上限 0.98 不抢包名精确命中。
        if repo.get("fork"):
            # 1.6.3：fork 再降权，官方仓库必须排在 fork 前面
            confidence = max(0.05, confidence - 0.45)
        try:
            stars = int(repo.get("stargazers_count") or 0)
        except (TypeError, ValueError):
            stars = 0
        if stars >= 10000:
            confidence += 0.05
        elif stars >= 1000:
            confidence += 0.03
        elif stars >= 100:
            confidence += 0.01
        homepage = _s(repo.get("homepage")).lower()
        host = urllib.parse.urlparse(
            homepage if "://" in homepage else "//" + homepage).hostname or ""
        host_norm = _norm_name(host.split(".")[0]) if host else ""
        if host_norm and name_norm and (host_norm == name_norm
                                        or name_norm in _norm_name(host)):
            confidence += 0.03
        if repo.get("archived"):
            confidence = max(0.05, confidence - 0.15)
        confidence = min(0.99, confidence)
    return round(confidence, 4)


def _github_candidate(repo, name, publisher):
    owner = repo.get("owner") if isinstance(repo.get("owner"), dict) else {}
    return _candidate(
        "github", repo["full_name"],
        title=repo.get("name") or repo["full_name"],
        description=repo.get("description"),
        homepage=repo.get("homepage"),
        repo_url=repo.get("html_url"),
        license_=_license_of(repo),
        icon_url=owner.get("avatar_url"),
        latest_version="",  # 由 fetch_latest 补，避免搜索时逐个查 release
        confidence=_github_confidence(
            _s(repo.get("name")), _s(owner.get("login")), name, publisher,
            repo=repo),
        url=repo.get("html_url"),
    )


def _search_github(name, publisher, proxy, timeout, fetcher, opener,
                   github_token=""):
    candidates = []
    # 1.6.3 bug10：厂商+软件名拼仓库路径直查（如 binaricat/Netcatty），
    # 搜索接口经常把官方仓库排在 fork 后面甚至不返回，直查最可靠。
    pub_slug = re.sub(r"[^A-Za-z0-9-]", "", _s(publisher).replace(" ", "-"))
    name_slugs = []
    for raw in (_s(name), _s(name).replace(" ", "-"), _s(name).replace(" ", "")):
        slug = re.sub(r"[^A-Za-z0-9._-]", "", raw)
        if slug and slug not in name_slugs:
            name_slugs.append(slug)
    if pub_slug and name_slugs:
        for slug in name_slugs[:2]:
            try:
                repo = _get(
                    f"{_GITHUB_API}/repos/"
                    f"{urllib.parse.quote(pub_slug, safe='')}/"
                    f"{urllib.parse.quote(slug, safe='')}",
                    proxy, timeout, fetcher, opener, github_token)
            except VersionSourceError as exc:
                if exc.rate_limited:
                    raise
                continue  # 404 = 不是这个拼法，继续搜索兜底
            if isinstance(repo, dict) and _s(repo.get("full_name")):
                candidates.append(_github_candidate(repo, name, publisher))
                break
    query = name if not publisher else f"{name} {publisher}"
    url = (f"{_GITHUB_API}/search/repositories"
           f"?q={urllib.parse.quote_plus(query)}&per_page=10")
    data = _get(url, proxy, timeout, fetcher, opener, github_token)
    items = data.get("items") if isinstance(data, dict) else None
    for repo in (items or [])[:10]:
        if not isinstance(repo, dict) or not _s(repo.get("full_name")):
            continue
        if any(c["external_id"].lower() == _s(repo["full_name"]).lower()
               for c in candidates):
            continue  # 直查已命中的不重复
        candidates.append(_github_candidate(repo, name, publisher))
    # 拉 10 个打分后只留前 5：fork 降权后官方仓库更容易进候选
    candidates.sort(key=lambda c: c["confidence"], reverse=True)
    return candidates[:5]


def _fetch_github(external_id, proxy, timeout, fetcher, opener,
                  github_token=""):
    parts = [p for p in _s(external_id).split("/") if p]
    if len(parts) != 2:
        raise VersionSourceError(
            f"GitHub external_id 应为 owner/repo，收到: {external_id!r}")
    slug = "/".join(urllib.parse.quote(p, safe="") for p in parts)
    repo = _get(f"{_GITHUB_API}/repos/{slug}", proxy, timeout, fetcher, opener,
                github_token)
    if not isinstance(repo, dict):
        raise VersionSourceError(f"GitHub 仓库响应异常: {external_id}")
    latest = ""
    try:
        release = _get(f"{_GITHUB_API}/repos/{slug}/releases/latest",
                       proxy, timeout, fetcher, opener, github_token)
        if isinstance(release, dict):
            latest = _strip_v(release.get("tag_name"))
    except VersionSourceError as exc:
        if exc.status != 404:  # 限流/网络错误如实上报，不假装没版本
            raise
    if not latest:  # 无 release（404）或 tag 为空：退到 tags 第一个
        tags = _get(f"{_GITHUB_API}/repos/{slug}/tags",
                    proxy, timeout, fetcher, opener, github_token)
        if isinstance(tags, list) and tags and isinstance(tags[0], dict):
            latest = _strip_v(tags[0].get("name"))
    owner = repo.get("owner") if isinstance(repo.get("owner"), dict) else {}
    return _result(
        latest_version=latest,
        description=repo.get("description"),
        homepage=repo.get("homepage"),
        repo_url=repo.get("html_url"),
        license_=_license_of(repo),
        icon_url=owner.get("avatar_url"),
        url=repo.get("html_url"),
    )


# ---------- Homebrew Cask ----------

def _brew_token(name: str) -> str:
    """软件名 -> 猜测的 cask token：小写、空格/下划线转连字符、去杂字符。"""
    token = _s(name).lower().replace("&", " and ")
    token = re.sub(r"[\s_]+", "-", token)
    token = re.sub(r"[^a-z0-9.\-]", "", token)
    return re.sub(r"-+", "-", token).strip("-.")


def _brew_title(data: dict, token: str) -> str:
    names = data.get("name")
    if isinstance(names, list) and names:
        return _s(names[0]) or token
    return _s(names) or token


def _brew_token_variants(name: str) -> list:
    """cask token 猜测变体：davinci-resolve / davinciresolve / 去厂商前缀等。
    跨平台借简介/官网：Windows 软件也可借 macOS cask 条目（达芬奇例）。"""
    base = _brew_token(name)
    variants = []
    for tok in (base, base.replace("-", "")):
        if tok and tok not in variants:
            variants.append(tok)
    return variants[:3]


def _search_homebrew(name, proxy, timeout, fetcher, opener):
    # 无搜索 API（cask.json 全量太大），按猜测 token 变体试探，404 跳过
    for token in _brew_token_variants(name):
        try:
            data = _get(f"{_BREW_API}/{urllib.parse.quote(token, safe='')}.json",
                        proxy, timeout, fetcher, opener)
        except VersionSourceError as exc:
            if exc.status == 404:
                continue
            raise
        if not isinstance(data, dict):
            continue
        title = _brew_title(data, token)
        confidence = 0.90 if _norm_name(title) == _norm_name(name) else 0.75
        return [_candidate(
            "homebrew", _s(data.get("token")) or token,
            title=title,
            description=data.get("desc"),
            homepage=data.get("homepage"),
            latest_version=data.get("version"),
            confidence=confidence,
            url=f"{_BREW_WEB}/{token}",
        )]
    return []


def _fetch_homebrew(external_id, proxy, timeout, fetcher, opener):
    token = _s(external_id)
    if not token:
        raise VersionSourceError("Homebrew external_id（cask token）为空")
    try:
        data = _get(f"{_BREW_API}/{urllib.parse.quote(token, safe='')}.json",
                    proxy, timeout, fetcher, opener)
    except VersionSourceError as exc:
        if exc.status == 404:
            raise VersionSourceError(
                f"Homebrew Cask 未找到: {token}", status=404) from exc
        raise
    if not isinstance(data, dict):
        raise VersionSourceError(f"Homebrew Cask 响应异常: {token}")
    return _result(
        latest_version=data.get("version"),
        description=data.get("desc"),
        homepage=data.get("homepage"),
        url=f"{_BREW_WEB}/{token}",
    )


# ---------- F-Droid ----------

def _fdroid_latest(data: dict) -> str:
    """suggestedVersionName 优先；旧响应只有 suggestedVersionCode 时
    在 packages 里按 versionCode 对应取 versionName。"""
    latest = _s(data.get("suggestedVersionName"))
    if latest:
        return latest
    packages = [p for p in (data.get("packages") or []) if isinstance(p, dict)]
    suggested_code = data.get("suggestedVersionCode")
    for pkg in packages:
        if suggested_code is not None and pkg.get("versionCode") == suggested_code:
            return _s(pkg.get("versionName"))
    return _s(packages[0].get("versionName")) if packages else ""


def _fdroid_url(package: str) -> str:
    return f"{_FDROID_WEB}/{urllib.parse.quote(package, safe='')}/"


def _search_fdroid(name, package, proxy, timeout, fetcher, opener):
    data = _get(f"{_FDROID_API}/{urllib.parse.quote(package, safe='')}",
                proxy, timeout, fetcher, opener)
    if not isinstance(data, dict):
        return []
    return [_candidate(
        "fdroid", _s(data.get("packageName")) or package,
        title=_s(data.get("name")) or name or package,
        description=data.get("summary") or data.get("description"),
        homepage=_fdroid_url(package),
        license_=data.get("license"),
        icon_url=data.get("icon"),
        latest_version=_fdroid_latest(data),
        confidence=1.0,  # 包名精确命中
        url=_fdroid_url(package),
    )]


def _fetch_fdroid(external_id, proxy, timeout, fetcher, opener):
    package = _s(external_id)
    if not package:
        raise VersionSourceError("F-Droid external_id（Android 包名）为空")
    try:
        data = _get(f"{_FDROID_API}/{urllib.parse.quote(package, safe='')}",
                    proxy, timeout, fetcher, opener)
    except VersionSourceError as exc:
        if exc.status == 404:
            raise VersionSourceError(
                f"F-Droid 未找到包名: {package}", status=404) from exc
        raise
    if not isinstance(data, dict):
        raise VersionSourceError(f"F-Droid 响应异常: {package}")
    return _result(
        latest_version=_fdroid_latest(data),
        description=data.get("summary") or data.get("description"),
        homepage=_fdroid_url(package),
        license_=data.get("license"),
        icon_url=data.get("icon"),
        url=_fdroid_url(package),
    )


# ---------- winget（winget-pkgs manifests 目录试探） ----------

def _winget_segment(text: str) -> str:
    """winget Id 段不含空格：'Visual Studio Code' -> 'VisualStudioCode'。"""
    return re.sub(r"\s+", "", _s(text))


def _winget_path(segments) -> str:
    """Id 段列表 -> manifests 相对路径，如 ['Microsoft','PowerToys']
    -> 'manifests/m/Microsoft/PowerToys'（每段一层目录）。"""
    first = segments[0][0].lower()
    return "/".join(["manifests", first] + list(segments))


def _winget_highest_version(segments, proxy, timeout, fetcher, opener,
                            github_token="") -> str:
    """列 manifests/<...>/<Publisher>/<Name> 下版本目录，取最高版本；
    目录不存在（404）或无版本目录时返回 ''。"""
    path = "/".join(urllib.parse.quote(seg, safe="")
                    for seg in _winget_path(segments).split("/"))
    try:
        entries = _get(f"{_WINGET_REPO_API}/{path}",
                       proxy, timeout, fetcher, opener, github_token)
    except VersionSourceError as exc:
        if exc.status == 404:
            return ""
        raise
    versions = []
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict):
            continue
        entry_name = _s(entry.get("name"))
        if entry.get("type") not in (None, "dir"):
            continue
        if re.match(r"^v?\d", entry_name):
            versions.append(entry_name)
    if not versions:
        return ""
    return max(versions, key=cmp_to_key(compare_versions))


def _winget_index_search(name, publisher, proxy, timeout, fetcher, opener,
                         github_token=""):
    """winget 清单索引搜索：GitHub code search 在 winget-pkgs manifests
    里按文件名/内容找包 Id（需 token 才有 code search 权限时自动降级）。
    返回候选列表，查不到/无权限返回 []。"""
    query = f"{name} repo:microsoft/winget-pkgs path:manifests extension:yaml"
    url = (f"{_GITHUB_API}/search/code?q={urllib.parse.quote_plus(query)}"
           "&per_page=10")
    try:
        data = _get(url, proxy, timeout, fetcher, opener, github_token)
    except VersionSourceError as exc:
        if exc.rate_limited:
            raise
        return []
    out, seen = [], set()
    for item in (data.get("items") or []) if isinstance(data, dict) else []:
        path = _s(item.get("path")) if isinstance(item, dict) else ""
        parts = path.split("/")
        # manifests/<首字母>/<Publisher>/<Name...>/<版本>/<文件>.yaml
        if len(parts) < 6 or parts[0] != "manifests":
            continue
        segments = parts[2:-2]
        if len(segments) < 2 or not re.match(r"^v?\d", parts[-2]):
            continue
        pkg_id = ".".join(segments)
        if pkg_id in seen:
            continue
        seen.add(pkg_id)
        title = segments[-1]
        conf = 0.85 if _norm_name(title) == _norm_name(name) else 0.65
        if publisher and _norm_name(segments[0]) == _norm_name(
                _winget_segment(publisher)):
            conf = min(0.92, conf + 0.07)
        out.append(_candidate(
            "winget", pkg_id, title=title, latest_version=parts[-2],
            confidence=conf,
            url=f"{_WINGET_REPO_WEB}/{'/'.join(parts[:-1])}"))
    out.sort(key=lambda c: c["confidence"], reverse=True)
    return out[:5]


def _search_winget(name, publisher, proxy, timeout, fetcher, opener,
                   github_token=""):
    # 先厂商+名称猜路径（精确），猜不中再走清单索引搜索（闭源商业软件）
    pub_seg, name_seg = _winget_segment(publisher), _winget_segment(name)
    if pub_seg and name_seg:
        segments = [pub_seg, name_seg]
        latest = _winget_highest_version(segments, proxy, timeout, fetcher,
                                         opener, github_token)
        if latest:
            return [_candidate(
                "winget", f"{pub_seg}.{name_seg}",
                title=name,
                latest_version=latest,
                confidence=0.85,
                url=f"{_WINGET_REPO_WEB}/{_winget_path(segments)}",
            )]
    return _winget_index_search(name, publisher, proxy, timeout, fetcher,
                                opener, github_token)


def _fetch_winget(external_id, proxy, timeout, fetcher, opener,
                  github_token=""):
    segments = [_winget_segment(seg) for seg in _s(external_id).split(".")]
    segments = [seg for seg in segments if seg]
    if len(segments) < 2:
        raise VersionSourceError(
            f"winget external_id 应为 Publisher.Name，收到: {external_id!r}")
    latest = _winget_highest_version(segments, proxy, timeout, fetcher, opener,
                                     github_token)
    if not latest:
        raise VersionSourceError(
            f"winget 未找到包或无版本目录: {external_id}", status=404)
    return _result(
        latest_version=latest,
        url=f"{_WINGET_REPO_WEB}/{_winget_path(segments)}",
    )



# ---------- Wikipedia / Wikidata（刮削第二层） ----------

def _wiki_api(lang: str) -> str:
    return f"https://{lang}.wikipedia.org/w/api.php"


def _search_wikipedia(name, publisher, proxy, timeout, fetcher, opener):
    """中/英文维基搜索：简介（extract）+ 官网（Wikidata P856）。
    置信度封顶 0.85，不自动绑定，管理员点选确认。"""
    for lang in ("zh", "en"):
        params = {
            "action": "query", "format": "json", "generator": "search",
            "gsrsearch": name, "gsrlimit": "3",
            "prop": "extracts|info|pageprops", "exintro": "1",
            "explaintext": "1", "exchars": "600", "inprop": "url",
        }
        url = _wiki_api(lang) + "?" + urllib.parse.urlencode(params)
        try:
            data = _get(url, proxy, timeout, fetcher, opener)
        except VersionSourceError:
            continue
        pages = ((data.get("query") or {}).get("pages") or {}) \
            if isinstance(data, dict) else {}
        cands = []
        for page in pages.values():
            if not isinstance(page, dict) or not _s(page.get("title")):
                continue
            title = _s(page["title"])
            extract = _s(page.get("extract"))
            if not extract:
                continue
            homepage = ""
            qid = _s((page.get("pageprops") or {}).get("wikibase_item"))
            if qid:
                homepage = _wikidata_homepage(qid, proxy, timeout,
                                              fetcher, opener)
            exact = _norm_name(title) == _norm_name(name) or \
                _norm_name(name) in _norm_name(title)
            # 1.6.4 bug14：标题不含软件名/全部关键词的维基条目不作候选
            if not exact and not all(
                    _kw_hit(k, _norm_name(title))
                    for k in _name_keywords(name)):
                continue
            cands.append(_candidate(
                "wikipedia", f"{lang}:{title}", title=title,
                description=extract[:500], homepage=homepage,
                confidence=0.85 if exact else 0.65,
                url=_s(page.get("fullurl")) or
                f"https://{lang}.wikipedia.org/wiki/"
                f"{urllib.parse.quote(title)}"))
        if cands:
            cands.sort(key=lambda c: c["confidence"], reverse=True)
            return cands[:3]
    return []


def _wikidata_homepage(qid, proxy, timeout, fetcher, opener) -> str:
    url = ("https://www.wikidata.org/w/api.php?action=wbgetentities"
           f"&format=json&props=claims&ids={urllib.parse.quote(qid)}")
    try:
        data = _get(url, proxy, timeout, fetcher, opener)
        claims = (((data.get("entities") or {}).get(qid) or {})
                  .get("claims") or {})
        for prop in ("P856",):  # official website
            for claim in claims.get(prop) or []:
                value = ((claim.get("mainsnak") or {}).get("datavalue")
                         or {}).get("value")
                if isinstance(value, str) and value.startswith("http"):
                    return value
    except Exception:
        pass
    return ""


def _fetch_wikipedia(external_id, proxy, timeout, fetcher, opener):
    lang, _, title = _s(external_id).partition(":")
    if lang not in ("zh", "en") or not title:
        raise VersionSourceError(f"Wikipedia external_id 应为 lang:标题，收到: {external_id!r}")
    cands = _search_wikipedia(title, "", proxy, timeout, fetcher, opener)
    for c in cands:
        if c["external_id"] == external_id:
            return _result(description=c["description"],
                           homepage=c["homepage"], url=c["url"])
    if cands:
        c = cands[0]
        return _result(description=c["description"],
                       homepage=c["homepage"], url=c["url"])
    raise VersionSourceError(f"Wikipedia 未找到: {title}", status=404)


# ---------- Bing 网页搜索（刮削第三层兜底，yt 指定） ----------

_bing_cache: dict = {}
_bing_lock = threading.Lock()
_bing_last_at = [0.0]
_BING_CACHE_TTL = 3600
_BING_MIN_INTERVAL = 1.0


def _bing_real_url(url: str) -> str:
    """1.6.4 bug14：Bing 跳转链接（/ck/a?...&u=a1<base64>）解出真实网址。"""
    try:
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        for key in ("u", "rurl", "url"):
            val = (qs.get(key) or [""])[0]
            if not val:
                continue
            if val.startswith("http"):
                return val
            raw = val[2:] if val.startswith("a1") else val
            raw += "=" * (-len(raw) % 4)
            decoded = base64.urlsafe_b64decode(raw).decode("utf-8", "replace")
            if decoded.startswith("http"):
                return decoded
    except Exception:
        pass
    return url


def _parse_bing_html(text: str) -> list:
    """解析 Bing 结果页 b_algo 块：标题/真实链接/摘要，按网址去重。"""
    out = []
    for block in re.findall(r'<li class="b_algo".*?</li>', text or "",
                            re.S | re.I):
        m = re.search(r'<h2[^>]*>\s*<a[^>]+href="([^"]+)"[^>]*>(.*?)</a>',
                      block, re.S | re.I)
        if not m:
            continue
        url = _bing_real_url(_html.unescape(m.group(1)))
        if not url.startswith("http"):
            continue
        if any(r["url"] == url for r in out):
            continue
        title = _html.unescape(re.sub(r"<[^>]+>", "", m.group(2))).strip()
        cap = re.search(r'<p[^>]*>(.*?)</p>', block, re.S | re.I)
        desc = _html.unescape(
            re.sub(r"<[^>]+>", "", cap.group(1))).strip() if cap else ""
        desc = re.sub(r"https?://\S+", "", desc).strip()  # 长链接不进摘要
        out.append({"title": title, "url": url, "description": desc[:400]})
        if len(out) >= 10:
            break
    return out


def _search_bing(name, publisher, proxy, timeout, fetcher, opener):
    """Bing 搜“软件名 官网”作候选，管理员点选确认才填充（不自动采信）。
    限频（间隔>=1s）+ 1 小时缓存，走已有代理配置。"""
    query = f'"{name}" {publisher} 软件 官网 下载'.strip()
    key = query.lower()
    now = time.time()
    with _bing_lock:
        hit = _bing_cache.get(key)
        if hit and now - hit[0] < _BING_CACHE_TTL:
            return [dict(c) for c in hit[1]]
        wait = _BING_MIN_INTERVAL - (now - _bing_last_at[0])
        if wait > 0 and fetcher is None:
            time.sleep(wait)
        _bing_last_at[0] = time.time()
    url = "https://www.bing.com/search?q=" + urllib.parse.quote_plus(query) \
        + "&count=10&setlang=zh-CN"
    text = _fetch_text(url, proxy=proxy, timeout=timeout,
                       fetcher=fetcher, opener=opener)
    cands = []
    for r in _parse_bing_html(text):
        cand = _candidate("bing", r["url"], title=r["title"],
                          description=r["description"], homepage=r["url"],
                          confidence=0.65, url=r["url"])
        # 1.6.4 bug14：标题/网址与软件名无关的搜索结果直接丢弃
        if _candidate_relevant(cand, name, publisher):
            cands.append(cand)
        if len(cands) >= 5:
            break
    with _bing_lock:
        _bing_cache[key] = (time.time(), [dict(c) for c in cands])
    return cands


def _fetch_bing(external_id, proxy, timeout, fetcher, opener):
    url = _s(external_id)
    if not url.startswith("http"):
        raise VersionSourceError(f"Bing external_id 应为网址，收到: {external_id!r}")
    return _result(homepage=url, url=url)


# ---------- 对外接口 ----------

def search_candidates(name, publisher="", package="", proxy="", timeout=10,
                      fetcher=None, opener=None, github_token="",
                      include_web=False, platforms=None) -> list[dict]:
    """按软件名/厂商/Android 包名在四源搜候选，按 confidence 降序返回。

    name 为空时只查 F-Droid（需 package）；winget 需 publisher+name 齐全
    才试探；单源失败跳过该源。全部查不到返回 []。例外：GitHub 限额耗尽
    时若其余源也无候选，抛 rate_limited 的 VersionSourceError（中文提示），
    供上层停批/提示，而不是假装"没搜到"。
    """
    name, publisher, package = _s(name), _s(publisher), _s(package)
    searches = []
    if name:
        searches.append(lambda: _search_github(
            name, publisher, proxy, timeout, fetcher, opener, github_token))
        searches.append(lambda: _search_homebrew(
            name, proxy, timeout, fetcher, opener))
    if package:
        searches.append(lambda: _search_fdroid(
            name, package, proxy, timeout, fetcher, opener))
    if name:
        searches.append(lambda: _search_winget(
            name, publisher, proxy, timeout, fetcher, opener, github_token))
    candidates: list[dict] = []
    rate_error = None
    for search in searches:
        try:
            candidates.extend(search())
        except VersionSourceError as exc:
            if exc.rate_limited:
                rate_error = exc
            continue  # 单源 404/限流/断网不拖垮其余源的候选
        except Exception:
            continue
    candidates.sort(key=lambda c: c["confidence"], reverse=True)
    if include_web and name:
        # 刮削三层：结构化源之后补 Wikipedia；仍无高置信候选才 Bing 兜底。
        # 自动匹配（include_web=False）不走网页搜索，避免批量请求被封。
        try:
            candidates.extend(_search_wikipedia(
                name, publisher, proxy, timeout, fetcher, opener))
        except Exception:
            pass
        candidates.sort(key=lambda c: c["confidence"], reverse=True)
        if not candidates or candidates[0]["confidence"] < 0.75:
            try:
                candidates.extend(_search_bing(
                    name, publisher, proxy, timeout, fetcher, opener))
            except Exception:
                pass
            candidates.sort(key=lambda c: c["confidence"], reverse=True)
    candidates = _filter_candidates(candidates, name, publisher)
    # 1.6.8 bug18：按库内平台选源——错平台单平台源降权+标注，
    # 对平台源加权排序（FDM Windows 版不再自动绑 Homebrew）
    candidates = apply_platform_preference(candidates, platforms)
    if not candidates and rate_error is not None:
        raise rate_error
    return candidates


def fetch_latest(provider, external_id, proxy="", timeout=10,
                 fetcher=None, opener=None, github_token="") -> dict:
    """查已绑定版本源的最新版与刮削信息；失败抛 VersionSourceError。"""
    provider = _normalize_provider(provider)
    if provider == "github":
        return _fetch_github(external_id, proxy, timeout, fetcher, opener,
                             github_token)
    if provider == "homebrew":
        return _fetch_homebrew(external_id, proxy, timeout, fetcher, opener)
    if provider == "fdroid":
        return _fetch_fdroid(external_id, proxy, timeout, fetcher, opener)
    if provider == "wikipedia":
        return _fetch_wikipedia(external_id, proxy, timeout, fetcher, opener)
    if provider == "bing":
        return _fetch_bing(external_id, proxy, timeout, fetcher, opener)
    return _fetch_winget(external_id, proxy, timeout, fetcher, opener,
                         github_token)


# ---------- 一键更新下载：取最新版安装包直链（1.6.0） ----------

# 1.6.7 bug17：先按库内平台/类型过滤资产再挑选。Windows 只看
# exe/msi/msix 及带 windows 标识的 zip，Android 只看 apk，macOS
# 只看 dmg/pkg，Linux 只看 deb/rpm/AppImage，iOS 只看 ipa；
# 过滤后无资产才报平台不匹配，不再先选别平台包再拦截。
_ASSET_EXTS = {
    "windows": (".exe", ".msi", ".msix", ".zip"),
    "android": (".apk",),
    "android-tv": (".apk",),
    "macos": (".dmg", ".pkg"),
    "linux": (".deb", ".rpm", ".appimage"),
    "ios": (".ipa",),
}

_PLATFORM_MARKERS = {
    "windows": ("windows", "win64", "win32", "win10", "win11",
                "win7", "win8", "win"),
    "macos": ("macos", "darwin", "osx", "mac"),
    "android": ("android",),
    "ios": ("ios", "iphone", "ipad"),
    "linux": ("linux",),
}


def _marker_platforms(name):
    """文件名里明确写出的平台标识集合（按词边界匹配）。"""
    low = (name or "").lower()
    out = set()
    for plat, markers in _PLATFORM_MARKERS.items():
        if any(re.search(r"(?<![a-z0-9])" + re.escape(m) + r"(?![a-z0-9])",
                         low) for m in markers):
            out.add(plat)
    return out


def _asset_platform_from_name(name):
    """按扩展名/平台标识推断资产平台，判不出返回空串。"""
    low = (name or "").lower()
    if low.endswith(".apk"):
        return "android"
    if low.endswith(".ipa"):
        return "ios"
    if low.endswith((".dmg", ".pkg")):
        return "macos"
    if low.endswith((".deb", ".rpm", ".appimage")):
        return "linux"
    if low.endswith((".exe", ".msi", ".msix")):
        return "windows"
    marks = _marker_platforms(low)
    return marks.pop() if len(marks) == 1 else ""
_ALL_ASSET_EXTS = (".exe", ".msi", ".apk", ".dmg", ".pkg", ".deb", ".rpm",
                   ".appimage", ".ipa", ".msix", ".zip", ".7z")


# 1.6.5 bug15：兼容/旧系统变体（win7 版等）默认大幅降权，
# 只有库内现有文件就是该变体时才优先，避免下错 clash-party-win7。
_COMPAT_VARIANTS = ("win7", "windows7", "windows-7", "win-7",
                    "win8", "windows8", "windows-8", "win-8",
                    "legacy", "old")


def _variant_tokens(name):
    low = (name or "").lower()
    return {v for v in _COMPAT_VARIANTS
            if re.search(r"(?<![a-z0-9])" + re.escape(v) + r"(?![a-z0-9])", low)}


def _pick_asset(assets, platform="", arch="", existing_name="",
                require_zip_marker=True):
    """从 release 资产里挑最匹配平台/架构/变体的安装包。

    bug17：先按库内平台/类型过滤（扩展名 + 文件名平台标识），
    别平台资产根本不进候选；过滤后才按架构/变体打分挑选。
    existing_name 为库内现有最新版文件名：其变体（win7/portable/setup）
    作为偏好，同平台多变体默认优先标准版（windows/win64/win）。
    require_zip_marker：zip 须带 windows 标识才算 Windows 包
    （winget 本身是 Windows 源，调用时关掉）。
    """
    exts = _ASSET_EXTS.get(platform or "", _ALL_ASSET_EXTS)
    scored = []
    for a in assets or []:
        if not isinstance(a, dict):
            continue
        name = _s(a.get("name"))
        url = _s(a.get("browser_download_url") or a.get("url"))
        if not name or not url:
            continue
        low = name.lower()
        ext_rank = next((i for i, e in enumerate(exts) if low.endswith(e)), None)
        if ext_rank is None:
            continue
        if platform:
            # 平台标识过滤：文件名明确写了别平台（如 macos/linux/
            # android）直接排除，哪怕扩展名对得上（如 linux-setup.exe）
            marks = _marker_platforms(low)
            compat = {platform} | ({"android", "android-tv"}
                                   if platform in ("android", "android-tv")
                                   else set())
            if marks and not (marks & compat):
                continue
            # zip 无平台标识判不出归属：只收带 windows 标识的
            if low.endswith(".zip") and require_zip_marker \
                    and "windows" not in marks:
                continue
        score = 100 - ext_rank * 10
        if arch:
            a_low = arch.lower()
            aliases = {"x64": ("x64", "amd64", "x86_64", "win64"),
                       "x86": ("x86", "win32", "i386", "ia32"),
                       "arm64": ("arm64", "aarch64"),
                       "arm": ("armv7", "armeabi", "arm")}
            if any(x in low for x in aliases.get(a_low, (a_low,))):
                score += 20
            elif any(x in low for k, v in aliases.items() if k != a_low
                     for x in v):
                score -= 15
        if any(x in low for x in ("source", "src.", "-src", "symbols",
                                   "debug", ".sig", ".sha256", ".asc")):
            score -= 50
        # 1.6.5 bug15：变体挑选
        exist_low = (existing_name or "").lower()
        exist_variants = _variant_tokens(existing_name)
        asset_variants = _variant_tokens(name)
        if asset_variants:
            # 库内现有就是该兼容变体才优先，否则大幅降权
            score += 60 if asset_variants & exist_variants else -80
        if (platform or "") == "windows":
            if "windows" in low and not asset_variants:
                score += 25          # 标准版 windows 优先
            elif "win64" in low or "win32" in low:
                score += 15
            elif re.search(r"(?<![a-z0-9])win(?![a-z0-9])", low):
                score += 10
        # portable 与 setup/installer 按库内现有类型偏好
        is_portable = "portable" in low
        is_setup = any(x in low for x in ("setup", "installer", "install"))
        if "portable" in exist_low:
            score += 40 if is_portable else -10
        elif any(x in exist_low for x in ("setup", "installer", "install")):
            score += 30 if is_setup else (-30 if is_portable else 0)
        else:
            score += 10 if is_setup else (-10 if is_portable else 0)
        scored.append((score, {"name": name, "url": url,
                               "size": int(a.get("size") or 0)}))
    if not scored:
        return None
    scored.sort(key=lambda x: (-x[0], x[1]["name"].lower()))
    return scored[0][1]


# 1.6.6 bug16：单平台版本源的平台亲和性。Homebrew 只有 macOS 包、
# winget 只有 Windows 包、F-Droid 只有 Android 包；库内目标平台
# 不一致时一键下载必须拒绝（PixPin 库内 Windows 绑 Homebrew 下到
# mac dmg 的教训），不能把别平台的包下进共享目录。
PROVIDER_PLATFORMS = {
    "homebrew": ("macos",),
    "winget": ("windows",),
    "fdroid": ("android", "android-tv"),
}
_PLATFORM_LABELS = {"windows": "Windows", "macos": "macOS",
                    "android": "Android", "android-tv": "Android TV",
                    "linux": "Linux", "ios": "iOS"}


def provider_platforms(provider):
    """单平台版本源能提供的平台元组；GitHub 等多平台源返回空。"""
    return PROVIDER_PLATFORMS.get(_normalize_provider(provider), ())


# 1.6.8 bug18：绑定阶段按库内平台选源。各平台优先的版本源顺序：
# Windows 优先 winget/GitHub（不自动绑 Homebrew），macOS 优先
# Homebrew/GitHub，Android/TV 优先 F-Droid/GitHub，Linux/iOS 优先
# GitHub；多平台软件优先 GitHub 这类多平台源，单平台源只能覆盖
# 其中一个平台、其余平台一键下载会被拦。
_PLATFORM_PREFERENCE = {
    "windows": ("winget", "github"),
    "macos": ("homebrew", "github"),
    "android": ("fdroid", "github"),
    "android-tv": ("fdroid", "github"),
    "linux": ("github",),
    "ios": ("github",),
}


def _norm_platforms(platforms) -> list:
    out = []
    for p in platforms or ():
        p = _s(p).lower()
        if p in _PLATFORM_PREFERENCE and p not in out:
            out.append(p)
    return out


def preferred_providers(platforms) -> list:
    """库内平台集合对应的版本源优先顺序（多平台 GitHub 在前）。"""
    known = _norm_platforms(platforms)
    if not known:
        return []
    order = []
    if len(known) > 1:
        order.append("github")
    for plat in known:
        for prov in _PLATFORM_PREFERENCE[plat]:
            if prov not in order:
                order.append(prov)
    return order


def provider_platform_mismatch(provider, platforms) -> bool:
    """单平台源与库内平台完全对不上 = 平台错绑（如 Windows 绑
    Homebrew）；GitHub/Wikipedia/Bing 等多平台/信息源永不错绑，
    库内平台未知（other）时不判定。"""
    try:
        plats = provider_platforms(provider)
    except VersionSourceError:
        return False
    known = _norm_platforms(platforms)
    if not plats or not known:
        return False
    return not any(_platforms_compatible(p, q) for p in plats for q in known)


def apply_platform_preference(candidates, platforms) -> list:
    """候选按库内平台加权/降权并标注，就地修改后按置信度重排。

    错平台单平台源：confidence 大幅降权（封顶 0.5，低于自动绑定
    阈值 0.85，绝不自动绑）+ platform_mismatch/platform_note 标注，
    刮削界面仍展示供管理员手动判断。对平台源按优先顺序小幅加权
    （第一优先 +0.06、第二 +0.03），让 winget 排到 Homebrew 前面。
    platforms 为空/未知时原样返回（兼容旧调用与测试）。
    """
    known = _norm_platforms(platforms)
    if not known:
        for c in candidates:
            c.setdefault("platform_mismatch", False)
            c.setdefault("platform_note", "")
        return candidates
    pref = preferred_providers(known)
    lib_label = "/".join(_PLATFORM_LABELS.get(p, p) for p in known)
    for c in candidates:
        prov = c.get("provider", "")
        mismatch = provider_platform_mismatch(prov, known)
        c["platform_mismatch"] = mismatch
        if mismatch:
            want = " / ".join(_PLATFORM_LABELS.get(p, p)
                              for p in provider_platforms(prov))
            c["platform_note"] = (f"平台不匹配：{prov} 只有 {want} 版，"
                                  f"库内是 {lib_label} 版")
            c["confidence"] = round(
                min(0.5, max(0.05, c.get("confidence", 0) - 0.45)), 4)
        elif prov in pref:
            bonus = 0.06 if pref.index(prov) == 0 else 0.03
            c["confidence"] = round(
                min(0.99, c.get("confidence", 0) + bonus), 4)
            c["platform_note"] = ""
        else:
            c["platform_note"] = ""
    candidates.sort(
        key=lambda c: (-c.get("confidence", 0),
                       pref.index(c["provider"]) if c.get("provider") in pref
                       else len(pref)))
    return candidates


def _platforms_compatible(a, b):
    if not a or not b:
        return True
    if a == b:
        return True
    return {a, b} <= {"android", "android-tv"}


def asset_platform(provider, filename=""):
    """推断将下载资产的平台：单平台源按源定，GitHub 按文件名/扩展名。"""
    plats = provider_platforms(provider)
    if plats:
        return plats[0]
    return _asset_platform_from_name(filename)


def platform_mismatch_message(provider, platform, filename=""):
    """平台不一致时返回人话原因，一致返回空串。"""
    provider = _normalize_provider(provider)
    plats = provider_platforms(provider)
    target = (platform or "").strip().lower()
    if plats and target and target not in plats:
        want = " / ".join(_PLATFORM_LABELS.get(p, p) for p in plats)
        have = _PLATFORM_LABELS.get(target, target)
        hint = ("请改绑 winget / GitHub 等能提供该平台安装包的版本源"
                if provider == "homebrew" else
                "请改绑能提供该平台安装包的版本源（如 GitHub）")
        return (f"平台不匹配：{provider} 只能下载 {want} 安装包，"
                f"库内是 {have} 版，已禁止一键下载；{hint}后重试")
    got = asset_platform(provider, filename)
    if filename and target and got and not _platforms_compatible(got, target):
        return (f"平台不匹配：将下载的 {filename} 是 "
                f"{_PLATFORM_LABELS.get(got, got)} 版，库内是 "
                f"{_PLATFORM_LABELS.get(target, target)} 版，"
                "已禁止一键下载；请核对版本源绑定后重试")
    return ""


def fetch_download_asset(provider, external_id, platform="", arch="",
                         proxy="", timeout=15, fetcher=None, opener=None,
                         github_token="", existing_name="",
                         allow_platform_mismatch=False) -> dict:
    """取已绑定版本源最新版的安装包直链 {url,name,size,version}。

    GitHub 取 release 资产按平台/架构挑；Homebrew 取 cask url；
    F-Droid 拼 repo apk；winget 解析清单 InstallerUrl。
    找不到抛 VersionSourceError 中文提示。
    """
    provider = _normalize_provider(provider)
    if not allow_platform_mismatch:
        mismatch = platform_mismatch_message(provider, platform)
        if mismatch:
            raise VersionSourceError(mismatch)
    if provider == "github":
        parts = [p for p in _s(external_id).split("/") if p]
        if len(parts) != 2:
            raise VersionSourceError(f"GitHub external_id 应为 owner/repo：{external_id!r}")
        slug = "/".join(urllib.parse.quote(p, safe="") for p in parts)
        release = _get(f"{_GITHUB_API}/repos/{slug}/releases/latest",
                       proxy, timeout, fetcher, opener, github_token)
        if not isinstance(release, dict):
            raise VersionSourceError("GitHub 最新 release 响应异常")
        asset = _pick_asset(release.get("assets"), platform, arch,
                            existing_name=existing_name)
        if not asset:
            label = _PLATFORM_LABELS.get(platform, platform or "目标")
            raise VersionSourceError(
                f"GitHub 最新 release 里没有匹配平台的安装包资产"
                f"（已按库内 {label} 平台过滤，其它平台包不会下载；"
                "可能绑错仓库、只发源码或需到官网下载）")
        asset["version"] = _strip_v(release.get("tag_name"))
        if not allow_platform_mismatch:
            mismatch = platform_mismatch_message(
                provider, platform, asset["name"])
            if mismatch:
                raise VersionSourceError(mismatch)
        return asset
    if provider == "homebrew":
        token = _s(external_id)
        data = _get(f"{_BREW_API}/{urllib.parse.quote(token, safe='')}.json",
                    proxy, timeout, fetcher, opener)
        url = _s((data or {}).get("url")) if isinstance(data, dict) else ""
        if not url:
            raise VersionSourceError("Homebrew Cask 无下载地址")
        name = urllib.parse.unquote(url.rstrip("/").rsplit("/", 1)[-1]) or token
        return {"url": url, "name": name, "size": 0,
                "version": _s(data.get("version"))}
    if provider == "fdroid":
        package = _s(external_id)
        data = _get(f"{_FDROID_API}/{urllib.parse.quote(package, safe='')}",
                    proxy, timeout, fetcher, opener)
        pkgs = [p for p in ((data or {}).get("packages") or [])
                if isinstance(p, dict)] if isinstance(data, dict) else []
        apk = _s(pkgs[0].get("apkName")) if pkgs else ""
        if not apk:
            raise VersionSourceError("F-Droid 无可下载 APK")
        return {"url": f"https://f-droid.org/repo/{apk}", "name": apk,
                "size": int(pkgs[0].get("size") or 0),
                "version": _fdroid_latest(data)}
    if provider == "winget":
        segments = [_winget_segment(s) for s in _s(external_id).split(".")]
        segments = [s for s in segments if s]
        if len(segments) < 2:
            raise VersionSourceError(f"winget external_id 应为 Publisher.Name：{external_id!r}")
        latest = _winget_highest_version(segments, proxy, timeout, fetcher,
                                         opener, github_token)
        if not latest:
            raise VersionSourceError("winget 未找到最新版本目录", status=404)
        path = "/".join(urllib.parse.quote(s, safe="")
                        for s in (_winget_path(segments) + "/" + latest).split("/"))
        entries = _get(f"{_WINGET_REPO_API}/{path}", proxy, timeout, fetcher,
                       opener, github_token)
        yaml_url = ""
        for e in entries if isinstance(entries, list) else []:
            if isinstance(e, dict) and _s(e.get("name")).endswith(".installer.yaml"):
                yaml_url = _s(e.get("download_url"))
                break
        if not yaml_url:
            raise VersionSourceError("winget 清单里没有 installer.yaml")
        text = _fetch_text(yaml_url, proxy=proxy, timeout=timeout,
                           fetcher=fetcher, opener=opener)
        urls = re.findall(r"InstallerUrl:\s*(\S+)", text or "")
        if not urls:
            raise VersionSourceError("winget 清单里没有 InstallerUrl")
        # 1.6.5 bug15：多 InstallerUrl 按平台/架构/变体同规则挑选
        clean = [u.strip("'\"") for u in urls]
        fake = [{"name": urllib.parse.unquote(
                     u.rstrip("/").rsplit("/", 1)[-1]) or u,
                 "browser_download_url": u, "size": 0} for u in clean]
        picked = _pick_asset(fake, platform or "windows", arch,
                             existing_name=existing_name,
                             require_zip_marker=False)
        if not picked and not allow_platform_mismatch:
            raise VersionSourceError(
                "winget 清单里没有匹配平台的安装包资产")
        url = picked["url"] if picked else clean[0]
        name = urllib.parse.unquote(url.rstrip("/").rsplit("/", 1)[-1])
        return {"url": url, "name": name or f"{external_id}-{latest}.exe",
                "size": 0, "version": latest}
    raise VersionSourceError(f"该版本源不支持一键下载：{provider}")
