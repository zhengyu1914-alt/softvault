"""文件来源抽象：本地目录 / SMB 直连。统一接口：list_files / open_stream / materialize。"""
from __future__ import annotations

import json
import os
import shutil
import re
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator
from urllib.parse import quote
from urllib.request import Request, urlopen


INSTALLER_EXTS = {".apk", ".exe", ".msi", ".dmg", ".pkg", ".xapk", ".apks", ".msix", ".appx",
                  ".zip", ".7z", ".rar", ".deb", ".rpm", ".appimage", ".ipa"}

_PART_RAR = re.compile(r"\.part(\d+)\.rar$", re.I)
_SPLIT_NUM = re.compile(r"\.(7z|zip|rar)\.(\d{3})$", re.I)


def is_installer_file(filename: str) -> bool:
    """是否收录该文件；分卷压缩包只收第一卷，避免重复卡片。"""
    name = filename.lower()
    if name.startswith("."):
        return False
    m = _PART_RAR.search(name)
    if m:
        return int(m.group(1)) == 1
    m = _SPLIT_NUM.search(name)
    if m:
        return m.group(2) == "001"
    if re.search(r"\.(r\d{2}|z\d{2})$", name):  # .r00/.z01 等后续分卷
        return False
    return Path(name).suffix in INSTALLER_EXTS


def parse_exclude_keywords(raw: str) -> list[str]:
    return [k.strip().lower() for k in (raw or "").split(",") if k.strip()]


def dir_excluded(dirname: str, keywords: list[str]) -> bool:
    """目录名（单个路径段）包含任一关键词则整棵子树跳过；不匹配文件名。"""
    low = dirname.lower()
    return any(k in low for k in keywords)


@dataclass
class FileEntry:
    rel_path: str  # 统一用 / 分隔的相对路径
    size: int
    mtime: float


class LocalSource:
    name = "local"

    def __init__(self, root: str, max_depth: int = 0, exclude_keywords: list[str] | None = None):
        self.root = Path(root)
        self.max_depth = max_depth
        self.exclude_keywords = exclude_keywords or []

    def list_files(self, progress_cb=None) -> Iterator[FileEntry]:
        if not self.root.exists():
            raise FileNotFoundError(f"本地目录不存在：{self.root}（检查 LOCAL_INSTALLERS_PATH 挂载）")
        dirs_seen = files_seen = matched = 0
        for dirpath, dirnames, filenames in os.walk(self.root):
            rel_dir = Path(dirpath).relative_to(self.root)
            depth = 0 if str(rel_dir) == "." else len(rel_dir.parts)
            dirs_seen += 1
            # 限深 + 关键词跳过：命中目录整棵子树不遍历（只匹配目录段，不匹配文件名）
            dirnames[:] = [
                d for d in dirnames
                if not d.startswith(".")
                and not dir_excluded(d, self.exclude_keywords)
                and not (self.max_depth and depth >= self.max_depth)
            ]
            for fn in filenames:
                files_seen += 1
                if not is_installer_file(fn):
                    continue
                p = Path(dirpath) / fn
                try:
                    st = p.stat()
                except OSError:
                    continue
                matched += 1
                yield FileEntry(str(p.relative_to(self.root)).replace(os.sep, "/"), st.st_size, st.st_mtime)
            if progress_cb:
                progress_cb({"dirs": dirs_seen, "files_seen": files_seen,
                             "matched": matched, "current": str(rel_dir)})

    def local_path(self, rel_path: str) -> Path:
        p = (self.root / rel_path).resolve()
        if self.root.resolve() not in p.parents and p != self.root.resolve():
            raise ValueError("路径越界")
        return p

    def materialize(self, rel_path: str) -> tuple[Path, bool]:
        """返回可供解析器读取的本地路径；第二个值表示是否需要用完删除。"""
        return self.local_path(rel_path), False

    def disk_usage(self) -> dict:
        try:
            u = shutil.disk_usage(self.root)
            return {"total": u.total, "used": u.used, "free": u.free}
        except OSError:
            return {}

    def write_stream(self, rel_path: str, chunks) -> int:
        dest = self.local_path(rel_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_name(dest.name + ".part")
        total = 0
        try:
            with open(tmp, "wb") as f:
                for chunk in chunks:
                    f.write(chunk); total += len(chunk)
            os.replace(tmp, dest)
        except Exception:
            tmp.unlink(missing_ok=True); raise
        return total

    def delete_file(self, rel_path: str) -> None:
        """真删除本地原文件（路径越界校验同 local_path）。"""
        p = self.local_path(rel_path)
        if p == self.root.resolve():
            raise ValueError("不能删除来源根目录")
        p.unlink()

    def open_range(self, rel_path: str, start: int, length: int) -> Iterator[bytes]:
        with open(self.local_path(rel_path), "rb") as f:
            f.seek(start)
            remaining = length
            while remaining > 0:
                chunk = f.read(min(1024 * 512, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
                yield chunk


class SmbSource:
    name = "smb"

    def __init__(self, host: str, share: str, subpath: str = "", username: str = "",
                 password: str = "", domain: str = "", port: int = 445, encrypt: bool = False,
                 max_depth: int = 0, exclude_keywords: list[str] | None = None):
        if not host or not share:
            raise ValueError("SMB 模式需要配置 SMB_HOST 和 SMB_SHARE")
        self.host = host
        self.share = share.strip("\\/")
        self.subpath = subpath.strip("\\/")
        self.username = username
        self.password = password
        self.domain = domain
        self.port = port
        self.encrypt = encrypt
        self.max_depth = max_depth
        self.exclude_keywords = exclude_keywords or []
        self._registered = False

    def _unc(self, rel_path: str = "") -> str:
        parts = [self.host, self.share]
        if self.subpath:
            parts += self.subpath.replace("/", "\\").split("\\")
        if rel_path:
            parts += rel_path.replace("/", "\\").split("\\")
        return "\\\\" + "\\".join(p for p in parts if p)

    def _ensure_session(self):
        import smbclient

        if self._registered:
            return
        user = self.username
        if self.domain and user and "\\" not in user and "@" not in user:
            user = f"{self.domain}\\{user}"
        smbclient.register_session(
            self.host,
            # 未配账号时以 guest 尝试匿名访问（服务端需允许 guest 且不强制签名/加密）
            username=user or "guest",
            password=self.password or "",
            port=self.port,
            encrypt=self.encrypt,
            connection_timeout=30,
        )
        self._registered = True

    def _kwargs(self) -> dict:
        # 每次调用都要带上端口/凭据，否则连接池会按默认 445 端口新建连接
        user = self.username
        if self.domain and user and "\\" not in user and "@" not in user:
            user = f"{self.domain}\\{user}"
        return {"port": self.port, "username": user or "guest",
                "password": self.password or "", "encrypt": self.encrypt}

    def reset(self):
        try:
            import smbclient

            smbclient.reset_connection_cache()
        except Exception:
            pass
        self._registered = False

    def list_files(self, progress_cb=None) -> Iterator[FileEntry]:
        import smbclient

        self._ensure_session()
        base = self._unc()
        # 先验证根目录可读：遍历会吞掉权限错误并表现为“空目录”，
        # 若不拦截，扫描会误以为文件全被删了而清空缓存
        list(smbclient.scandir(base, **self._kwargs()))
        dirs_seen = files_seen = matched = 0
        # scandir 递归（栈式）：可计数进度、可限深、可按目录关键词整棵跳过；
        # DirEntry 自带 stat 信息，避免每个文件再发一次 stat 请求
        stack: list[tuple[str, str, int]] = [(base, "", 0)]  # (UNC目录, 相对目录, 深度)
        while stack:
            unc_dir, rel_dir, depth = stack.pop()
            dirs_seen += 1
            try:
                entries = list(smbclient.scandir(unc_dir, **self._kwargs()))
            except OSError:
                if depth == 0:
                    raise
                continue
            for entry in entries:
                name = entry.name
                if name.startswith("."):
                    continue
                try:
                    is_dir = entry.is_dir()
                except OSError:
                    continue
                if is_dir:
                    if dir_excluded(name, self.exclude_keywords):
                        continue
                    if self.max_depth and depth >= self.max_depth:
                        continue
                    stack.append((unc_dir + "\\" + name,
                                  f"{rel_dir}/{name}" if rel_dir else name, depth + 1))
                    continue
                files_seen += 1
                # 先按后缀过滤再 stat：SMB 上每个文件 stat 都是一次网络往返
                if not is_installer_file(name):
                    continue
                # 优先用 scandir 自带的大小/修改时间，零额外请求；
                # entry.stat() 每次都是一次 SMB 往返，是旧版遍历慢的主因之一
                try:
                    info = entry.smb_info
                    size, mtime = info.end_of_file, info.last_write_time.timestamp()
                except Exception:
                    try:
                        st = smbclient.stat(unc_dir + "\\" + name, **self._kwargs())
                        size, mtime = st.st_size, st.st_mtime
                    except OSError:
                        continue
                matched += 1
                rel = f"{rel_dir}/{name}" if rel_dir else name
                yield FileEntry(rel, size, mtime)
            if progress_cb:
                progress_cb({"dirs": dirs_seen, "files_seen": files_seen,
                             "matched": matched, "current": rel_dir or "/"})

    def materialize(self, rel_path: str) -> tuple[Path, bool]:
        """SMB 文件先流式落到临时文件再解析（解析器需要随机读），用完删除。"""
        import smbclient

        self._ensure_session()
        fd, tmp = tempfile.mkstemp(prefix="il-parse-", suffix=Path(rel_path).suffix)
        # 单文件读取总时限：慢/卡住的文件超时后由上层文件名兜底，不拖死整轮扫描。
        # 注意：底层 read 本身阻塞时要等它返回后才能检查时限。
        timeout = int(os.environ.get("MATERIALIZE_TIMEOUT_SEC", "900") or 900)
        deadline = time.time() + timeout if timeout > 0 else None
        try:
            with os.fdopen(fd, "wb") as out, smbclient.open_file(self._unc(rel_path), mode="rb", **self._kwargs()) as f:
                while True:
                    chunk = f.read(1024 * 512)
                    if not chunk:
                        break
                    out.write(chunk)
                    if deadline is not None and time.time() > deadline:
                        raise TimeoutError(
                            f"SMB 读取超时（>{timeout}s）：{rel_path}")
        except Exception:
            Path(tmp).unlink(missing_ok=True)
            raise
        return Path(tmp), True

    def disk_usage(self) -> dict:
        """SMB2 FileFsFullSizeInformation 查共享容量；查不到返回 {}（显示未知）。"""
        import smbclient
        self._ensure_session()
        r = smbclient.stat_volume(self._unc(), **self._kwargs())
        total = int(r.total_size); free = int(r.caller_available_size)
        return {"total": total, "used": max(0, total - int(r.actual_available_size)),
                "free": free}

    def write_stream(self, rel_path: str, chunks) -> int:
        import smbclient
        self._ensure_session()
        parent = rel_path.rsplit("/", 1)[0] if "/" in rel_path else ""
        if parent:
            try:
                smbclient.makedirs(self._unc(parent), exist_ok=True, **self._kwargs())
            except TypeError:
                smbclient.makedirs(self._unc(parent), **self._kwargs())
        tmp_rel = rel_path + ".part"
        total = 0
        try:
            with smbclient.open_file(self._unc(tmp_rel), mode="wb", **self._kwargs()) as f:
                for chunk in chunks:
                    f.write(chunk); total += len(chunk)
            try:
                smbclient.replace(self._unc(tmp_rel), self._unc(rel_path), **self._kwargs())
            except Exception:
                # 个别服务端不支持 rename 覆盖：删目标再改名
                try: smbclient.remove(self._unc(rel_path), **self._kwargs())
                except OSError: pass
                smbclient.rename(self._unc(tmp_rel), self._unc(rel_path), **self._kwargs())
        except Exception:
            try: smbclient.remove(self._unc(tmp_rel), **self._kwargs())
            except Exception: pass
            raise
        return total

    def delete_file(self, rel_path: str) -> None:
        """真删除 SMB 共享上的原文件（账号需删除权限）。"""
        import smbclient
        self._ensure_session()
        smbclient.remove(self._unc(rel_path), **self._kwargs())

    def open_range(self, rel_path: str, start: int, length: int) -> Iterator[bytes]:
        import smbclient

        self._ensure_session()
        with smbclient.open_file(self._unc(rel_path), mode="rb", **self._kwargs()) as f:
            if start:
                f.seek(start)
            remaining = length
            while remaining > 0:
                chunk = f.read(min(1024 * 512, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
                yield chunk


class OpenListSource:
    """OpenList 来源：API 登录拿 token，递归列目录，下载代理转发（保留权限/审计）。"""
    name = "openlist"

    def __init__(self, base_url: str, username: str = "", password: str = "",
                 token: str = "", root: str = "/", max_depth: int = 0,
                 exclude_keywords: list[str] | None = None):
        if not base_url:
            raise ValueError("OpenList 模式需要配置地址")
        self.base = base_url.rstrip("/")
        if not self.base.startswith(("http://", "https://")):
            self.base = "http://" + self.base
        self.username = username; self.password = password
        self.token = token; self.root = "/" + (root or "/").strip("/")
        self.max_depth = max_depth
        self.exclude_keywords = exclude_keywords or []
        self._token = token

    def _req(self, path, payload=None, headers=None, timeout=30):
        data = json.dumps(payload).encode() if payload is not None else None
        h = {"Content-Type": "application/json"}
        if self._token: h["Authorization"] = self._token
        if headers: h.update(headers)
        req = Request(self.base + path, data=data, headers=h,
                      method="POST" if data is not None else "GET")
        with urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", "replace"))

    def _ensure_token(self):
        if self._token: return
        if not self.username:
            return  # 游客模式尝试
        resp = self._req("/api/auth/login",
                         {"username": self.username, "password": self.password})
        if resp.get("code") != 200:
            raise PermissionError(f"OpenList 登录失败：{resp.get('message','')}")
        self._token = (resp.get("data") or {}).get("token", "")

    def reset(self):
        if not self.token: self._token = ""

    def _list_dir(self, path):
        self._ensure_token()
        out, page = [], 1
        while True:
            resp = self._req("/api/fs/list",
                             {"path": path, "password": "", "page": page,
                              "per_page": 1000, "refresh": False})
            if resp.get("code") != 200:
                raise OSError(f"OpenList 列目录失败 {path}：{resp.get('message','')}")
            data = resp.get("data") or {}
            content = data.get("content") or []
            out.extend(content)
            total = data.get("total") or len(out)
            if len(out) >= total or not content: break
            page += 1
        return out

    def test(self):
        items = self._list_dir(self.root)
        return {"dirs": sum(1 for i in items if i.get("is_dir")),
                "files": sum(1 for i in items if not i.get("is_dir"))}

    def list_files(self, progress_cb=None):
        # 先验证根可读，避免误清缓存
        root_items = self._list_dir(self.root)
        dirs_seen = files_seen = matched = 0
        stack = [(self.root, "", 0, root_items)]
        from datetime import datetime
        while stack:
            path, rel_dir, depth, items = stack.pop()
            dirs_seen += 1
            for it in items:
                name = it.get("name") or ""
                if not name or name.startswith("."): continue
                if it.get("is_dir"):
                    if dir_excluded(name, self.exclude_keywords): continue
                    if self.max_depth and depth >= self.max_depth: continue
                    sub = (path.rstrip("/") + "/" + name)
                    try: sub_items = self._list_dir(sub)
                    except OSError:
                        if depth == 0: raise
                        continue
                    stack.append((sub, f"{rel_dir}/{name}" if rel_dir else name,
                                  depth + 1, sub_items))
                    continue
                files_seen += 1
                if not is_installer_file(name): continue
                mtime = 0.0
                for k in ("modified", "created"):
                    v = it.get(k)
                    if v:
                        try:
                            mtime = datetime.fromisoformat(
                                str(v).replace("Z", "+00:00")).timestamp(); break
                        except ValueError: pass
                matched += 1
                yield FileEntry(f"{rel_dir}/{name}" if rel_dir else name,
                                int(it.get("size") or 0), mtime)
            if progress_cb:
                progress_cb({"dirs": dirs_seen, "files_seen": files_seen,
                             "matched": matched, "current": rel_dir or "/"})

    def _raw_url(self, rel_path):
        self._ensure_token()
        path = self.root.rstrip("/") + "/" + rel_path
        resp = self._req("/api/fs/get", {"path": path, "password": ""})
        if resp.get("code") != 200:
            raise OSError(f"OpenList 取直链失败：{resp.get('message','')}")
        raw = (resp.get("data") or {}).get("raw_url") or ""
        if not raw:
            raw = self.base + "/d" + quote(path)
        return raw

    def materialize(self, rel_path):
        fd, tmp = tempfile.mkstemp(prefix="il-parse-", suffix=Path(rel_path).suffix)
        timeout = int(os.environ.get("MATERIALIZE_TIMEOUT_SEC", "900") or 900)
        deadline = time.time() + timeout if timeout > 0 else None
        try:
            req = Request(self._raw_url(rel_path),
                          headers={"User-Agent": "SoftVault"})
            with os.fdopen(fd, "wb") as out, urlopen(req, timeout=60) as r:
                while True:
                    chunk = r.read(1024 * 512)
                    if not chunk: break
                    out.write(chunk)
                    if deadline and time.time() > deadline:
                        raise TimeoutError(f"OpenList 读取超时（>{timeout}s）：{rel_path}")
        except Exception:
            Path(tmp).unlink(missing_ok=True); raise
        return Path(tmp), True

    def disk_usage(self) -> dict:
        # OpenList 无统一容量 API（各存储驱动不同），显示未知
        return {}

    def write_stream(self, rel_path, chunks) -> int:
        raise PermissionError(
            "OpenList 来源不支持直接写入，请在后台设置更新下载的本地备选目录")

    def delete_file(self, rel_path) -> None:
        """真删除 OpenList 挂载存储里的原文件（账号需删除权限）。"""
        self._ensure_token()
        path = self.root.rstrip("/") + "/" + rel_path
        parent, _, name = path.rpartition("/")
        resp = self._req("/api/fs/remove",
                         {"names": [name], "dir": parent or "/"})
        if resp.get("code") != 200:
            raise OSError(f"OpenList 删除失败：{resp.get('message','')}")

    def open_range(self, rel_path, start, length):
        headers = {"User-Agent": "SoftVault"}
        if start or length:
            headers["Range"] = f"bytes={start}-{start + length - 1}"
        req = Request(self._raw_url(rel_path), headers=headers)
        with urlopen(req, timeout=60) as r:
            # 服务端忽略 Range 时需跳过 start 字节
            if start and getattr(r, "status", 200) == 200:
                remaining_skip = start
                while remaining_skip > 0:
                    chunk = r.read(min(1024 * 512, remaining_skip))
                    if not chunk: return
                    remaining_skip -= len(chunk)
            remaining = length
            while remaining > 0:
                chunk = r.read(min(1024 * 512, remaining))
                if not chunk: break
                remaining -= len(chunk)
                yield chunk


def make_source(env: dict | None = None):
    env = env if env is not None else os.environ
    source_type = env.get("SOURCE_TYPE", "local").strip().lower()
    try:
        max_depth = int(env.get("SCAN_MAX_DEPTH", "0") or 0)
    except ValueError:
        max_depth = 0
    exclude_keywords = parse_exclude_keywords(env.get("SCAN_EXCLUDE_KEYWORDS", ""))
    if source_type == "smb":
        return SmbSource(
            host=env.get("SMB_HOST", "").strip(),
            share=env.get("SMB_SHARE", "").strip(),
            subpath=env.get("SMB_SUBPATH", "").strip(),
            username=env.get("SMB_USERNAME", "").strip(),
            password=env.get("SMB_PASSWORD", ""),
            domain=env.get("SMB_DOMAIN", "").strip(),
            port=int(env.get("SMB_PORT", "445") or 445),
            encrypt=env.get("SMB_ENCRYPT", "").strip().lower() in ("1", "true", "yes"),
            max_depth=max_depth,
            exclude_keywords=exclude_keywords,
        )
    if source_type == "openlist":
        return OpenListSource(
            base_url=env.get("OPENLIST_URL", "").strip(),
            username=env.get("OPENLIST_USERNAME", "").strip(),
            password=env.get("OPENLIST_PASSWORD", ""),
            token=env.get("OPENLIST_TOKEN", "").strip(),
            root=env.get("OPENLIST_ROOT", "/").strip() or "/",
            max_depth=max_depth, exclude_keywords=exclude_keywords)
    return LocalSource(env.get("LOCAL_PATH") or env.get("INSTALLERS_DIR", "/installers"),
                       max_depth=max_depth, exclude_keywords=exclude_keywords)
