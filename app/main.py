"""installer-library：扫描安装包目录/SMB，解析元数据，按软件分组展示（站点名由 SITE_NAME 配置）。"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import threading
import time
import traceback
from contextlib import closing
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import quote

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles

from .parsers import (ARCHIVE_EXTS, base_result, group_key, icon_phash,
                      is_timestamp_name, normalize_key, parse_file,
                      phash_distance, version_key)
from .sources import is_installer_file, make_source

DATA_DIR = Path(os.environ.get("DATA_DIR", "/data"))
ICON_DIR = DATA_DIR / "icons"
DB_PATH = DATA_DIR / "library.db"
ACCESS_PASSWORD = os.environ.get("ACCESS_PASSWORD", "")
# 管理员种子账号：首次启动（用户表为空）时用 ADMIN_USERNAME + ACCESS_PASSWORD 创建管理员，
# 密码哈希入库；之后以数据库为准，改 .env 不会覆盖已改的密码。切勿把真实密码写进代码/镜像。
ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "admin").strip() or "admin"
SESSION_TTL_HOURS = int(os.environ.get("SESSION_TTL_HOURS", "720") or 720)
LOGIN_MAX_FAILURES = int(os.environ.get("LOGIN_MAX_FAILURES", "5") or 5)
LOGIN_LOCK_MINUTES = int(os.environ.get("LOGIN_LOCK_MINUTES", "15") or 15)
# 仅当前面有可信反向代理（nginx/Caddy 等）时才设 true，否则 X-Forwarded-For 可被伪造
TRUST_PROXY_HEADERS = os.environ.get("TRUST_PROXY_HEADERS", "").strip().lower() in ("1", "true", "yes")
LOG_KEEP = 2000  # 登录/下载日志各保留最近条数
SCAN_INTERVAL_MIN = int(os.environ.get("SCAN_INTERVAL_MINUTES", "30") or 0)
# 超过此大小的压缩包不下载解析，直接文件名兜底（避免大包拖死首次扫描），0=不限
ARCHIVE_PARSE_MAX_BYTES = int(os.environ.get("ARCHIVE_PARSE_MAX_MB", "512") or 0) * 1024 * 1024
# 超过此大小的普通安装包（exe/msi/apk/dmg/pkg/deb/rpm/AppImage）同样不下载解析、
# 文件名兜底，0=不限。解析要把整个文件从 SMB 拷到临时文件，超大文件既慢又占临时空间。
PARSE_MAX_BYTES = int(os.environ.get("PARSE_MAX_MB", "2048") or 0) * 1024 * 1024
VERSION = "1.6.8"
# 站点显示名（页面标题/登录页/顶栏/浏览器 title），.env 改一行即可换名
SITE_NAME = (os.environ.get("SITE_NAME", "").strip() or "SoftVault")[:40]
SITE_SUBTITLE = os.environ.get("SITE_SUBTITLE", "软件分发平台").strip()[:40]
STARTED_AT = time.time()
ARP_TABLE_PATH = os.environ.get("ARP_TABLE_PATH", "/proc/net/arp")
# 复制 SMB 路径时用的前缀，如 \\192.168.1.10\installers（SMB 模式自动生成，本地模式可手动配）
SMB_PUBLIC_PREFIX = os.environ.get("SMB_PUBLIC_PREFIX", "").strip()

app = FastAPI(title=SITE_NAME, docs_url=None, redoc_url=None)
source = make_source()
scan_lock = threading.Lock()
scan_state = {"running": False, "last_at": None, "last_result": None, "last_error": "",
              "progress": {"phase": "idle", "total": 0, "done": 0, "current": "",
                           "dirs": 0, "files_seen": 0, "matched": 0,
                           "failed": 0, "current_size": 0, "current_since": None}}


# ---------- 1.4.0 设置（DB 优先于 .env，后台来源设置页维护） ----------
SETTING_ENV_MAP = {
    "source_type": "SOURCE_TYPE", "local_path": "LOCAL_PATH",
    "smb_host": "SMB_HOST", "smb_share": "SMB_SHARE", "smb_subpath": "SMB_SUBPATH",
    "smb_username": "SMB_USERNAME", "smb_password": "SMB_PASSWORD",
    "smb_domain": "SMB_DOMAIN", "smb_port": "SMB_PORT", "smb_encrypt": "SMB_ENCRYPT",
    "smb_public_prefix": "SMB_PUBLIC_PREFIX",
    "openlist_url": "OPENLIST_URL", "openlist_username": "OPENLIST_USERNAME",
    "openlist_password": "OPENLIST_PASSWORD", "openlist_token": "OPENLIST_TOKEN",
    "openlist_root": "OPENLIST_ROOT",
    "scan_exclude_keywords": "SCAN_EXCLUDE_KEYWORDS",
    "scan_max_depth": "SCAN_MAX_DEPTH",
    "scan_interval_minutes": "SCAN_INTERVAL_MINUTES",
}
SECRET_SETTINGS = {"smb_password", "openlist_password", "openlist_token"}

def get_settings() -> dict:
    try:
        with closing(db()) as conn:
            return {r[0]: r[1] for r in conn.execute("SELECT key,value FROM settings")}
    except Exception:
        return {}

def effective_env() -> dict:
    env = dict(os.environ)
    for k, v in get_settings().items():
        if k in SETTING_ENV_MAP and v != "":
            env[SETTING_ENV_MAP[k]] = v
    return env

def reload_source():
    global source
    try:
        source = make_source(effective_env())
    except Exception as e:
        log(f"来源配置无效，保留旧来源：{e}")
        raise
    return source

def log(msg: str):
    print(f"[installer-library] {msg}", flush=True)


# ---------- 密码哈希（标准库 pbkdf2，不存明文） ----------

_PBKDF2_ITERATIONS = 600_000


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, _PBKDF2_ITERATIONS)
    return "pbkdf2_sha256${}${}${}".format(
        _PBKDF2_ITERATIONS,
        base64.b64encode(salt).decode(),
        base64.b64encode(digest).decode(),
    )


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, iterations, salt_b64, digest_b64 = stored.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode(),
            base64.b64decode(salt_b64), int(iterations))
        return hmac.compare_digest(digest, base64.b64decode(digest_b64))
    except Exception:
        return False


# 用户不存在时也跑一次校验，减小按响应时间枚举用户名的可能
_DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


_DB_INITED = False
_DB_INIT_LOCK = threading.Lock()


def db() -> sqlite3.Connection:
    global _DB_INITED
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    ICON_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    # 扫描重解析期间持写事务时，登录等请求等待而不是 database is locked
    conn.execute("PRAGMA busy_timeout=30000")
    if _DB_INITED:
        return conn
    with _DB_INIT_LOCK:
        if _DB_INITED:
            return conn
        _init_db(conn)
        conn.commit()
        _DB_INITED = True
    return conn


def _init_db(conn):
    conn.execute(
        """CREATE TABLE IF NOT EXISTS files(
            id INTEGER PRIMARY KEY,
            rel_path TEXT UNIQUE NOT NULL,
            name TEXT, ext TEXT, platform TEXT,
            size INTEGER, mtime REAL,
            app_key TEXT, app_name TEXT, publisher TEXT,
            version TEXT, version_code INTEGER,
            arch TEXT, channel TEXT, identity TEXT,
            icon_file TEXT, parse_status TEXT, parse_error TEXT,
            updated_at REAL, category TEXT DEFAULT '')"""
    )
    cols = {r[1] for r in conn.execute("PRAGMA table_info(files)")}
    if "category" not in cols:  # 1.0.0 旧库迁移
        conn.execute("ALTER TABLE files ADD COLUMN category TEXT DEFAULT ''")
    # 1.5.0：条目类型（安装包/便携版/单文件）+ 图标感知哈希（无名合并）
    for col in ("package_type", "icon_hash"):
        if col not in cols:
            conn.execute(f"ALTER TABLE files ADD COLUMN {col} TEXT DEFAULT ''")
    # 1.3.0：软件类别手动覆盖表 + 操作审计表（IF NOT EXISTS，旧库自动迁移）
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS app_categories(
            app_key TEXT PRIMARY KEY,
            category TEXT NOT NULL,
            manual INTEGER NOT NULL DEFAULT 1,
            updated_at REAL, updated_by TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS audit_logs(
            id INTEGER PRIMARY KEY,
            ts REAL, actor_id INTEGER, actor_username TEXT DEFAULT '',
            action TEXT NOT NULL,
            target_user_id INTEGER, target_username TEXT DEFAULT '',
            detail TEXT DEFAULT '', ip TEXT DEFAULT '', user_agent TEXT DEFAULT '');
        """
    )
    # 1.1.0 账号权限：新表 IF NOT EXISTS，旧库自动迁移，不清库、不动 files 缓存
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE NOT NULL COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            disabled INTEGER NOT NULL DEFAULT 0,
            created_at REAL, last_login_at REAL, last_login_ip TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS sessions(
            token_hash TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            created_at REAL, expires_at REAL,
            ip TEXT DEFAULT '', user_agent TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS visibility_rules(
            user_id INTEGER NOT NULL,
            kind TEXT NOT NULL,
            value TEXT NOT NULL,
            PRIMARY KEY(user_id, kind, value));
        CREATE TABLE IF NOT EXISTS login_logs(
            id INTEGER PRIMARY KEY,
            ts REAL, username TEXT, user_id INTEGER,
            ip TEXT DEFAULT '', user_agent TEXT DEFAULT '',
            success INTEGER, reason TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS download_logs(
            id INTEGER PRIMARY KEY,
            ts REAL, user_id INTEGER, username TEXT,
            ip TEXT DEFAULT '', file_id INTEGER,
            rel_path TEXT, app_key TEXT, app_name TEXT);
        """
    )
    # 1.3.0 用户登录策略字段：旧库逐列补齐，默认值=不限，不影响已有账号
    ucols = {r[1] for r in conn.execute("PRAGMA table_info(users)")}
    for col, ddl in (
        ("remark", "TEXT DEFAULT ''"),
        ("allowed_ips", "TEXT DEFAULT ''"),
        ("mac_addresses", "TEXT DEFAULT ''"),
        ("mac_strict", "INTEGER NOT NULL DEFAULT 0"),
        ("allowed_weekdays", "TEXT DEFAULT ''"),
        ("allowed_time_ranges", "TEXT DEFAULT ''"),
        ("last_login_ua", "TEXT DEFAULT ''"),
    ):
        if col not in ucols:
            conn.execute(f"ALTER TABLE users ADD COLUMN {col} {ddl}")
    # 1.4.0：设置/用户组/软件组/软件元数据/版本源/文件手动覆盖
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS user_groups(
            id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, remark TEXT DEFAULT '',
            created_at REAL);
        CREATE TABLE IF NOT EXISTS user_group_members(
            group_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
            PRIMARY KEY(group_id, user_id));
        CREATE TABLE IF NOT EXISTS software_groups(
            id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, remark TEXT DEFAULT '',
            created_at REAL);
        CREATE TABLE IF NOT EXISTS software_group_apps(
            group_id INTEGER NOT NULL, app_key TEXT NOT NULL,
            PRIMARY KEY(group_id, app_key));
        CREATE TABLE IF NOT EXISTS app_meta(
            app_key TEXT PRIMARY KEY, display_name TEXT DEFAULT '',
            publisher TEXT DEFAULT '', description TEXT DEFAULT '',
            homepage TEXT DEFAULT '', repo_url TEXT DEFAULT '',
            license TEXT DEFAULT '', open_source TEXT DEFAULT '',
            icon_file TEXT DEFAULT '', locked_fields TEXT DEFAULT '[]',
            updated_at REAL, updated_by TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS version_sources(
            app_key TEXT PRIMARY KEY, provider TEXT DEFAULT '',
            external_id TEXT DEFAULT '', url TEXT DEFAULT '',
            latest_version TEXT DEFAULT '', checked_at REAL,
            status TEXT DEFAULT '', error TEXT DEFAULT '',
            description TEXT DEFAULT '', homepage TEXT DEFAULT '',
            repo_url TEXT DEFAULT '', license TEXT DEFAULT '',
            icon_url TEXT DEFAULT '', candidates TEXT DEFAULT '[]');
        CREATE TABLE IF NOT EXISTS file_overrides(
            rel_path TEXT PRIMARY KEY, app_key TEXT DEFAULT '',
            app_name TEXT DEFAULT '', platform TEXT DEFAULT '',
            arch TEXT DEFAULT '', version TEXT DEFAULT '',
            publisher TEXT DEFAULT '', updated_at REAL, updated_by TEXT DEFAULT '');
        """
    )
    # 1.6.0：SHA256 / 静默安装命令 / 分享链接
    fcols = {r[1] for r in conn.execute("PRAGMA table_info(files)")}
    for col, ddl in (("sha256", "TEXT DEFAULT ''"), ("sha256_at", "REAL")):
        if col not in fcols:
            conn.execute(f"ALTER TABLE files ADD COLUMN {col} {ddl}")
    mcols = {r[1] for r in conn.execute("PRAGMA table_info(app_meta)")}
    if "silent_cmd" not in mcols:
        conn.execute("ALTER TABLE app_meta ADD COLUMN silent_cmd TEXT DEFAULT ''")
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS share_links(
            id INTEGER PRIMARY KEY,
            token_hash TEXT UNIQUE NOT NULL,
            file_id INTEGER NOT NULL,
            created_by INTEGER, created_by_name TEXT DEFAULT '',
            created_at REAL, expires_at REAL,
            max_downloads INTEGER NOT NULL DEFAULT 0,
            download_count INTEGER NOT NULL DEFAULT 0,
            revoked INTEGER NOT NULL DEFAULT 0,
            last_download_at REAL, last_ip TEXT DEFAULT '');
        """)
    ocols = {r[1] for r in conn.execute("PRAGMA table_info(file_overrides)")}
    if "package_type" not in ocols:
        conn.execute("ALTER TABLE file_overrides ADD COLUMN package_type TEXT DEFAULT ''")
    vcols = {r[1] for r in conn.execute("PRAGMA table_info(visibility_rules)")}
    if "subject_type" not in vcols:
        conn.execute("ALTER TABLE visibility_rules ADD COLUMN subject_type TEXT DEFAULT 'user'")
        conn.execute("ALTER TABLE visibility_rules ADD COLUMN subject_id INTEGER")
        conn.execute("UPDATE visibility_rules SET subject_id=user_id")
    # 1.4.1：会话活动时间（无操作超时）+ 记住登录标记，旧会话 last_seen 回填创建时间
    scols = {r[1] for r in conn.execute("PRAGMA table_info(sessions)")}
    for col, ddl in (("last_seen_at", "REAL"), ("remember", "INTEGER NOT NULL DEFAULT 0")):
        if col not in scols:
            conn.execute(f"ALTER TABLE sessions ADD COLUMN {col} {ddl}")
    conn.execute("UPDATE sessions SET last_seen_at=created_at WHERE last_seen_at IS NULL")
    lcols = {r[1] for r in conn.execute("PRAGMA table_info(login_logs)")}
    for col, ddl in (("mac", "TEXT DEFAULT ''"), ("mac_status", "TEXT DEFAULT ''")):
        if col not in lcols:
            conn.execute(f"ALTER TABLE login_logs ADD COLUMN {col} {ddl}")
    _seed_admin(conn)
    return conn


def _seed_admin(conn):
    """用户表为空且配了 ACCESS_PASSWORD 时，创建管理员种子账号（只做一次）。

    之后以数据库为准：后台改密后 .env 里的 ACCESS_PASSWORD 不再覆盖；
    改 ADMIN_USERNAME 也不会改名已有账号。ACCESS_PASSWORD 为空且无用户时
    不建任何默认账号，应用进入待初始化状态（见 require_user 的说明）。
    """
    if not ACCESS_PASSWORD:
        return
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
        return
    conn.execute(
        "INSERT OR IGNORE INTO users(username,password_hash,role,disabled,created_at)"
        " VALUES(?,?, 'admin', 0, ?)",
        (ADMIN_USERNAME, hash_password(ACCESS_PASSWORD), time.time()),
    )
    conn.commit()
    log(f"已创建管理员账号 {ADMIN_USERNAME}（初始密码为 .env 的 ACCESS_PASSWORD，请登录后尽快改密）")


# ---------- 扫描 ----------

def _file_ext(filename: str) -> str:
    m = re.search(r"\.(7z|zip|rar)\.\d{3}$", filename, re.I)
    if m:
        return "." + m.group(1).lower()
    return Path(filename).suffix.lower()


def _apply_override(conn, rel_path, meta):
    try:
        row = conn.execute("SELECT * FROM file_overrides WHERE rel_path=?",
                           (rel_path,)).fetchone()
    except Exception:
        return meta, None
    if not row:
        return meta, None
    ov = dict(row)
    for f in ("app_name", "platform", "arch", "version", "publisher", "package_type"):
        if ov.get(f):
            meta[f] = ov[f]
    return meta, (ov.get("app_key") or None)

def _unnamed_key(meta: dict, rel_path: str) -> str:
    """无名软件（待识别）分组键：同厂商+同图标先同键，图标缺失时按文件
    独立，避免不同软件误并；扫描后 _auto_merge_unnamed 再按感知哈希合并。"""
    pub = normalize_key(meta.get("publisher") or "")
    ih = meta.get("icon_hash") or ""
    if pub and ih:
        return f"app:unnamed-{pub}-{ih}"
    return "app:unnamed-" + hashlib.sha1(rel_path.encode()).hexdigest()[:16]


def _upsert_file(conn, e, filename: str, ext: str, meta: dict, icon_file: str):
    meta, ov_key = _apply_override(conn, e.rel_path, meta)
    if meta.get("icon_png") and not meta.get("icon_hash"):
        meta["icon_hash"] = icon_phash(meta["icon_png"])
    app_key = ov_key or (_unnamed_key(meta, e.rel_path)
                         if meta.get("unnamed") or meta.get("app_name") == "待识别"
                         else group_key(meta))
    conn.execute(
        """INSERT INTO files(rel_path,name,ext,platform,size,mtime,app_key,
            app_name,publisher,version,version_code,arch,channel,identity,
            icon_file,parse_status,parse_error,updated_at,category,
            package_type,icon_hash)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(rel_path) DO UPDATE SET
            name=excluded.name, ext=excluded.ext, platform=excluded.platform,
            size=excluded.size, mtime=excluded.mtime, app_key=excluded.app_key,
            app_name=excluded.app_name, publisher=excluded.publisher,
            version=excluded.version, version_code=excluded.version_code,
            arch=excluded.arch, channel=excluded.channel,
            identity=excluded.identity, icon_file=excluded.icon_file,
            parse_status=excluded.parse_status,
            parse_error=excluded.parse_error, updated_at=excluded.updated_at,
            category=excluded.category,
            package_type=excluded.package_type, icon_hash=excluded.icon_hash""",
        (
            e.rel_path, filename, ext,
            meta["platform"], e.size, e.mtime, app_key,
            meta["app_name"], meta["publisher"], meta["version"],
            meta["version_code"], meta["arch"], meta["channel"],
            meta["identity"], icon_file, meta["parse_status"],
            meta["parse_error"], time.time(),
            e.rel_path.split("/")[0] if "/" in e.rel_path else "",
            meta.get("package_type") or "", meta.get("icon_hash") or "",
        ),
    )


def _auto_merge_unnamed(conn) -> int:
    """无名软件自动合并：同厂商 + 图标感知哈希接近（豹图 9.3/8.0 例）
    并到同一卡，写 file_overrides 持久化（重扫不拆，手动拆分可改）。
    只合并“待识别”条目，有名字的软件不自动并。返回合并文件数。"""
    rows = [dict(r) for r in conn.execute(
        "SELECT rel_path,app_key,publisher,icon_hash FROM files"
        " WHERE app_name='待识别' AND publisher!='' AND icon_hash!=''")]
    by_pub: dict[str, list] = {}
    for r in rows:
        by_pub.setdefault(normalize_key(r["publisher"]), []).append(r)
    merged = 0
    for pub, group in by_pub.items():
        clusters: list[list] = []
        for r in group:
            for cl in clusters:
                if phash_distance(r["icon_hash"], cl[0]["icon_hash"]) <= 6:
                    cl.append(r)
                    break
            else:
                clusters.append([r])
        for cl in clusters:
            keys = {r["app_key"] for r in cl}
            if len(cl) < 2 or len(keys) < 2:
                continue
            canonical = f"app:unnamed-{pub}-{cl[0]['icon_hash']}"
            for r in cl:
                if r["app_key"] == canonical:
                    continue
                # 已有手动覆盖（拆分/合并到有名软件）的不动
                ov = conn.execute(
                    "SELECT app_key FROM file_overrides WHERE rel_path=?",
                    (r["rel_path"],)).fetchone()
                if ov and ov[0] and not ov[0].startswith("app:unnamed-"):
                    continue
                conn.execute(
                    "INSERT INTO file_overrides(rel_path,app_key,app_name,"
                    "updated_at,updated_by) VALUES(?,?, '待识别', ?, 'auto-merge')"
                    " ON CONFLICT(rel_path) DO UPDATE SET"
                    " app_key=excluded.app_key, updated_at=excluded.updated_at,"
                    " updated_by=excluded.updated_by",
                    (r["rel_path"], canonical, time.time()))
                conn.execute("UPDATE files SET app_key=? WHERE rel_path=?",
                             (canonical, r["rel_path"]))
                merged += 1
    if merged:
        log(f"无名软件自动合并：{merged} 个文件并入同厂商同图标卡片")
    return merged


def _process_entry(conn, e) -> dict:
    """下载+解析+写图标+入库单个文件。异常向上抛，由调用方逐文件隔离处理。"""
    filename = Path(e.rel_path).name
    ext = _file_ext(filename)
    if ext in ARCHIVE_EXTS and ARCHIVE_PARSE_MAX_BYTES and e.size > ARCHIVE_PARSE_MAX_BYTES:
        # 大压缩包不从 SMB 拷全文解析，文件名兜底收录，下载仍是原包
        meta = base_result(filename)
        meta["parse_error"] = (
            f"压缩包 {e.size // (1024 * 1024)}MB 超过解析阈值 "
            f"{ARCHIVE_PARSE_MAX_BYTES // (1024 * 1024)}MB，未下载解析，文件名兜底")
    elif ext not in ARCHIVE_EXTS and PARSE_MAX_BYTES and e.size > PARSE_MAX_BYTES:
        meta = base_result(filename)
        meta["parse_error"] = (
            f"安装包 {e.size // (1024 * 1024)}MB 超过解析阈值 "
            f"{PARSE_MAX_BYTES // (1024 * 1024)}MB，未下载解析，文件名兜底")
    else:
        tmp_path, need_delete = source.materialize(e.rel_path)
        try:
            meta = parse_file(tmp_path, filename)
        finally:
            if need_delete:
                tmp_path.unlink(missing_ok=True)
    icon_file = ""
    if meta.get("parse_status") == "fallback" and meta.get("parse_error"):
        # 重新识别降级为文件名兜底时保留旧识别结果，不冲掉已有名称/厂商
        try:
            old = conn.execute("SELECT * FROM files WHERE rel_path=?",
                               (e.rel_path,)).fetchone()
        except Exception:
            old = None
        if old and old["app_name"] and old["app_name"] != "待识别":
            for f in ("app_name", "publisher", "version", "identity",
                      "icon_hash"):
                if old[f]:
                    meta[f] = old[f]
            meta["unnamed"] = False
            icon_file = old["icon_file"] or ""
    if meta.get("icon_png"):
        digest = hashlib.sha1(f"{e.rel_path}|{e.size}|{e.mtime}".encode()).hexdigest()
        icon_file = f"{digest}.png"
        (ICON_DIR / icon_file).write_bytes(meta["icon_png"])
    # 入库用 savepoint 隔离：单文件入库失败不回滚本轮已处理但未提交的文件
    conn.execute("SAVEPOINT il_file")
    try:
        _upsert_file(conn, e, filename, ext, meta, icon_file)
    except Exception:
        conn.execute("ROLLBACK TO SAVEPOINT il_file")
        raise
    finally:
        conn.execute("RELEASE SAVEPOINT il_file")
    return meta


def _record_fallback(conn, e, error: str):
    """失败文件以文件名兜底入库：重扫走缓存不再重试，避免每次扫描都撞同一文件。"""
    filename = Path(e.rel_path).name
    meta = base_result(filename)
    meta["parse_status"] = "fallback"
    meta["parse_error"] = error[:500]
    # 重新识别失败时保留旧识别结果（厂商/图标/类型），不把已有信息冲掉
    try:
        old = conn.execute("SELECT * FROM files WHERE rel_path=?",
                           (e.rel_path,)).fetchone()
    except Exception:
        old = None
    if old:
        for f in ("app_name", "publisher", "version", "identity",
                  "package_type", "icon_hash"):
            if old[f]:
                meta[f] = old[f]
        meta["unnamed"] = meta["app_name"] == "待识别"
        icon_file = old["icon_file"] or ""
    else:
        icon_file = ""
    conn.execute("SAVEPOINT il_file")
    try:
        _upsert_file(conn, e, filename, _file_ext(filename), meta, icon_file)
    except Exception:
        conn.execute("ROLLBACK TO SAVEPOINT il_file")
        raise
    finally:
        conn.execute("RELEASE SAVEPOINT il_file")


def do_scan() -> dict:
    if not scan_lock.acquire(blocking=False):
        return {"status": "already_running"}
    scan_state["running"] = True
    scan_state["progress"] = {"phase": "traversal", "total": 0, "done": 0, "current": "",
                              "dirs": 0, "files_seen": 0, "matched": 0,
                              "failed": 0, "current_size": 0, "current_since": None}
    started = time.time()
    result = {"seen": 0, "parsed": 0, "skipped_cached": 0, "removed": 0, "errors": 0,
              "failed_count": 0, "failed_files": []}
    log(f"扫描开始（来源：{source.name}）")
    try:
        def _trav_cb(info):
            scan_state["progress"].update(info)

        entries = [
            e for e in source.list_files(progress_cb=_trav_cb)
            if is_installer_file(Path(e.rel_path).name)
        ]
        prog = scan_state["progress"]
        log(f"遍历完成：{prog.get('dirs', 0)} 个目录 / {prog.get('files_seen', 0)} 个文件，"
            f"找到 {len(entries)} 个安装包，开始解析")
        prog.update({"phase": "parse", "total": len(entries), "done": 0, "current": ""})
        with closing(db()) as conn:
            existing = {r["rel_path"]: r for r in conn.execute("SELECT * FROM files")}
            # 1.5.0 解析规则升级：旧缓存 exe 重新识别一次（壳/单文件/无名），
            # 完成后记 parser_rev，后续扫描恢复缓存跳过
            parser_rev = get_settings().get("parser_rev", "")
            # 1.5.0 解析规则（壳/单文件/无名）只重识别一次；
            # 之后版本升级不再全量重解析 exe（1.5.1 曾因此又跑一遍）
            reparse_exe = parser_rev not in ("1.5.0", "1.5.1", VERSION)
            seen_paths = set()
            for e in entries:
                seen_paths.add(e.rel_path)
                result["seen"] += 1
                prog["done"] = result["seen"]
                prog["current"] = e.rel_path
                prog["current_size"] = e.size
                prog["current_since"] = time.time()
                # 增量提交：首次全量扫描时页面能边扫边出结果，不必等全部完成
                if result["seen"] % 20 == 0:
                    conn.commit()
                old = existing.get(e.rel_path)
                # 1.6.1 bug6：旧识别名被截成半截（"Clash for"）的 exe 定向重解析，
                # 只跑这几个文件，不全量重跑
                name_truncated = bool(old and re.search(
                    r"(?:\s(?:for|on|of)|,)$", (old["app_name"] or "").strip(),
                    re.I))
                if (old and old["size"] == e.size
                        and abs((old["mtime"] or 0) - e.mtime) < 1
                        and not (name_truncated
                                 and _file_ext(Path(e.rel_path).name) == ".exe")
                        and not (reparse_exe
                                 and _file_ext(Path(e.rel_path).name) == ".exe")):
                    result["skipped_cached"] += 1
                    cat = e.rel_path.split("/")[0] if "/" in e.rel_path else ""
                    # 分组规则升级（如 1.0.3 跨平台同卡）时用已存元数据重算 app_key，
                    # 不重新下载解析，旧缓存直接并入新分组
                    new_key = old["app_key"] if old["app_name"] == "待识别" else \
                        group_key({"platform": old["platform"],
                                   "app_name": old["app_name"],
                                   "publisher": old["publisher"],
                                   "identity": old["identity"]})
                    ov = conn.execute("SELECT app_key FROM file_overrides WHERE rel_path=?",
                                      (e.rel_path,)).fetchone()
                    if ov and ov[0]:
                        new_key = ov[0]
                    # 1.5.0 旧缓存补类型/图标哈希（不重解析的平台）
                    try:
                        fill = {}
                        if not (old["package_type"] or ""):
                            ext0 = _file_ext(Path(e.rel_path).name)
                            fill["package_type"] = (
                                "portable" if ext0 in ARCHIVE_EXTS else "installer")
                        if not (old["icon_hash"] or "") and old["icon_file"]:
                            icon_path = ICON_DIR / old["icon_file"]
                            if icon_path.exists():
                                fill["icon_hash"] = icon_phash(icon_path.read_bytes())
                        if fill:
                            conn.execute(
                                "UPDATE files SET " + ",".join(
                                    f"{k}=?" for k in fill) + " WHERE rel_path=?",
                                (*fill.values(), e.rel_path))
                    except Exception:
                        pass
                    if (old["category"] or "") != cat or old["app_key"] != new_key:
                        try:
                            conn.execute(
                                "UPDATE files SET category=?, app_key=? WHERE rel_path=?",
                                (cat, new_key, e.rel_path))
                        except Exception:
                            log(f"更新分类/分组失败（已跳过）：{e.rel_path}")
                            traceback.print_exc()
                    continue
                log(f"解析 {result['seen']}/{len(entries)} {e.rel_path}"
                    f"（{e.size / 1024 / 1024:.1f}MB）")
                try:
                    meta = _process_entry(conn, e)
                except Exception as exc:
                    # 逐文件隔离：单文件读取/解析/入库任何异常都不中断整轮扫描
                    err = f"{type(exc).__name__}: {exc}"
                    result["failed_count"] += 1
                    result["errors"] += 1
                    prog["failed"] = result["failed_count"]
                    if len(result["failed_files"]) < 50:
                        result["failed_files"].append(
                            {"rel_path": e.rel_path, "error": err[:300]})
                    log(f"文件处理失败，已用文件名兜底收录：{e.rel_path}：{err}")
                    traceback.print_exc()
                    try:
                        _record_fallback(conn, e, err)
                        result["parsed"] += 1
                    except Exception:
                        # 连兜底入库都失败：计数并继续下一个，不中断整轮
                        log(f"兜底入库也失败，跳过该文件：{e.rel_path}")
                        traceback.print_exc()
                else:
                    if meta["parse_status"] == "fallback" and meta["parse_error"]:
                        result["errors"] += 1
                    result["parsed"] += 1
                conn.commit()  # 逐文件提交，缩短写锁占用（重解析期登录不被锁）
            _auto_merge_unnamed(conn)
            if reparse_exe:
                conn.execute(
                    "INSERT INTO settings(key,value) VALUES('parser_rev',?)"
                    " ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    ("1.5.0",))
            for rel in set(existing) - seen_paths:
                row = existing[rel]
                if row["icon_file"]:
                    (ICON_DIR / row["icon_file"]).unlink(missing_ok=True)
                conn.execute("DELETE FROM files WHERE rel_path=?", (rel,))
                result["removed"] += 1
            conn.commit()
        result["status"] = "ok"
        result["duration_sec"] = round(time.time() - started, 2)
        scan_state["last_result"] = result
        scan_state["last_error"] = ""
        prog["phase"] = "done"
        prog["current"] = ""
        prog["current_since"] = None
        log(f"扫描结束：共 {result['seen']} 个，新解析 {result['parsed']} 个，"
            f"缓存跳过 {result['skipped_cached']} 个，失败兜底 {result['failed_count']} 个，"
            f"清理已删除 {result['removed']} 个，耗时 {result['duration_sec']}s")
        if result["failed_files"]:
            for f in result["failed_files"]:
                log(f"  失败文件：{f['rel_path']}：{f['error']}")
    except Exception as e:
        result["status"] = "error"
        result["error"] = f"{type(e).__name__}: {e}"
        result["duration_sec"] = round(time.time() - started, 2)
        scan_state["last_result"] = result
        scan_state["last_error"] = result["error"]
        scan_state["progress"]["phase"] = "error"
        scan_state["progress"]["current_since"] = None
        log(f"扫描中断：{result['error']}（已处理 {result['seen']} 个）")
        traceback.print_exc()
        if hasattr(source, "reset"):
            source.reset()
    finally:
        scan_state["running"] = False
        scan_state["last_at"] = time.time()
        scan_lock.release()
    return result


def scan_loop():
    while True:
        do_scan()
        try:
            mins = int(get_settings().get("scan_interval_minutes")
                       or SCAN_INTERVAL_MIN or 0)
        except ValueError:
            mins = SCAN_INTERVAL_MIN
        if mins <= 0:
            # 间隔可由后台改回，轮询等待而不是退出线程
            time.sleep(60)
            continue
        time.sleep(mins * 60)


@app.on_event("startup")
def startup():
    log(f"installer-library {VERSION} 启动（来源：{source.name}）")
    with closing(db()):
        pass
    try:
        reload_source()
    except Exception:
        pass
    threading.Thread(target=scan_loop, daemon=True).start()
    threading.Thread(target=version_check_loop, daemon=True).start()
    threading.Thread(target=hash_loop, daemon=True).start()


# ---------- 软件类别（1.3.0）：关键词自动分类 + 管理员手动覆盖 ----------
# 文件夹分类（files.category）保留显示；这里的软件类别是用途分类，两者并存。
SOFTWARE_CATEGORIES = ["浏览器", "下载工具", "通讯社交", "办公", "影音娱乐",
                       "视频编辑", "图像设计", "输入法", "解压缩", "系统工具",
                       "终端与远程", "网络工具", "安全防护", "开发工具",
                       "驱动", "其他"]
# 旧分类名迁移（手动类别不覆盖，只做名称映射）
_CATEGORY_ALIASES = {"安全": "安全防护"}
_CATEGORY_RULES = [
    ("浏览器", ["chrome", "chromium", "edge", "firefox", "浏览器", "opera",
                "safari", "brave", "vivaldi", "夸克", "360极速", "搜狗高速"]),
    ("输入法", ["输入法", "sogou pinyin", "搜狗拼音", "微软拼音", "rime",
                "小狼毫", "微信输入", "讯飞输入", "百度输入", "拼音"]),
    ("解压缩", ["winrar", "7-zip", "7zip", "bandizip", "解压缩", "压缩",
                "peazip", "nanazip", "好压", "快压"]),
    ("下载工具", ["迅雷", "thunder", "idm", "internet download", "下载",
                  "qbittorrent", "utorrent", "bitcomet", "比特彗星",
                  "motrix", "aria2", "fdm", "free download"]),
    ("通讯社交", ["微信", "wechat", "weixin", "qq", "tim", "钉钉", "dingtalk",
                  "飞书", "lark", "telegram", "whatsapp", "discord", "slack",
                  "teams", "skype", "企业微信", "腾讯会议", "zoom", "signal"]),
    ("视频编辑", ["davinci", "达芬奇", "premiere", "after effects", "剪映",
                  "capcut", "final cut", "视频编辑", "视频剪辑", "blackmagic",
                  "vegas", "edius", "会声会影", "obs", "录屏", "bandicam"]),
    ("图像设计", ["photoshop", "illustrator", "affinity", "figma", "sketch",
                  "gimp", "krita", "coreldraw", "indesign", "lightroom",
                  "cad", "autocad", "豹图", "看图", "图片编辑", "绘图"]),
    ("办公", ["office", "wps", "word", "excel", "powerpoint", "outlook",
              "acrobat", "pdf", "福昕", "foxit", "libreoffice", "onlyoffice",
              "notion", "obsidian", "印象笔记", "evernote", "有道云笔记"]),
    ("影音娱乐", ["potplayer", "vlc", "播放器", "爱奇艺", "腾讯视频", "优酷",
                  "哔哩哔哩", "bilibili", "网易云音乐", "qq音乐", "酷狗",
                  "spotify", "foobar", "mpv", "kodi", "plex", "jellyfin",
                  "steam", "epic games"]),
    ("驱动", ["驱动", "driver", "驱动总裁", "驱动精灵", "snappy driver",
              "nvidia", "geforce", "amd software", "intel graphics",
              "realtek", "打印机驱动"]),
    ("安全防护", ["杀毒", "antivirus", "火绒", "huorong", "360安全", "腾讯电脑管家",
                  "电脑管家", "卡巴斯基", "kaspersky", "bitdefender", "eset",
                  "keepass", "bitwarden", "1password", "authenticator",
                  "veracrypt", "安全卫士"]),
    ("终端与远程", ["putty", "mobaxterm", "xshell", "finalshell", "termius",
                    "securecrt", "终端", "ssh", "telnet", "远程桌面", "rdp",
                    "向日葵", "todesk", "anydesk", "teamviewer", "rustdesk",
                    "parsec", "vnc", "远程控制", "远程连接"]),
    ("开发工具", ["visual studio", "vscode", "vs code", "idea", "pycharm",
                  "webstorm", "goland", "android studio", "xcode", "git",
                  "docker", "postman", "navicat", "dbeaver", "heidisql",
                  "python", "node", "jdk", "java", "notepad++", "sublime",
                  "wireshark", "charles", "fiddler", "vmware", "virtualbox",
                  "proxmox", "博途", "tia portal", "数通模拟器", "ensp",
                  "gns3", "packet tracer", "hbuilder", "微信开发者"]),
    ("网络工具", ["flclash", "clash", "tailscale", "wireguard", "openvpn",
                  "v2ray", "sing-box", "bowel", "代理", "vpn", "zerotier",
                  "frp", "netlimiter", "抓包", "speedtest", "iperf",
                  "海康", "hikvision", "大华", "dahua", "ivms", "监控"]),
    ("系统工具", ["微pe", "pe工具", "rufus", "ventoy", "diskgenius", "分区",
                  "everything", "listary", "utools", "powertoys", "ccleaner",
                  "geek uninstaller", "卸载", "dism++", "图吧工具箱",
                  "cpu-z", "gpu-z", "hwinfo", "aida64", "crystaldisk",
                  "balenaetcher", "etcher", "系统", "工具箱", "优化",
                  "spacesniffer", "treesize", "snipaste", "截图",
                  "sharex", "hdtune", "硬盘检测", "坏道"]),
]


def classify_app(app_name: str, publisher: str = "", folder_categories=None,
                 file_names=None) -> str:
    """按软件名/厂商/文件夹名/文件名关键词自动归类，识别不了归“其他”。"""
    hay = " ".join([app_name or "", publisher or ""]
                   + list(folder_categories or [])
                   + list(file_names or [])).lower()
    for cat, keywords in _CATEGORY_RULES:
        for kw in keywords:
            if kw.lower() in hay:
                return cat
    return "其他"


def _display_app_name(name: str, publisher: str) -> str:
    """无名软件显示厂商+待识别，不显示时间戳文件名。"""
    if name == "待识别" and publisher:
        return f"{publisher}（待识别）"
    return name


# ---------- UA 解析（轻量规则，不引外部服务） ----------

def parse_ua(ua: str) -> dict:
    ua = ua or ""
    browser, version = "未知浏览器", ""
    rules = [
        ("MicroMessenger", "微信"), ("Edg/", "Edge"), ("OPR/", "Opera"),
        ("Firefox/", "Firefox"), ("CriOS/", "Chrome"), ("Chrome/", "Chrome"),
        ("FxiOS/", "Firefox"), ("Version/", "Safari"), ("MSIE", "IE"),
        ("Trident/", "IE"),
    ]
    for token, name in rules:
        if token in ua:
            browser = name
            m = re.search(re.escape(token) + r"(\d+(?:\.\d+)?)", ua)
            if not m and name == "Safari":
                m = re.search(r"Version/(\d+(?:\.\d+)?)", ua)
            if m:
                version = m.group(1).split(".")[0]
            break
    if "Windows NT" in ua:
        os_name = "Windows"
    elif "iPhone" in ua or "iPad" in ua:
        os_name = "iOS"
    elif "Android" in ua:
        os_name = "Android"
    elif "Mac OS X" in ua or "Macintosh" in ua:
        os_name = "macOS"
    elif "Linux" in ua:
        os_name = "Linux"
    else:
        os_name = "未知系统"
    label = f"{browser}{(' ' + version) if version else ''} / {os_name}"
    return {"browser": browser, "browser_version": version,
            "os": os_name, "label": label}


# ---------- 登录策略：IP 白名单 / MAC 绑定 / 允许登录时间 ----------
#
# MAC 说明（重要）：HTTP 请求本身不带 MAC；只有客户端与服务器在同一二层
# 网段时，服务器 ARP 表里才可能有该 IP 的 MAC。跨网段/经路由器/经反代时
# 查不到。策略：查到且不匹配 -> 拒绝；查不到 -> 默认放行并在登录日志标注
# mac_unverified；管理员开启 mac_strict（强制）后查不到也拒绝（可能锁死，
# UI 对管理员自己设置时警告）。

def _split_multi(value) -> list:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        items = []
        for v in value:
            items.extend(_split_multi(v))
        return items
    return [x.strip() for x in re.split(r"[,\n;；，]+", str(value)) if x.strip()]


def normalize_ip_rules(value) -> str:
    """校验并归一化 IP 白名单：单个 IP / CIDR 网段，逗号或换行分隔；空=不限。"""
    out = []
    for item in _split_multi(value):
        try:
            net = ipaddress.ip_network(item, strict=False)
        except ValueError:
            raise HTTPException(status_code=400,
                                detail=f"IP/网段格式不正确：{item}（示例 192.168.1.10 或 192.168.1.0/24）")
        out.append(str(net) if "/" in item else str(net.network_address))
    return ",".join(out)


def ip_allowed(ip: str, rules_text: str) -> bool:
    rules = _split_multi(rules_text)
    if not rules:
        return True
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for item in rules:
        try:
            if addr in ipaddress.ip_network(item, strict=False):
                return True
        except ValueError:
            continue
    return False


_MAC_RE = re.compile(r"^[0-9a-fA-F]{2}([:\-][0-9a-fA-F]{2}){5}$")


def normalize_macs(value) -> str:
    out = []
    for item in _split_multi(value):
        if not _MAC_RE.match(item):
            raise HTTPException(status_code=400,
                                detail=f"MAC 地址格式不正确：{item}（示例 AA:BB:CC:DD:EE:FF）")
        out.append(item.replace("-", ":").upper())
    return ",".join(out)


def lookup_mac(ip: str) -> str:
    """从 ARP 表按 IP 查 MAC（同二层网段才可能查到）；查不到返回空串。"""
    if not ip:
        return ""
    try:
        with open(ARP_TABLE_PATH, encoding="utf-8", errors="ignore") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return ""
    for line in lines[1:]:
        parts = line.split()
        if len(parts) >= 4 and parts[0] == ip:
            mac = parts[3].upper()
            if mac and mac != "00:00:00:00:00:00":
                return mac
    return ""


def normalize_weekdays(value) -> str:
    """星期多选：0=周一 … 6=周日；空=不限。接受列表或逗号字符串。"""
    days = []
    for item in _split_multi(value):
        try:
            d = int(item)
        except ValueError:
            raise HTTPException(status_code=400, detail=f"星期格式不正确：{item}")
        if not 0 <= d <= 6:
            raise HTTPException(status_code=400, detail="星期只能是 0-6（0=周一）")
        if d not in days:
            days.append(d)
    return ",".join(str(d) for d in sorted(days))


_TIME_RANGE_RE = re.compile(r"^([01]?\d|2[0-3]):([0-5]\d)-([01]?\d|2[0-3]):([0-5]\d)$")


def normalize_time_ranges(value) -> str:
    """每日时间段：如 08:00-18:00，可多段，支持跨夜 22:00-06:00；空=不限。"""
    out = []
    for item in _split_multi(value):
        item = item.replace(" ", "").replace("~", "-").replace("—", "-")
        m = _TIME_RANGE_RE.match(item)
        if not m:
            raise HTTPException(status_code=400,
                                detail=f"时间段格式不正确：{item}（示例 08:00-18:00 或 22:00-06:00）")
        out.append(f"{int(m.group(1)):02d}:{m.group(2)}-{int(m.group(3)):02d}:{m.group(4)}")
    return ",".join(out)


def _minutes(hhmm: str) -> int:
    h, m = hhmm.split(":")
    return int(h) * 60 + int(m)


def time_allowed(now: datetime, weekdays_text: str, ranges_text: str) -> bool:
    """按服务器本地时间判断。跨夜段的凌晨部分归属前一天的星期。"""
    days = {int(x) for x in _split_multi(weekdays_text)}
    ranges = _split_multi(ranges_text)
    if not days and not ranges:
        return True
    cur = now.hour * 60 + now.minute
    today = now.weekday()
    yesterday = (today - 1) % 7
    if not ranges:
        return today in days
    for item in ranges:
        start_s, end_s = item.split("-")
        start, end = _minutes(start_s), _minutes(end_s)
        if start == end:
            continue
        if start < end:  # 普通段
            if start <= cur < end and (not days or today in days):
                return True
        else:  # 跨夜段：晚间部分属今天，凌晨部分属昨天
            if cur >= start and (not days or today in days):
                return True
            if cur < end and (not days or yesterday in days):
                return True
    return False


def check_login_policy(user: dict, ip: str, now: datetime | None = None):
    """返回 (ok, reason_code, detail, mac, mac_status)。
    mac_status: ''=未绑 MAC / verified=已验证 / unverified=查不到已放行。"""
    now = now or datetime.now()
    if not ip_allowed(ip, user.get("allowed_ips") or ""):
        return False, "policy_ip", f"当前 IP {ip or '未知'} 不在该账号允许登录的 IP/网段内", "", ""
    if not time_allowed(now, user.get("allowed_weekdays") or "",
                        user.get("allowed_time_ranges") or ""):
        return False, "policy_time", "当前时间不在该账号允许登录的时间范围内", "", ""
    # 1.4.0 起去掉 MAC 校验：已有 MAC 数据忽略，只用 IP/网段+时间段
    return True, "", "", "", ""


def policy_summary(user: dict) -> dict:
    return {
        "remark": user.get("remark") or "",
        "allowed_ips": user.get("allowed_ips") or "",
        "allowed_weekdays": [int(x) for x in _split_multi(user.get("allowed_weekdays") or "")],
        "allowed_time_ranges": user.get("allowed_time_ranges") or "",
    }


# ---------- 操作审计 ----------

AUDIT_KEEP = 5000
AUDIT_ACTIONS = {
    "login_success": "登录成功", "login_failed": "登录失败",
    "login_policy_denied": "登录被策略拒绝", "logout": "登出",
    "change_password": "修改密码", "download": "下载软件",
    "copy_smb_path": "复制 SMB 路径", "trigger_scan": "触发扫描",
    "admin_create_user": "新建用户", "admin_update_user": "修改用户",
    "admin_delete_user": "删除用户", "admin_reset_password": "重置密码",
    "admin_set_visibility": "修改可见性权限",
    "admin_set_category": "修改软件类别",
    "admin_group": "管理用户组/软件组", "admin_settings": "修改来源设置",
    "admin_edit_app": "编辑软件信息", "admin_scrape": "刮削匹配",
    "admin_version_source": "版本监测", "admin_delete_file": "删除安装包",
    "admin_share_link": "分享链接", "admin_update_download": "一键下载新版",
}


def audit(conn, actor: dict | None, action: str, target: dict | None = None,
          detail: str = "", ip: str = "", ua: str = ""):
    try:
        conn.execute(
            "INSERT INTO audit_logs(ts,actor_id,actor_username,action,"
            "target_user_id,target_username,detail,ip,user_agent)"
            " VALUES(?,?,?,?,?,?,?,?,?)",
            (time.time(), actor["id"] if actor else None,
             actor["username"] if actor else "", action,
             target["id"] if target else None,
             target["username"] if target else "",
             detail[:500], ip, (ua or "")[:300]))
        conn.execute(
            "DELETE FROM audit_logs WHERE id NOT IN"
            " (SELECT id FROM audit_logs ORDER BY id DESC LIMIT ?)", (AUDIT_KEEP,))
    except Exception:
        log("审计日志写入失败（不影响操作）")
        traceback.print_exc()


# ---------- 账号、会话与权限 ----------
#
# 模型：默认全部可见，管理员按用户逐个隐藏软件（黑名单）。
# 隐藏规则 kind: app（app_key）/ category（分类目录）/ platform（平台），任一命中即隐藏。
# 过滤在服务端 API 层做：列表/搜索/计数/下载/图标都查同一套规则。
#
# 初始化：用户表为空时用 ADMIN_USERNAME + ACCESS_PASSWORD 创建管理员（见 _seed_admin）。
# 若 ACCESS_PASSWORD 为空且没有任何用户：不建默认弱口令账号，应用进入「待初始化」
# 状态，除 /api/health、/api/me 外接口返回 403 并提示在 .env 设置
# ADMIN_USERNAME 与 ACCESS_PASSWORD 后重启。这样不会出现无密码裸奔或默认口令。

SESSION_COOKIE = "il_session"
_USERNAME_RE = re.compile(r"^[\w.\-]{1,32}$", re.UNICODE)


def client_ip(request: Request) -> str:
    """来访 IP。默认用直连地址；只有 TRUST_PROXY_HEADERS=true（前面有可信
    反向代理）时才信 X-Forwarded-For 的第一个地址，否则该头可被任意伪造。"""
    if TRUST_PROXY_HEADERS:
        for hdr in ("x-forwarded-for", "x-real-ip"):
            xff = request.headers.get(hdr, "")
            if xff:
                first = xff.split(",")[0].strip()
                try:
                    return str(ipaddress.ip_address(first))
                except ValueError:
                    pass
    if request.client and request.client.host:
        return request.client.host
    # bug7 兜底：个别部署下 request.client 为空时从 ASGI scope 取，
    # 保证登录/下载/操作日志能记到来访 IP（内网直连即真实 IP）
    scope_client = request.scope.get("client") if request.scope else None
    if scope_client and scope_client[0]:
        return str(scope_client[0])
    return ""


def _setup_required(conn) -> bool:
    return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0


def session_idle_timeout_minutes(conn=None) -> int:
    """无操作自动退出分钟数（后台设置，存 DB settings）；0=关闭。
    传 conn 时用同一连接读（current_user 持连接时另开连接跑迁移会撞锁）。"""
    try:
        if conn is not None:
            row = conn.execute("SELECT value FROM settings WHERE key=?",
                               ("session_idle_timeout_minutes",)).fetchone()
            raw = row[0] if row else "0"
        else:
            raw = get_settings().get("session_idle_timeout_minutes", "0")
        return max(0, min(10080, int(raw or 0)))
    except (TypeError, ValueError):
        return 0


def current_user(request: Request):
    """从会话 cookie 解析当前用户；无会话/过期/被禁用返回 None。"""
    token = request.cookies.get(SESSION_COOKIE, "")
    if not token:
        return None
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    with closing(db()) as conn:
        row = conn.execute(
            "SELECT u.*, s.expires_at AS session_expires_at,"
            " s.last_seen_at AS session_last_seen_at FROM sessions s"
            " JOIN users u ON u.id = s.user_id WHERE s.token_hash=?",
            (token_hash,),
        ).fetchone()
        if not row:
            return None
        if row["session_expires_at"] and row["session_expires_at"] < time.time():
            conn.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash,))
            conn.commit()
            return None
        now = time.time()
        idle_min = session_idle_timeout_minutes(conn)
        last_seen = row["session_last_seen_at"]
        if idle_min and last_seen and now - last_seen > idle_min * 60:
            conn.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash,))
            conn.commit()
            return None
        if not last_seen or now - last_seen > 30:  # 活动时间节流更新
            conn.execute("UPDATE sessions SET last_seen_at=? WHERE token_hash=?",
                         (now, token_hash))
            conn.commit()
        if row["disabled"]:
            return None
        user = dict(row)
        # 1.3.0：已有会话每次请求复检登录策略，策略收紧后下次请求即失效
        ok, _code, _detail, _mac, _st = check_login_policy(user, client_ip(request))
        if not ok:
            conn.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash,))
            conn.commit()
            return None
        return user


def require_user(request: Request) -> dict:
    user = current_user(request)
    if user:
        return user
    with closing(db()) as conn:
        if _setup_required(conn):
            raise HTTPException(
                status_code=403,
                detail="尚未初始化管理员账号：请在 .env 设置 ADMIN_USERNAME 与 "
                       "ACCESS_PASSWORD 后重启容器，再用该账号登录")
    raise HTTPException(status_code=401, detail="请先登录")


def require_admin(request: Request) -> dict:
    user = require_user(request)
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="需要管理员权限")
    return user


def hidden_rules(user: dict) -> dict:
    """隐藏规则：用户本人 + 所属用户组；kind 含 app/category/platform/software_group。"""
    rules = {"app": set(), "category": set(), "platform": set(),
             "software_group": set(), "app_groups": {}}
    if user["role"] == "admin":
        return rules
    with closing(db()) as conn:
        gids = [r[0] for r in conn.execute(
            "SELECT group_id FROM user_group_members WHERE user_id=?", (user["id"],))]
        rows = conn.execute(
            "SELECT kind, value FROM visibility_rules WHERE"
            " (subject_type='user' AND subject_id=?)"
            " OR (subject_type='group' AND subject_id IN (%s))"
            % (",".join("?" * len(gids)) or "NULL"),
            [user["id"]] + gids).fetchall()
        for r in conn.execute("SELECT group_id, app_key FROM software_group_apps"):
            rules["app_groups"].setdefault(r[1], set()).add(str(r[0]))
    for r in rows:
        if r["kind"] in rules:
            rules[r["kind"]].add(r["value"])
    return rules


def file_visible(row: dict, rules: dict) -> bool:
    if row["app_key"] in rules["app"]:
        return False
    if (row.get("category") or "") in rules["category"]:
        return False
    if row["platform"] in rules["platform"]:
        return False
    groups = rules.get("app_groups", {}).get(row["app_key"], set())
    if groups & rules.get("software_group", set()):
        return False
    return True


def _prune_logs(conn, table: str):
    conn.execute(
        f"DELETE FROM {table} WHERE id NOT IN"
        f" (SELECT id FROM {table} ORDER BY id DESC LIMIT ?)", (LOG_KEEP,))


def _log_login(conn, username, user_id, ip, ua, success, reason="",
               mac="", mac_status=""):
    conn.execute(
        "INSERT INTO login_logs(ts,username,user_id,ip,user_agent,success,reason,"
        "mac,mac_status) VALUES(?,?,?,?,?,?,?,?,?)",
        (time.time(), username, user_id, ip, ua[:300], 1 if success else 0,
         reason, mac, mac_status))
    _prune_logs(conn, "login_logs")
    conn.commit()


def _validate_username(username: str) -> str:
    username = (username or "").strip()
    if not _USERNAME_RE.match(username):
        raise HTTPException(status_code=400,
                            detail="用户名需为 1-32 位字母/数字/下划线/点/连字符")
    return username


def _validate_new_password(password: str):
    if not password or len(password) < 8:
        raise HTTPException(status_code=400, detail="新密码至少 8 位")


@app.post("/api/login")
async def login(request: Request):
    body = await request.json()
    username = str(body.get("username", "")).strip()
    password = str(body.get("password", ""))
    remember = bool(body.get("remember"))
    ip = client_ip(request)
    ua = request.headers.get("user-agent", "")
    with closing(db()) as conn:
        if _setup_required(conn):
            raise HTTPException(
                status_code=403,
                detail="尚未初始化管理员账号：请在 .env 设置 ADMIN_USERNAME 与 "
                       "ACCESS_PASSWORD 后重启容器")
        # 失败限速：同 IP+用户名在锁定窗口内失败达上限后临时拒绝
        since = time.time() - LOGIN_LOCK_MINUTES * 60
        fails = conn.execute(
            "SELECT COUNT(*) FROM login_logs WHERE username=? COLLATE NOCASE AND ip=?"
            " AND success=0 AND ts>? AND reason!='locked'",
            (username, ip, since)).fetchone()[0]
        if fails >= LOGIN_MAX_FAILURES:
            _log_login(conn, username, None, ip, ua, False, "locked")
            audit(conn, None, "login_failed", None,
                  f"用户名 {username} 登录被锁定（失败过多）", ip, ua)
            conn.commit()
            raise HTTPException(
                status_code=429,
                detail=f"登录失败次数过多，请 {LOGIN_LOCK_MINUTES} 分钟后再试")
        row = conn.execute(
            "SELECT * FROM users WHERE username=? COLLATE NOCASE", (username,)).fetchone()
        ok = verify_password(password, row["password_hash"] if row else _DUMMY_HASH)
        if not row or not ok:
            _log_login(conn, username, row["id"] if row else None, ip, ua, False,
                       "bad_password" if row else "no_such_user")
            audit(conn, dict(row) if row else None, "login_failed",
                  dict(row) if row else None,
                  f"用户名 {username} 密码错误或用户不存在", ip, ua)
            conn.commit()
            raise HTTPException(status_code=401, detail="用户名或密码不正确")
        if row["disabled"]:
            _log_login(conn, username, row["id"], ip, ua, False, "disabled")
            audit(conn, dict(row), "login_failed", dict(row), "账号已禁用", ip, ua)
            conn.commit()
            raise HTTPException(status_code=403, detail="账号已被禁用，请联系管理员")
        # 1.3.0 登录策略：IP 白名单 / 允许时间 / MAC 绑定（服务端强校验）
        pol_ok, pol_code, pol_detail, mac, mac_status = check_login_policy(dict(row), ip)
        if not pol_ok:
            _log_login(conn, username, row["id"], ip, ua, False, pol_code,
                       mac, mac_status)
            audit(conn, dict(row), "login_policy_denied", dict(row),
                  pol_detail, ip, ua)
            conn.commit()
            raise HTTPException(status_code=403, detail=pol_detail)
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        now = time.time()
        # 记住登录：长会话（SESSION_TTL_HOURS，默认30天）；不勾：12小时且浏览器关闭即失效
        ttl = SESSION_TTL_HOURS * 3600 if remember else 12 * 3600
        conn.execute(
            "INSERT INTO sessions(token_hash,user_id,created_at,expires_at,ip,user_agent,"
            "last_seen_at,remember) VALUES(?,?,?,?,?,?,?,?)",
            (token_hash, row["id"], now, now + ttl, ip, ua[:300], now,
             1 if remember else 0))
        conn.execute(
            "UPDATE users SET last_login_at=?, last_login_ip=?, last_login_ua=?"
            " WHERE id=?", (now, ip, ua[:300], row["id"]))
        conn.commit()
        _log_login(conn, row["username"], row["id"], ip, ua, True,
                   "mac_unverified" if mac_status == "unverified" else "",
                   mac, mac_status)
        with closing(db()) as conn2:
            audit(conn2, dict(row), "login_success", dict(row),
                  ("MAC 未验证（跨网段查不到，已放行）"
                   if mac_status == "unverified" else ""), ip, ua)
            conn2.commit()
        user = dict(row)
    resp = JSONResponse({"ok": True, "username": user["username"],
                         "role": user["role"], "ip": ip, "site_name": SITE_NAME, "site_subtitle": SITE_SUBTITLE})
    if remember:
        resp.set_cookie(SESSION_COOKIE, token, httponly=True, samesite="lax",
                        max_age=SESSION_TTL_HOURS * 3600)
    else:
        resp.set_cookie(SESSION_COOKIE, token, httponly=True, samesite="lax")
    # 清掉 1.0.x 的单密码 cookie，旧登录态不延续
    resp.delete_cookie("il_auth")
    return resp


@app.post("/api/logout")
def logout(request: Request):
    user = current_user(request)
    token = request.cookies.get(SESSION_COOKIE, "")
    if token:
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        with closing(db()) as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash,))
            if user:
                audit(conn, user, "logout", user, "", client_ip(request),
                      request.headers.get("user-agent", ""))
            conn.commit()
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(SESSION_COOKIE)
    resp.delete_cookie("il_auth")
    return resp


@app.get("/api/me")
def me(request: Request):
    ip = client_ip(request)
    with closing(db()) as conn:
        setup = _setup_required(conn)
    user = current_user(request)
    if not user:
        return {"auth_required": True, "authenticated": False,
                "setup_required": setup, "ip": ip, "version": VERSION, "site_name": SITE_NAME, "site_subtitle": SITE_SUBTITLE}
    return {"auth_required": True, "authenticated": True, "setup_required": False,
            "session_idle_timeout_minutes": session_idle_timeout_minutes(),
            "username": user["username"], "role": user["role"],
            "ip": ip, "version": VERSION, "site_name": SITE_NAME, "site_subtitle": SITE_SUBTITLE}


@app.post("/api/change-password")
async def change_password(request: Request):
    user = require_user(request)
    body = await request.json()
    old = str(body.get("old_password", ""))
    new = str(body.get("new_password", ""))
    _validate_new_password(new)
    if not verify_password(old, user["password_hash"]):
        raise HTTPException(status_code=401, detail="原密码不正确")
    token = request.cookies.get(SESSION_COOKIE, "")
    keep = hashlib.sha256(token.encode()).hexdigest() if token else ""
    with closing(db()) as conn:
        conn.execute("UPDATE users SET password_hash=? WHERE id=?",
                     (hash_password(new), user["id"]))
        # 保留当前会话，其余设备全部下线
        conn.execute("DELETE FROM sessions WHERE user_id=? AND token_hash!=?",
                     (user["id"], keep))
        audit(conn, user, "change_password", user, "自助修改密码",
              client_ip(request), request.headers.get("user-agent", ""))
        conn.commit()
    return {"ok": True}


# ---------- 管理后台（管理员专属） ----------

def _admin_user_or_404(conn, user_id: int) -> dict:
    row = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="用户不存在")
    return dict(row)


def _guard_not_last_admin(conn, target: dict, actor: dict, action: str):
    if target["id"] == actor["id"]:
        raise HTTPException(status_code=400, detail=f"不能{action}自己")
    if target["role"] == "admin":
        admins = conn.execute(
            "SELECT COUNT(*) FROM users WHERE role='admin' AND disabled=0").fetchone()[0]
        if admins <= 1:
            raise HTTPException(status_code=400, detail=f"不能{action}最后一个管理员")


def _user_public(u: dict, hidden_count: int = 0) -> dict:
    return {
        "id": u["id"], "username": u["username"], "role": u["role"],
        "disabled": bool(u["disabled"]), "created_at": u["created_at"],
        "last_login_at": u["last_login_at"], "last_login_ip": u["last_login_ip"] or "",
        "last_login_browser": parse_ua(u.get("last_login_ua") or "")["label"]
        if u.get("last_login_ua") else "",
        "hidden_count": hidden_count, **policy_summary(u),
    }


def _parse_policy_body(body: dict, base: dict | None = None) -> dict:
    """从请求体解析登录策略字段；base 存在时未传字段保持原值。"""
    base = base or {}
    def pick(key, default=""):
        return body[key] if key in body and body[key] is not None else base.get(key, default)
    return {
        "remark": str(pick("remark"))[:200],
        "allowed_ips": normalize_ip_rules(pick("allowed_ips")),
        "mac_addresses": "", "mac_strict": 0,        "allowed_weekdays": normalize_weekdays(pick("allowed_weekdays")),
        "allowed_time_ranges": normalize_time_ranges(pick("allowed_time_ranges")),
    }


def _source_disk_usage() -> dict:
    """来源空间（SMB stat_volume / 本地 disk_usage）；查不到返回 {} 显示未知。"""
    cache = globals().setdefault("_disk_cache", {})
    if time.time() - cache.get("at", 0) < 60 and cache.get("source") == source.name:
        return cache.get("usage") or {}
    try:
        usage = source.disk_usage() if hasattr(source, "disk_usage") else {}
    except Exception:
        usage = {}
    cache.update({"at": time.time(), "source": source.name, "usage": usage})
    return usage or {}


@app.get("/api/admin/overview")
def admin_overview(request: Request):
    require_admin(request)
    with closing(db()) as conn:
        files = conn.execute("SELECT COUNT(*) FROM files").fetchone()[0]
        apps = conn.execute("SELECT COUNT(DISTINCT app_key) FROM files").fetchone()[0]
        users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        total_size = conn.execute(
            "SELECT COALESCE(SUM(size),0) FROM files").fetchone()[0]
        by_platform = [{"platform": r[0], "files": r[1], "size": r[2] or 0}
                       for r in conn.execute(
            "SELECT platform, COUNT(*), SUM(size) FROM files"
            " GROUP BY platform ORDER BY COUNT(*) DESC")]
        cat_rows = [dict(r) for r in conn.execute(
            "SELECT app_key, app_name, publisher, category, name FROM files")]
        manual_cats = {r[0]: _CATEGORY_ALIASES.get(r[1], r[1]) for r in conn.execute(
            "SELECT app_key, category FROM app_categories WHERE manual=1")}
        bound = conn.execute(
            "SELECT COUNT(*) FROM version_sources WHERE provider!=''").fetchone()[0]
        pending = conn.execute(
            "SELECT COUNT(*) FROM version_sources WHERE status='pending'").fetchone()[0]
        vs_rows = [dict(r) for r in conn.execute(
            "SELECT app_key, provider, latest_version FROM version_sources"
            " WHERE provider!=''")]
        lib_latest = {}
        app_platforms = {}
        for r in conn.execute("SELECT app_key, version, platform FROM files"):
            app_platforms.setdefault(r[0], set()).add(r[2])
            if r[1] and version_key(r[1]) > version_key(lib_latest.get(r[0], "")):
                lib_latest[r[0]] = r[1]
        from .version_sources import compare_versions as _cv
        # 1.6.8 bug18：平台错绑的官网版本不计入有更新
        has_update = sum(
            1 for v in vs_rows
            if v["latest_version"] and lib_latest.get(v["app_key"])
            and not _binding_platform_mismatch(
                v["provider"], app_platforms.get(v["app_key"], ()))
            and _cv(v["latest_version"], lib_latest[v["app_key"]]) > 0)
        top_downloads = [dict(r) for r in conn.execute(
            "SELECT app_name, COUNT(*) AS n FROM download_logs"
            " GROUP BY app_key, app_name ORDER BY n DESC LIMIT 10")]
        total_downloads = conn.execute(
            "SELECT COUNT(*) FROM download_logs").fetchone()[0]
        hashed = conn.execute(
            "SELECT COUNT(*) FROM files WHERE sha256!=''").fetchone()[0]
        dup_groups = conn.execute(
            "SELECT COUNT(*) FROM (SELECT sha256 FROM files WHERE sha256!=''"
            " GROUP BY sha256 HAVING COUNT(*)>1)").fetchone()[0]
    app_cat = {}
    for r in cat_rows:
        if r["app_key"] not in app_cat:
            app_cat[r["app_key"]] = manual_cats.get(r["app_key"]) or classify_app(
                r["app_name"], r["publisher"] or "", [r.get("category")], [r["name"]])
    by_category = {}
    for c in app_cat.values():
        by_category[c] = by_category.get(c, 0) + 1
    stats = {
        "total_size": total_size,
        "by_platform": by_platform,
        "by_category": [{"category": c, "apps": by_category[c]}
                        for c in SOFTWARE_CATEGORIES if by_category.get(c)],
        "version_bound": bound, "version_pending": pending,
        "has_update": has_update,
        "top_downloads": top_downloads, "total_downloads": total_downloads,
        "hashed_files": hashed, "duplicate_groups": dup_groups,
        "disk": _source_disk_usage(),
        "update_download": dict(update_state),
    }
    progress = dict(scan_state["progress"])
    since = progress.get("current_since")
    progress["current_elapsed_sec"] = round(time.time() - since, 1) if since else 0
    now = datetime.now()
    return {
        "version": VERSION,
        "site_name": SITE_NAME, "site_subtitle": SITE_SUBTITLE,
        "source": source.name,
        "started_at": STARTED_AT,
        "server_time": now.strftime("%Y-%m-%d %H:%M:%S"),
        "server_weekday": now.weekday(),
        "uptime_sec": round(time.time() - STARTED_AT),
        "total_apps": apps,
        "total_files": files,
        "total_users": users,
        "stats": stats,
        "scan": {"running": scan_state["running"], "last_at": scan_state["last_at"],
                 "last_result": scan_state["last_result"],
                 "last_error": scan_state["last_error"], "progress": progress},
        "config": {
            "scan_interval_minutes": SCAN_INTERVAL_MIN,
            "session_ttl_hours": SESSION_TTL_HOURS,
            "trust_proxy_headers": TRUST_PROXY_HEADERS,
        },
    }


@app.get("/api/admin/users")
def admin_list_users(request: Request, q: str = "", role: str = "",
                     status: str = "", page: int = 1, page_size: int = 20):
    require_admin(request)
    page = max(1, page)
    page_size = max(1, min(page_size, 200))
    with closing(db()) as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM users ORDER BY id")]
        hidden = {r[0]: r[1] for r in conn.execute(
            "SELECT user_id, COUNT(*) FROM visibility_rules GROUP BY user_id")}
        today_start = datetime.now().replace(
            hour=0, minute=0, second=0, microsecond=0).timestamp()
        today_logins = conn.execute(
            "SELECT COUNT(*) FROM login_logs WHERE success=1 AND ts>=?",
            (today_start,)).fetchone()[0]
    stats = {"total": len(rows),
             "admins": sum(1 for u in rows if u["role"] == "admin"),
             "disabled": sum(1 for u in rows if u["disabled"]),
             "today_logins": today_logins}
    filtered = rows
    if q:
        filtered = [u for u in filtered if q.lower() in u["username"].lower()
                    or q.lower() in (u.get("remark") or "").lower()]
    if role in ("admin", "user"):
        filtered = [u for u in filtered if u["role"] == role]
    if status == "disabled":
        filtered = [u for u in filtered if u["disabled"]]
    elif status == "enabled":
        filtered = [u for u in filtered if not u["disabled"]]
    total = len(filtered)
    page_rows = filtered[(page - 1) * page_size: page * page_size]
    now = datetime.now()
    with closing(db()) as conn:
        ugroups = {}
        for r in conn.execute("SELECT user_id, group_id FROM user_group_members"):
            ugroups.setdefault(r[0], []).append(r[1])
    return {"users": [{**_user_public(u, hidden.get(u["id"], 0)),
                       "group_ids": ugroups.get(u["id"], [])} for u in page_rows],
            "total": total, "page": page, "page_size": page_size,
            "stats": stats, "server_time": now.strftime("%Y-%m-%d %H:%M:%S"),
            "server_weekday": now.weekday()}


@app.post("/api/admin/users")
async def admin_create_user(request: Request):
    actor = require_admin(request)
    body = await request.json()
    username = _validate_username(str(body.get("username", "")))
    password = str(body.get("password", ""))
    _validate_new_password(password)
    role = body.get("role", "user")
    if role not in ("admin", "user"):
        raise HTTPException(status_code=400, detail="角色只能是 admin 或 user")
    policy = _parse_policy_body(body)
    disabled = 1 if body.get("disabled") else 0
    with closing(db()) as conn:
        try:
            cur = conn.execute(
                "INSERT INTO users(username,password_hash,role,disabled,created_at,"
                "remark,allowed_ips,mac_addresses,mac_strict,allowed_weekdays,"
                "allowed_time_ranges) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (username, hash_password(password), role, disabled, time.time(),
                 policy["remark"], policy["allowed_ips"], policy["mac_addresses"],
                 policy["mac_strict"], policy["allowed_weekdays"],
                 policy["allowed_time_ranges"]))
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="用户名已存在")
        for gid in body.get("group_ids") or []:
            conn.execute("INSERT OR IGNORE INTO user_group_members(group_id,user_id)"
                         " VALUES(?,?)", (int(gid), cur.lastrowid))
        audit(conn, actor, "admin_create_user",
              {"id": cur.lastrowid, "username": username},
              f"角色 {role}" + ("，已禁用" if disabled else ""),
              client_ip(request), request.headers.get("user-agent", ""))
        conn.commit()
    return {"ok": True, "id": cur.lastrowid, "username": username, "role": role}


@app.patch("/api/admin/users/{user_id}")
async def admin_update_user(user_id: int, request: Request):
    actor = require_admin(request)
    body = await request.json()
    with closing(db()) as conn:
        target = _admin_user_or_404(conn, user_id)
        changes = []
        if "disabled" in body:
            disabled = 1 if body["disabled"] else 0
            if disabled and not target["disabled"]:
                _guard_not_last_admin(conn, target, actor, "禁用")
            if disabled != target["disabled"]:
                changes.append("禁用" if disabled else "启用")
            conn.execute("UPDATE users SET disabled=? WHERE id=?", (disabled, user_id))
            if disabled:  # 禁用即踢下线
                conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
        if "role" in body:
            role = body["role"]
            if role not in ("admin", "user"):
                raise HTTPException(status_code=400, detail="角色只能是 admin 或 user")
            if role != "admin" and target["role"] == "admin":
                _guard_not_last_admin(conn, target, actor, "降级")
            if role != target["role"]:
                changes.append(f"角色改为 {role}")
            conn.execute("UPDATE users SET role=? WHERE id=?", (role, user_id))
        policy_keys = ("remark", "allowed_ips", "mac_addresses", "mac_strict",
                       "allowed_weekdays", "allowed_time_ranges")
        if any(k in body for k in policy_keys):
            policy = _parse_policy_body(body, target)
            conn.execute(
                "UPDATE users SET remark=?, allowed_ips=?, mac_addresses=?,"
                " mac_strict=?, allowed_weekdays=?, allowed_time_ranges=?"
                " WHERE id=?",
                (policy["remark"], policy["allowed_ips"], policy["mac_addresses"],
                 policy["mac_strict"], policy["allowed_weekdays"],
                 policy["allowed_time_ranges"], user_id))
            changes.append("更新登录策略/备注")
        if body.get("password"):
            _validate_new_password(str(body["password"]))
            conn.execute("UPDATE users SET password_hash=? WHERE id=?",
                         (hash_password(str(body["password"])), user_id))
            conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
            changes.append("重置密码")
        if "group_ids" in body:
            conn.execute("DELETE FROM user_group_members WHERE user_id=?", (user_id,))
            for gid in body.get("group_ids") or []:
                conn.execute("INSERT OR IGNORE INTO user_group_members(group_id,user_id)"
                             " VALUES(?,?)", (int(gid), user_id))
            changes.append("更新所属用户组")
        audit(conn, actor, "admin_update_user", target,
              "；".join(changes) or "无变更", client_ip(request),
              request.headers.get("user-agent", ""))
        conn.commit()
    return {"ok": True}


@app.delete("/api/admin/users/{user_id}")
def admin_delete_user(user_id: int, request: Request):
    actor = require_admin(request)
    with closing(db()) as conn:
        target = _admin_user_or_404(conn, user_id)
        _guard_not_last_admin(conn, target, actor, "删除")
        conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
        conn.execute("DELETE FROM visibility_rules WHERE user_id=?", (user_id,))
        conn.execute("DELETE FROM user_group_members WHERE user_id=?", (user_id,))
        conn.execute("DELETE FROM users WHERE id=?", (user_id,))
        audit(conn, actor, "admin_delete_user", target, "",
              client_ip(request), request.headers.get("user-agent", ""))
        conn.commit()
    return {"ok": True}


@app.post("/api/admin/users/{user_id}/reset-password")
async def admin_reset_password(user_id: int, request: Request):
    actor = require_admin(request)
    body = await request.json()
    password = str(body.get("password", ""))
    _validate_new_password(password)
    with closing(db()) as conn:
        target = _admin_user_or_404(conn, user_id)
        conn.execute("UPDATE users SET password_hash=? WHERE id=?",
                     (hash_password(password), user_id))
        conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
        audit(conn, actor, "admin_reset_password", target, "",
              client_ip(request), request.headers.get("user-agent", ""))
        conn.commit()
    return {"ok": True}


@app.get("/api/admin/users/{user_id}/detail")
def admin_user_detail(user_id: int, request: Request):
    require_admin(request)
    with closing(db()) as conn:
        target = _admin_user_or_404(conn, user_id)
        hidden_count = conn.execute(
            "SELECT COUNT(*) FROM visibility_rules WHERE user_id=?",
            (user_id,)).fetchone()[0]
        login_logs = [dict(r) for r in conn.execute(
            "SELECT ts,username,ip,user_agent,success,reason,mac,mac_status"
            " FROM login_logs WHERE user_id=? ORDER BY id DESC LIMIT 50",
            (user_id,))]
        downloads = [dict(r) for r in conn.execute(
            "SELECT ts,ip,file_id,rel_path,app_name FROM download_logs"
            " WHERE user_id=? ORDER BY id DESC LIMIT 50", (user_id,))]
        audits = [dict(r) for r in conn.execute(
            "SELECT ts,actor_username,action,target_username,detail,ip,user_agent"
            " FROM audit_logs WHERE actor_id=? OR target_user_id=?"
            " ORDER BY id DESC LIMIT 100", (user_id, user_id))]
    for l in login_logs:
        l["browser"] = parse_ua(l.get("user_agent") or "")["label"]
    for a in audits:
        a["action_label"] = AUDIT_ACTIONS.get(a["action"], a["action"])
        a["browser"] = parse_ua(a.get("user_agent") or "")["label"]
    now = datetime.now()
    return {"user": _user_public(target, hidden_count),
            "login_logs": login_logs, "downloads": downloads,
            "audit_logs": audits,
            "server_time": now.strftime("%Y-%m-%d %H:%M:%S"),
            "server_weekday": now.weekday()}



@app.get("/api/admin/users/{user_id}/visibility")
def admin_get_visibility(user_id: int, request: Request):
    require_admin(request)
    with closing(db()) as conn:
        target = _admin_user_or_404(conn, user_id)
        rules = {"app": [], "category": [], "platform": [], "software_group": []}
        for r in conn.execute(
                "SELECT kind,value FROM visibility_rules WHERE user_id=?", (user_id,)):
            if r["kind"] in rules:
                rules[r["kind"]].append(r["value"])
        rows = [dict(r) for r in conn.execute(
            "SELECT app_key, app_name, platform, category, COUNT(*) AS n"
            " FROM files GROUP BY app_key, platform, category")]
        sw_groups = [{"id": r[0], "name": r[1]} for r in conn.execute(
            "SELECT id,name FROM software_groups ORDER BY id")]
    apps: dict[str, dict] = {}
    categories, platforms = set(), set()
    for r in rows:
        a = apps.setdefault(r["app_key"], {
            "app_key": r["app_key"], "app_name": r["app_name"],
            "platforms": set(), "categories": set(), "file_count": 0})
        a["platforms"].add(r["platform"])
        if r["category"]:
            a["categories"].add(r["category"])
            categories.add(r["category"])
        platforms.add(r["platform"])
        a["file_count"] += r["n"]
    app_list = sorted(
        ({**a, "platforms": sorted(a["platforms"]),
          "categories": sorted(a["categories"])} for a in apps.values()),
        key=lambda a: a["app_name"].lower())
    return {"user": {"id": target["id"], "username": target["username"],
                     "role": target["role"]},
            "hidden": rules, "apps": app_list,
            "categories": sorted(categories), "platforms": sorted(platforms),
            "software_groups": sw_groups}


@app.put("/api/admin/users/{user_id}/visibility")
async def admin_set_visibility(user_id: int, request: Request):
    actor = require_admin(request)
    body = await request.json()
    with closing(db()) as conn:
        target = _admin_user_or_404(conn, user_id)
        conn.execute("DELETE FROM visibility_rules WHERE user_id=?", (user_id,))
        for kind, key in (("app", "hidden_apps"), ("category", "hidden_categories"),
                          ("platform", "hidden_platforms"),
                          ("software_group", "hidden_software_groups")):
            for value in body.get(key) or []:
                value = str(value).strip()
                if value:
                    conn.execute(
                        "INSERT OR IGNORE INTO visibility_rules(user_id,kind,value,"
                        "subject_type,subject_id) VALUES(?,?,?,'user',?)",
                        (user_id, kind, value, user_id))
        n = conn.execute("SELECT COUNT(*) FROM visibility_rules WHERE user_id=?",
                         (user_id,)).fetchone()[0]
        audit(conn, actor, "admin_set_visibility", target, f"隐藏规则 {n} 条",
              client_ip(request), request.headers.get("user-agent", ""))
        conn.commit()
    return {"ok": True}


@app.get("/api/admin/login-logs")
def admin_login_logs(request: Request, limit: int = 100, q: str = ""):
    require_admin(request)
    limit = max(1, min(limit, 500))
    with closing(db()) as conn:
        rows = [dict(r) for r in conn.execute(
            "SELECT ts,username,ip,user_agent,success,reason,mac,mac_status"
            " FROM login_logs ORDER BY id DESC LIMIT ?", (limit,))]
    if q:
        rows = [r for r in rows if q.lower() in (r["username"] or "").lower()]
    for r in rows:
        r["browser"] = parse_ua(r.get("user_agent") or "")["label"]
    return {"logs": rows}


@app.get("/api/admin/audit-logs")
def admin_audit_logs(request: Request, limit: int = 100, q: str = "",
                     action: str = ""):
    require_admin(request)
    limit = max(1, min(limit, 500))
    sql = ("SELECT ts,actor_username,action,target_username,detail,ip,user_agent"
           " FROM audit_logs WHERE 1=1")
    args = []
    if action:
        sql += " AND action=?"
        args.append(action)
    if q:
        sql += " AND (actor_username LIKE ? OR target_username LIKE ?)"
        args += [f"%{q}%", f"%{q}%"]
    sql += " ORDER BY id DESC LIMIT ?"
    args.append(limit)
    with closing(db()) as conn:
        rows = [dict(r) for r in conn.execute(sql, args)]
    for r in rows:
        r["action_label"] = AUDIT_ACTIONS.get(r["action"], r["action"])
        r["browser"] = parse_ua(r.get("user_agent") or "")["label"]
    return {"logs": rows, "actions": AUDIT_ACTIONS}


@app.get("/api/admin/download-logs")
def admin_download_logs(request: Request, limit: int = 100):
    require_admin(request)
    limit = max(1, min(limit, 500))
    with closing(db()) as conn:
        rows = [dict(r) for r in conn.execute(
            "SELECT ts,username,ip,file_id,rel_path,app_name FROM download_logs"
            " ORDER BY id DESC LIMIT ?", (limit,))]
    return {"logs": rows}


# ---------- API ----------

@app.get("/api/health")
async def health():
    # async 走事件循环、不占线程池，扫描占满 CPU 时也尽量快速响应（HEALTHCHECK 用）
    return {"ok": True, "version": VERSION, "source": source.name,
            "scan_running": scan_state["running"]}


def smb_display_path(rel_path: str) -> str:
    prefix = get_settings().get("smb_public_prefix") or SMB_PUBLIC_PREFIX
    if not prefix and source.name == "smb":
        prefix = f"\\\\{source.host}\\{source.share}"
        if source.subpath:
            prefix += "\\" + source.subpath.replace("/", "\\")
    if not prefix:
        return ""
    return prefix.rstrip("\\") + "\\" + rel_path.replace("/", "\\")


@app.get("/api/apps")
def list_apps(request: Request, q: str = "", platform: str = "",
              category: str = "", as_user: int = 0, has_update: int = 0):
    user = require_user(request)
    # 管理员可 as_user 预览某普通用户实际能看到的列表（权限自查）
    if as_user and user["role"] == "admin" and as_user != user["id"]:
        with closing(db()) as conn:
            target = _admin_user_or_404(conn, as_user)
        rules = hidden_rules(target)
    else:
        rules = hidden_rules(user)
    with closing(db()) as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM files ORDER BY app_name, rel_path")]
        manual_cats = {r[0]: _CATEGORY_ALIASES.get(r[1], r[1])
                       for r in conn.execute(
            "SELECT app_key, category FROM app_categories WHERE manual=1")}
        metas = {r["app_key"]: dict(r) for r in conn.execute("SELECT * FROM app_meta")}
        vsrcs = {r["app_key"]: dict(r) for r in conn.execute("SELECT * FROM version_sources")}
        sw_groups = {}
        for r in conn.execute(
                "SELECT sga.app_key, sg.id, sg.name FROM software_group_apps sga"
                " JOIN software_groups sg ON sg.id=sga.group_id"):
            sw_groups.setdefault(r[0], []).append({"id": r[1], "name": r[2]})
    # 服务端权限过滤：隐藏的软件不进分组，搜索/计数/平台筛选自然都看不到
    rows = [r for r in rows if file_visible(r, rules)]
    groups: dict[str, dict] = {}
    for r in rows:
        g = groups.setdefault(
            r["app_key"],
            {"app_key": r["app_key"], "app_name": r["app_name"], "publisher": r["publisher"],
             "platform": r["platform"], "files": []},
        )
        if not g["publisher"] and r["publisher"]:
            g["publisher"] = r["publisher"]
        r["smb_path"] = smb_display_path(r["rel_path"])
        r["icon_url"] = f"/api/files/{r['id']}/icon" if r["icon_file"] else ""
        r["download_url"] = f"/api/files/{r['id']}/download"
        g["files"].append(r)
    # 最新版：按 平台+架构+渠道 子组判定（同一卡片内）
    for g in groups.values():
        subgroups: dict[tuple, list] = {}
        for f in g["files"]:
            subgroups.setdefault((f["platform"], f["arch"], f["channel"]), []).append(f)
        for files in subgroups.values():
            best = max(version_key(f["version"], f["version_code"]) for f in files)
            for f in files:
                f["is_latest"] = version_key(f["version"], f["version_code"]) == best and best[0] > 0
        g["files"].sort(
            key=lambda f: (version_key(f["version"], f["version_code"]), f["mtime"] or 0),
            reverse=True,
        )
        g["latest"] = [f for f in g["files"] if f.get("is_latest")]
        # 1.4.0 元数据/版本源/软件组
        meta = metas.get(g["app_key"]) or {}
        if meta.get("display_name"):
            g["app_name"] = meta["display_name"]
        else:
            g["app_name"] = _display_app_name(g["app_name"], g["publisher"])
        if meta.get("publisher"):
            g["publisher"] = meta["publisher"]
        g["meta"] = {k: meta.get(k, "") for k in
                     ("description", "homepage", "repo_url", "license", "open_source")}
        g["software_groups"] = sw_groups.get(g["app_key"], [])
        vs = vsrcs.get(g["app_key"])
        lib_latest = max((f["version"] for f in g["latest"] if f["version"]),
                         key=lambda v: version_key(v), default="")
        g["library_latest_version"] = lib_latest
        g_platforms = sorted({f["platform"] for f in g["files"]})
        if vs and vs.get("provider") and _binding_platform_mismatch(
                vs["provider"], g_platforms):
            # 1.6.8 bug18：平台错绑——官网版本是别平台的，不显示
            # 「官网已有」也不进有更新筛选，与一键下载目标保持一致
            g["version_status"] = {
                "state": "platform_mismatch",
                "official_version": vs.get("latest_version") or "",
                "provider": vs["provider"],
                "external_id": vs.get("external_id") or "",
                "checked_at": vs.get("checked_at"),
                "error": vs.get("error") or "",
                "platform_mismatch": True,
                "url": vs.get("url") or vs.get("homepage") or ""}
            if not g["meta"]["description"] and vs.get("description"):
                g["meta"]["description"] = vs["description"]
            if not g["meta"]["homepage"] and vs.get("homepage"):
                g["meta"]["homepage"] = vs["homepage"]
        elif vs and vs.get("provider"):
            # 已绑定：无论查到版本/查询失败/待刷新，头部都显示绑定仓库，
            # 与详情里的查询记录一致（bug4：不再一边未绑定一边有记录）
            if vs.get("latest_version"):
                from .version_sources import compare_versions
                has = compare_versions(vs["latest_version"], lib_latest) > 0 if lib_latest else False
                vstate = "update" if has else "latest"
            elif vs.get("status") == "error":
                vstate = "error"
            else:
                vstate = "bound"
            g["version_status"] = {"state": vstate,
                                   "official_version": vs.get("latest_version") or "",
                                   "provider": vs["provider"],
                                   "external_id": vs.get("external_id") or "",
                                   "checked_at": vs.get("checked_at"),
                                   "error": vs.get("error") or "",
                                   "url": vs.get("url") or vs.get("homepage") or ""}
            if not g["meta"]["description"] and vs.get("description"):
                g["meta"]["description"] = vs["description"]
            if not g["meta"]["homepage"] and vs.get("homepage"):
                g["meta"]["homepage"] = vs["homepage"]
            if not g["meta"]["repo_url"] and vs.get("repo_url"):
                g["meta"]["repo_url"] = vs["repo_url"]
            if not g["meta"]["license"] and vs.get("license"):
                g["meta"]["license"] = vs["license"]
            if not g["meta"].get("open_source") and vs.get("license"):
                g["meta"]["open_source"] = "是"
        elif vs and vs.get("status") == "pending":
            g["version_status"] = {"state": "pending", "official_version": "",
                                   "provider": "", "checked_at": vs.get("checked_at"),
                                   "url": ""}
        else:
            g["version_status"] = {"state": "unbound", "official_version": "",
                                   "provider": "", "checked_at": None, "url": ""}
        g["icon_url"] = next((f["icon_url"] for f in g["files"] if f["icon_url"]), "")
        if meta.get("icon_file"):
            g["icon_url"] = "/api/app-icon?app_key=" + quote(g["app_key"])
        g["total_file_count"] = len(g["files"])
        g["categories"] = sorted({f.get("category") for f in g["files"] if f.get("category")})
        g["platforms"] = sorted({f["platform"] for f in g["files"]})
        # 软件类别：管理员手动设置优先，否则关键词自动分类（重扫不覆盖手动）
        if g["app_key"] in manual_cats:
            g["software_category"] = manual_cats[g["app_key"]]
            g["category_manual"] = True
        else:
            g["software_category"] = classify_app(
                g["app_name"], g["publisher"], g["categories"],
                [f["name"] for f in g["files"]])
            g["category_manual"] = False
    result = list(groups.values())
    if platform:
        # 平台筛选下沉到条目级：卡片内只留该平台安装包，计数随筛选走
        filtered = []
        for g in result:
            files = [f for f in g["files"] if f["platform"] == platform]
            if not files:
                continue
            g = {**g, "files": files,
                 "latest": [f for f in files if f.get("is_latest")]}
            filtered.append(g)
        result = filtered
    for g in result:
        g["file_count"] = len(g["files"])
    if q:
        ql = q.lower()
        result = [
            g for g in result
            if ql in g["app_name"].lower()
            or ql in (g["publisher"] or "").lower()
            or any(ql in f["name"].lower() or ql in (f["identity"] or "").lower() for f in g["files"])
        ]
    # 类别计数：基于平台+搜索筛选后的集合，类别筛选本身不影响计数
    cat_counts = {}
    for g in result:
        cat_counts[g["software_category"]] = cat_counts.get(g["software_category"], 0) + 1
    categories_out = [{"name": c, "count": cat_counts.get(c, 0)}
                      for c in SOFTWARE_CATEGORIES if cat_counts.get(c, 0)]
    if category:
        result = [g for g in result if g["software_category"] == category]
    if has_update:
        result = [g for g in result
                  if (g.get("version_status") or {}).get("state") == "update"]
    result.sort(key=lambda g: g["app_name"].lower())
    progress = dict(scan_state["progress"])
    since = progress.get("current_since")
    # 当前文件已耗时：页面据此判断是卡在大文件/慢文件还是扫描已死
    progress["current_elapsed_sec"] = round(time.time() - since, 1) if since else 0
    return {
        "apps": result,
        "total_apps": len(result),
        "total_files": sum(g["file_count"] for g in result),
        "scan": {"running": scan_state["running"], "last_at": scan_state["last_at"],
                 "last_result": scan_state["last_result"],
                 "last_error": scan_state["last_error"], "progress": progress},
        "source": source.name,
        "categories": categories_out,
        "all_categories": SOFTWARE_CATEGORIES,
        "is_admin": user["role"] == "admin",
    }


@app.put("/api/admin/apps/category")
async def admin_set_app_category(request: Request):
    """管理员手动改软件类别，持久化且重扫不覆盖（手动优先于自动）。"""
    actor = require_admin(request)
    body = await request.json()
    app_key = str(body.get("app_key", "")).strip()
    category = str(body.get("category", "")).strip()
    if not app_key:
        raise HTTPException(status_code=400, detail="缺少 app_key")
    if category and category not in SOFTWARE_CATEGORIES:
        raise HTTPException(status_code=400, detail="类别不在可选列表内")
    with closing(db()) as conn:
        row = conn.execute("SELECT app_name FROM files WHERE app_key=? LIMIT 1",
                           (app_key,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="软件不存在")
        if category:
            conn.execute(
                "INSERT INTO app_categories(app_key,category,manual,updated_at,"
                "updated_by) VALUES(?,?,1,?,?) ON CONFLICT(app_key) DO UPDATE SET"
                " category=excluded.category, manual=1,"
                " updated_at=excluded.updated_at, updated_by=excluded.updated_by",
                (app_key, category, time.time(), actor["username"]))
        else:  # 空类别 = 恢复自动分类
            conn.execute("DELETE FROM app_categories WHERE app_key=?", (app_key,))
        audit(conn, actor, "admin_set_category", None,
              f"{row[0]} 类别改为 {category or '自动'}",
              client_ip(request), request.headers.get("user-agent", ""))
        conn.commit()
    return {"ok": True, "app_key": app_key, "category": category}


@app.post("/api/scan")
def trigger_scan(request: Request):
    actor = require_admin(request)
    if scan_state["running"]:
        return {"status": "already_running"}
    with closing(db()) as conn:
        audit(conn, actor, "trigger_scan", actor, "", client_ip(request),
              request.headers.get("user-agent", ""))
        conn.commit()
    threading.Thread(target=do_scan, daemon=True).start()
    return {"status": "started"}


def get_file(file_id: int) -> dict:
    with closing(db()) as conn:
        row = conn.execute("SELECT * FROM files WHERE id=?", (file_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="文件不存在（可能已被删除，请重新扫描）")
    return dict(row)


def get_visible_file(file_id: int, user: dict) -> dict:
    row = get_file(file_id)
    if not file_visible(row, hidden_rules(user)):
        # 与不存在同等对待，不泄露隐藏软件的存在
        raise HTTPException(status_code=404, detail="文件不存在（可能已被删除，请重新扫描）")
    return row


@app.get("/api/files/{file_id}/icon")
def file_icon(file_id: int, request: Request):
    user = require_user(request)
    row = get_visible_file(file_id, user)
    if not row["icon_file"]:
        raise HTTPException(status_code=404, detail="无图标")
    path = ICON_DIR / row["icon_file"]
    if not path.exists():
        raise HTTPException(status_code=404, detail="图标缓存不存在")
    return FileResponse(path, media_type="image/png",
                        headers={"Cache-Control": "public, max-age=86400"})


@app.get("/api/files/{file_id}/download")
def download(file_id: int, request: Request):
    user = require_user(request)
    row = get_visible_file(file_id, user)
    size = row["size"] or 0
    start, end = 0, size - 1
    range_header = request.headers.get("range", "")
    m = re.match(r"bytes=(\d*)-(\d*)", range_header)
    status = 200
    if m and size:
        if m.group(1):
            start = int(m.group(1))
        if m.group(2):
            end = min(int(m.group(2)), size - 1)
        if start > end:
            raise HTTPException(status_code=416, detail="Range 不合法")
        status = 206
    length = end - start + 1 if size else 0
    headers = {
        "Content-Disposition": f"attachment; filename*=UTF-8''{quote(row['name'])}",
        "Content-Length": str(length),
        "Accept-Ranges": "bytes",
    }
    if status == 206:
        headers["Content-Range"] = f"bytes {start}-{end}/{size}"
    if start == 0:
        # 下载去重：浏览器分片/重试会在短时间内多次发 start=0 请求，
        # 同用户+文件+IP 120 秒内只记一条（1.4.0 修重复记录 bug）
        try:
            with closing(db()) as conn:
                recent = conn.execute(
                    "SELECT COUNT(*) FROM download_logs WHERE user_id=? AND file_id=?"
                    " AND ip=? AND ts>?", (user["id"], row["id"],
                    client_ip(request), time.time() - 120)).fetchone()[0]
            if recent:
                return StreamingResponse(
                    source.open_range(row["rel_path"], start, length),
                    status_code=status, media_type="application/octet-stream",
                    headers=headers)
        except Exception:
            pass
        # 下载审计：只记每次下载的起始请求，Range 续传分片不重复记
        try:
            with closing(db()) as conn:
                conn.execute(
                    "INSERT INTO download_logs(ts,user_id,username,ip,file_id,"
                    "rel_path,app_key,app_name) VALUES(?,?,?,?,?,?,?,?)",
                    (time.time(), user["id"], user["username"], client_ip(request),
                     row["id"], row["rel_path"], row["app_key"], row["app_name"]))
                _prune_logs(conn, "download_logs")
                audit(conn, user, "download", user,
                      f"{row['app_name']} · {row['name']}",
                      client_ip(request),
                      request.headers.get("user-agent", ""))
                conn.commit()
        except Exception:
            log("下载审计写入失败（不影响下载）")
            traceback.print_exc()
    return StreamingResponse(
        source.open_range(row["rel_path"], start, length),
        status_code=status,
        media_type="application/octet-stream",
        headers=headers,
    )


@app.post("/api/files/{file_id}/copy-path-log")
def copy_path_log(file_id: int, request: Request):
    """复制 SMB 路径的操作记录（前端复制时调用，失败不影响复制本身）。"""
    user = require_user(request)
    row = get_visible_file(file_id, user)
    with closing(db()) as conn:
        audit(conn, user, "copy_smb_path", user,
              f"{row['app_name']} · {row['name']}", client_ip(request),
              request.headers.get("user-agent", ""))
        conn.commit()
    return {"ok": True}



# ---------- 1.4.0：详情 / 组 / 来源设置 / 版本监测 / 编辑刮削 ----------

def _app_rows(conn, app_key):
    return [dict(r) for r in conn.execute(
        "SELECT * FROM files WHERE app_key=? ORDER BY rel_path", (app_key,))]

def _decorate_files(rows):
    subgroups = {}
    for f in rows:
        subgroups.setdefault((f["platform"], f["arch"], f["channel"]), []).append(f)
    for files in subgroups.values():
        best = max(version_key(f["version"], f["version_code"]) for f in files)
        for f in files:
            f["is_latest"] = version_key(f["version"], f["version_code"]) == best and best[0] > 0
    for f in rows:
        f["smb_path"] = smb_display_path(f["rel_path"])
        f["icon_url"] = f"/api/files/{f['id']}/icon" if f["icon_file"] else ""
        f["download_url"] = f"/api/files/{f['id']}/download"
    rows.sort(key=lambda f: (version_key(f["version"], f["version_code"]),
                             f["mtime"] or 0), reverse=True)
    return rows

@app.get("/api/apps/detail")
def app_detail(request: Request, app_key: str, platform: str = ""):
    user = require_user(request)
    rules = hidden_rules(user)
    with closing(db()) as conn:
        rows = [r for r in _app_rows(conn, app_key) if file_visible(r, rules)]
        if not rows:
            raise HTTPException(status_code=404, detail="软件不存在")
        meta_row = conn.execute("SELECT * FROM app_meta WHERE app_key=?",
                                (app_key,)).fetchone()
        vs_row = conn.execute("SELECT * FROM version_sources WHERE app_key=?",
                              (app_key,)).fetchone()
        groups = [{"id": r[0], "name": r[1]} for r in conn.execute(
            "SELECT sg.id, sg.name FROM software_group_apps sga"
            " JOIN software_groups sg ON sg.id=sga.group_id WHERE sga.app_key=?",
            (app_key,))]
        manual = conn.execute("SELECT category FROM app_categories WHERE app_key=? AND manual=1",
                              (app_key,)).fetchone()
    rows = _decorate_files(rows)
    meta = dict(meta_row) if meta_row else {}
    vs = dict(vs_row) if vs_row else {}
    publisher = meta.get("publisher") or next((r["publisher"] for r in rows if r["publisher"]), "")
    name = meta.get("display_name") or _display_app_name(rows[0]["app_name"], publisher)
    icon = ("/api/app-icon?app_key=" + quote(app_key)) if meta.get("icon_file") else \
        next((f["icon_url"] for f in rows if f["icon_url"]), "")
    lib_latest = max((f["version"] for f in rows if f["is_latest"] and f["version"]),
                     key=lambda v: version_key(v), default="")
    vstate = "unbound"
    vs_mismatch = _binding_platform_mismatch(
        vs.get("provider"), {r["platform"] for r in rows})
    if vs_mismatch:
        vstate = "platform_mismatch"  # 1.6.8 bug18：别平台官网版不冒充更新
    elif vs.get("provider") and vs.get("latest_version"):
        from .version_sources import compare_versions
        vstate = "update" if lib_latest and compare_versions(vs["latest_version"], lib_latest) > 0 else "latest"
    elif vs.get("provider") and vs.get("status") == "error":
        vstate = "error"      # 已绑定但查询失败，头部显示仓库名+失败原因
    elif vs.get("provider"):
        vstate = "bound"      # 已绑定待刷新
    elif vs.get("status") == "pending":
        vstate = "pending"
    by_platform = {}
    for f in rows:
        by_platform.setdefault(f["platform"], []).append(f)
    order = sorted(by_platform, key=lambda p: (p != platform, p))
    return {
        "app_key": app_key, "app_name": name, "publisher": publisher,
        "icon_url": icon,
        "software_category": _CATEGORY_ALIASES.get(manual[0], manual[0]) if manual else classify_app(
            name, publisher, [r.get("category") for r in rows], [r["name"] for r in rows]),
        "description": meta.get("description") or vs.get("description") or "",
        "homepage": meta.get("homepage") or vs.get("homepage") or "",
        "repo_url": meta.get("repo_url") or vs.get("repo_url") or "",
        "license": meta.get("license") or vs.get("license") or "",
        "open_source": meta.get("open_source") or ("是" if vs.get("license") else ""),
        "locked_fields": json.loads(meta.get("locked_fields") or "[]"),
        "silent_cmd": meta.get("silent_cmd") or "",
        "silent_cmd_default": _default_silent_cmd(rows),
        "software_groups": groups,
        "library_latest_version": lib_latest,
        "version_status": {"state": vstate,
                           "official_version": vs.get("latest_version") or "",
                           "provider": vs.get("provider") or "",
                           "external_id": vs.get("external_id") or "",
                           "checked_at": vs.get("checked_at"),
                           "error": vs.get("error") or "",
                           "platform_mismatch": vs_mismatch,
                           "url": vs.get("url") or vs.get("homepage") or ""},
        "platforms": [{"platform": p, "files": by_platform[p]} for p in order],
        "files": rows, "total_files": len(rows),
        "is_admin": user["role"] == "admin",
    }

@app.get("/api/app-icon")
def app_icon(request: Request, app_key: str):
    user = require_user(request)
    rules = hidden_rules(user)
    with closing(db()) as conn:
        rows = [r for r in _app_rows(conn, app_key) if file_visible(r, rules)]
        if not rows:
            raise HTTPException(status_code=404, detail="软件不存在")
        meta = conn.execute("SELECT icon_file FROM app_meta WHERE app_key=?",
                            (app_key,)).fetchone()
    if not meta or not meta[0]:
        raise HTTPException(status_code=404, detail="无图标")
    path = ICON_DIR / meta[0]
    if not path.exists():
        raise HTTPException(status_code=404, detail="图标不存在")
    return FileResponse(path, media_type="image/png",
                        headers={"Cache-Control": "public, max-age=86400"})

# ----- 用户组 / 软件组 -----
def _group_rules(conn, subject_type, subject_id):
    rules = {"app": [], "category": [], "platform": [], "software_group": []}
    for r in conn.execute(
            "SELECT kind,value FROM visibility_rules WHERE subject_type=? AND subject_id=?",
            (subject_type, subject_id)):
        if r[0] in rules:
            rules[r[0]].append(r[1])
    return rules

def _set_group_rules(conn, subject_type, subject_id, body):
    conn.execute("DELETE FROM visibility_rules WHERE subject_type=? AND subject_id=?",
                 (subject_type, subject_id))
    for kind, key in (("app", "hidden_apps"), ("category", "hidden_categories"),
                      ("platform", "hidden_platforms"),
                      ("software_group", "hidden_software_groups")):
        for value in body.get(key) or []:
            value = str(value).strip()
            if value:
                conn.execute(
                    "INSERT OR IGNORE INTO visibility_rules(user_id,kind,value,"
                    "subject_type,subject_id) VALUES(?,?,?,?,?)",
                    (subject_id if subject_type == "user" else 0, kind, value,
                     subject_type, subject_id))

@app.get("/api/admin/user-groups")
def admin_user_groups(request: Request):
    require_admin(request)
    with closing(db()) as conn:
        out = []
        for g in conn.execute("SELECT * FROM user_groups ORDER BY id"):
            g = dict(g)
            g["member_ids"] = [r[0] for r in conn.execute(
                "SELECT user_id FROM user_group_members WHERE group_id=?", (g["id"],))]
            g["hidden"] = _group_rules(conn, "group", g["id"])
            out.append(g)
        users = [{"id": r[0], "username": r[1]} for r in conn.execute(
            "SELECT id,username FROM users ORDER BY id")]
    return {"groups": out, "users": users}

@app.post("/api/admin/user-groups")
async def admin_create_user_group(request: Request):
    actor = require_admin(request); body = await request.json()
    name = str(body.get("name", "")).strip()
    if not name:
        raise HTTPException(status_code=400, detail="组名不能为空")
    with closing(db()) as conn:
        try:
            cur = conn.execute("INSERT INTO user_groups(name,remark,created_at) VALUES(?,?,?)",
                               (name, str(body.get("remark", ""))[:200], time.time()))
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="组名已存在")
        gid = cur.lastrowid
        for uid in body.get("member_ids") or []:
            conn.execute("INSERT OR IGNORE INTO user_group_members VALUES(?,?)", (gid, int(uid)))
        _set_group_rules(conn, "group", gid, body)
        audit(conn, actor, "admin_group", None, f"新建用户组 {name}",
              client_ip(request), request.headers.get("user-agent", ""))
        conn.commit()
    return {"ok": True, "id": gid}

@app.put("/api/admin/user-groups/{group_id}")
async def admin_update_user_group(group_id: int, request: Request):
    actor = require_admin(request); body = await request.json()
    with closing(db()) as conn:
        row = conn.execute("SELECT * FROM user_groups WHERE id=?", (group_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="用户组不存在")
        name = str(body.get("name", row["name"])).strip() or row["name"]
        try:
            conn.execute("UPDATE user_groups SET name=?, remark=? WHERE id=?",
                         (name, str(body.get("remark", row["remark"] or ""))[:200], group_id))
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="组名已存在")
        if "member_ids" in body:
            conn.execute("DELETE FROM user_group_members WHERE group_id=?", (group_id,))
            for uid in body.get("member_ids") or []:
                conn.execute("INSERT OR IGNORE INTO user_group_members VALUES(?,?)",
                             (group_id, int(uid)))
        if any(k in body for k in ("hidden_apps", "hidden_categories",
                                   "hidden_platforms", "hidden_software_groups")):
            _set_group_rules(conn, "group", group_id, body)
        audit(conn, actor, "admin_group", None, f"修改用户组 {name}",
              client_ip(request), request.headers.get("user-agent", ""))
        conn.commit()
    return {"ok": True}

@app.delete("/api/admin/user-groups/{group_id}")
def admin_delete_user_group(group_id: int, request: Request):
    actor = require_admin(request)
    with closing(db()) as conn:
        conn.execute("DELETE FROM user_group_members WHERE group_id=?", (group_id,))
        conn.execute("DELETE FROM visibility_rules WHERE subject_type='group' AND subject_id=?",
                     (group_id,))
        conn.execute("DELETE FROM user_groups WHERE id=?", (group_id,))
        audit(conn, actor, "admin_group", None, f"删除用户组 {group_id}",
              client_ip(request), request.headers.get("user-agent", ""))
        conn.commit()
    return {"ok": True}

@app.get("/api/admin/software-groups")
def admin_software_groups(request: Request):
    require_admin(request)
    with closing(db()) as conn:
        out = []
        for g in conn.execute("SELECT * FROM software_groups ORDER BY id"):
            g = dict(g)
            g["app_keys"] = [r[0] for r in conn.execute(
                "SELECT app_key FROM software_group_apps WHERE group_id=?", (g["id"],))]
            out.append(g)
        apps = [{"app_key": r[0], "app_name": r[1]} for r in conn.execute(
            "SELECT app_key, MIN(app_name) FROM files GROUP BY app_key ORDER BY app_name")]
    return {"groups": out, "apps": apps}

@app.post("/api/admin/software-groups")
async def admin_create_software_group(request: Request):
    actor = require_admin(request); body = await request.json()
    name = str(body.get("name", "")).strip()
    if not name:
        raise HTTPException(status_code=400, detail="组名不能为空")
    with closing(db()) as conn:
        try:
            cur = conn.execute("INSERT INTO software_groups(name,remark,created_at) VALUES(?,?,?)",
                               (name, str(body.get("remark", ""))[:200], time.time()))
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="组名已存在")
        gid = cur.lastrowid
        _fill_software_group(conn, gid, body)
        audit(conn, actor, "admin_group", None, f"新建软件组 {name}",
              client_ip(request), request.headers.get("user-agent", ""))
        conn.commit()
    return {"ok": True, "id": gid}

def _fill_software_group(conn, gid, body):
    keys = set(str(k) for k in (body.get("app_keys") or []))
    cat = str(body.get("category") or "").strip()
    if cat:  # 按类别一键整类加入（当前库内该类别软件）
        rows = conn.execute("SELECT app_key, app_name, publisher, category, name FROM files").fetchall()
        manual = {r[0]: r[1] for r in conn.execute(
            "SELECT app_key, category FROM app_categories WHERE manual=1")}
        by_app = {}
        for r in rows:
            by_app.setdefault(r[0], []).append(r)
        for k, rs in by_app.items():
            c = manual.get(k) or classify_app(rs[0][1], rs[0][2] or "",
                                              [x[3] for x in rs], [x[4] for x in rs])
            if c == cat:
                keys.add(k)
    for k in keys:
        conn.execute("INSERT OR IGNORE INTO software_group_apps VALUES(?,?)", (gid, k))

@app.put("/api/admin/software-groups/{group_id}")
async def admin_update_software_group(group_id: int, request: Request):
    actor = require_admin(request); body = await request.json()
    with closing(db()) as conn:
        row = conn.execute("SELECT * FROM software_groups WHERE id=?", (group_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="软件组不存在")
        name = str(body.get("name", row["name"])).strip() or row["name"]
        try:
            conn.execute("UPDATE software_groups SET name=?, remark=? WHERE id=?",
                         (name, str(body.get("remark", row["remark"] or ""))[:200], group_id))
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="组名已存在")
        if "app_keys" in body or body.get("category"):
            if "app_keys" in body and not body.get("append"):
                conn.execute("DELETE FROM software_group_apps WHERE group_id=?", (group_id,))
            _fill_software_group(conn, group_id, body)
        audit(conn, actor, "admin_group", None, f"修改软件组 {name}",
              client_ip(request), request.headers.get("user-agent", ""))
        conn.commit()
    return {"ok": True}

@app.delete("/api/admin/software-groups/{group_id}")
def admin_delete_software_group(group_id: int, request: Request):
    actor = require_admin(request)
    with closing(db()) as conn:
        conn.execute("DELETE FROM software_group_apps WHERE group_id=?", (group_id,))
        conn.execute("DELETE FROM visibility_rules WHERE kind='software_group' AND value=?",
                     (str(group_id),))
        conn.execute("DELETE FROM software_groups WHERE id=?", (group_id,))
        audit(conn, actor, "admin_group", None, f"删除软件组 {group_id}",
              client_ip(request), request.headers.get("user-agent", ""))
        conn.commit()
    return {"ok": True}

@app.get("/api/admin/users/{user_id}/effective-visibility")
def admin_effective_visibility(user_id: int, request: Request):
    require_admin(request)
    with closing(db()) as conn:
        target = _admin_user_or_404(conn, user_id)
        rows = [dict(r) for r in conn.execute("SELECT * FROM files")]
        group_names = {str(r[0]): r[1] for r in conn.execute("SELECT id,name FROM software_groups")}
    rules = hidden_rules(target)
    apps = {}
    for r in rows:
        a = apps.setdefault(r["app_key"], {"app_key": r["app_key"],
                            "app_name": r["app_name"], "visible": True, "reasons": []})
        if not file_visible(r, rules):
            a["visible"] = False
            if r["app_key"] in rules["app"]:
                a["reasons"].append("对该用户/用户组隐藏此软件")
            if (r.get("category") or "") in rules["category"]:
                a["reasons"].append(f"隐藏分类目录 {r['category']}")
            if r["platform"] in rules["platform"]:
                a["reasons"].append(f"隐藏平台 {r['platform']}")
            hit = rules.get("app_groups", {}).get(r["app_key"], set()) & rules["software_group"]
            for gid in hit:
                a["reasons"].append(f"隐藏软件组 {group_names.get(gid, gid)}")
    out = sorted(apps.values(), key=lambda a: a["app_name"].lower())
    for a in out:
        a["reasons"] = sorted(set(a["reasons"]))
    return {"user": {"id": target["id"], "username": target["username"]},
            "apps": out,
            "visible_count": sum(1 for a in out if a["visible"]),
            "hidden_count": sum(1 for a in out if not a["visible"])}

# ----- 来源设置（仅管理员） -----
def parse_unc(unc: str) -> dict:
    parts = [p for p in re.split(r"[\\/]+", (unc or "").strip()) if p]
    if len(parts) < 2:
        raise HTTPException(status_code=400, detail="UNC 路径格式应为 \\\\主机\\共享名\\子路径")
    return {"smb_host": parts[0], "smb_share": parts[1],
            "smb_subpath": "/".join(parts[2:])}

@app.get("/api/admin/settings")
def admin_get_settings(request: Request):
    require_admin(request)
    env = effective_env()
    saved = get_settings()
    out = {}
    for key, env_key in SETTING_ENV_MAP.items():
        if key in SECRET_SETTINGS:
            out[key] = ""
            out[key + "_set"] = bool(saved.get(key) or env.get(env_key))
        else:
            out[key] = saved.get(key, env.get(env_key, ""))
    out["source_type"] = out.get("source_type") or "local"
    out["version_check_enabled"] = saved.get("version_check_enabled", "1")
    out["version_check_proxy"] = saved.get("version_check_proxy", "")
    out["version_check_interval_hours"] = saved.get("version_check_interval_hours", "24")
    out["session_idle_timeout_minutes"] = saved.get("session_idle_timeout_minutes", "0")
    # GitHub token 只写不回显：只告诉前端是否已设置
    out["github_token"] = ""
    out["github_token_set"] = bool(saved.get("github_token"))
    out["update_fallback_dir"] = saved.get("update_fallback_dir", "")
    return {"settings": out, "current_source": source.name}

@app.put("/api/admin/settings")
async def admin_put_settings(request: Request):
    actor = require_admin(request); body = await request.json()
    if body.get("unc"):
        body.update(parse_unc(str(body["unc"])))
    allowed = set(SETTING_ENV_MAP) | {"version_check_enabled",
               "version_check_proxy", "version_check_interval_hours",
               "session_idle_timeout_minutes", "github_token",
               "github_token_clear", "update_fallback_dir"}
    if "session_idle_timeout_minutes" in body:
        try:
            _idle = int(body["session_idle_timeout_minutes"])
        except (TypeError, ValueError):
            raise HTTPException(status_code=400,
                                detail="会话超时需为分钟数（0=关闭）")
        if not 0 <= _idle <= 10080:
            raise HTTPException(status_code=400,
                                detail="会话超时需在 0-10080 分钟之间（0=关闭）")
        body["session_idle_timeout_minutes"] = str(_idle)
    changed = []
    with closing(db()) as conn:
        for k, v in body.items():
            if k not in allowed:
                continue
            v = str(v).strip() if v is not None else ""
            if k in SECRET_SETTINGS and v == "":
                continue  # 密码留空=不改
            if k == "github_token" and v == "":
                continue  # token 留空=不改，清除走 github_token_clear
            if k == "github_token_clear":
                if v in ("1", "true", "yes"):
                    conn.execute("DELETE FROM settings WHERE key='github_token'")
                    changed.append("github_token_clear")
                continue
            conn.execute("INSERT INTO settings(key,value) VALUES(?,?)"
                         " ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, v))
            changed.append(k)
        audit(conn, actor, "admin_settings", None,
              "修改设置字段：" + ",".join(changed),  # 不记值，尤其不记密码
              client_ip(request), request.headers.get("user-agent", ""))
        conn.commit()
    try:
        reload_source()
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"设置已保存但来源无效：{e}")
    if body.get("rescan"):
        threading.Thread(target=do_scan, daemon=True).start()
    return {"ok": True, "changed": changed, "source": source.name}

@app.post("/api/admin/settings/test")
async def admin_test_settings(request: Request):
    require_admin(request); body = await request.json()
    if body.get("unc"):
        body.update(parse_unc(str(body["unc"])))
    env = effective_env()
    saved = get_settings()
    for k, env_key in SETTING_ENV_MAP.items():
        if k in body and str(body[k]).strip() != "":
            env[env_key] = str(body[k]).strip()
        elif k in SECRET_SETTINGS and saved.get(k):
            env[env_key] = saved[k]
    try:
        src = make_source(env)
        if hasattr(src, "test"):
            info = src.test()
        else:
            count = dirs = 0
            for e in src.list_files():
                count += 1
                if count >= 20000:
                    break
            info = {"files": count}
        return {"ok": True, "source": src.name, **info,
                "message": f"连接成功，根目录可读（文件 {info.get('files', 0)} 个"
                           + (f"，目录 {info['dirs']} 个" if "dirs" in info else "") + "）"}
    except Exception as e:
        return {"ok": False, "message": f"连接失败：{type(e).__name__}: {e}"}

# ----- 版本监测 / 刮削 -----
def _version_proxy():
    return get_settings().get("version_check_proxy", "")

def _github_token():
    return get_settings().get("github_token", "") or ""

def _binding_platform_mismatch(provider, platforms) -> bool:
    """1.6.8 bug18：已绑定源与库内平台完全对不上（Windows 绑
    Homebrew 等）。官网最新版显示/有更新计数/一键下载都以此为准，
    错绑时不显示别平台的官网版本冒充更新。"""
    if not provider:
        return False
    from .version_sources import provider_platform_mismatch
    return provider_platform_mismatch(provider, platforms)


def _friendly_version_error(e) -> str:
    """版本源错误转中文展示文案（不抛英文 HTTPError 原文）。"""
    from .version_sources import VersionSourceError
    if isinstance(e, VersionSourceError):
        return str(e)
    return f"查询失败：{e}"

def _refresh_version_source(app_key: str) -> dict:
    from .version_sources import fetch_latest
    with closing(db()) as conn:
        row = conn.execute("SELECT * FROM version_sources WHERE app_key=?",
                           (app_key,)).fetchone()
        if not row or not row["provider"]:
            return {"app_key": app_key, "status": "unbound"}
        vs = dict(row)
    try:
        info = fetch_latest(vs["provider"], vs["external_id"],
                            proxy=_version_proxy(),
                            github_token=_github_token())
        with closing(db()) as conn:
            conn.execute(
                "UPDATE version_sources SET latest_version=?, checked_at=?, status='ok',"
                " error='', description=CASE WHEN ?!='' THEN ? ELSE description END,"
                " homepage=CASE WHEN ?!='' THEN ? ELSE homepage END,"
                " repo_url=CASE WHEN ?!='' THEN ? ELSE repo_url END,"
                " license=CASE WHEN ?!='' THEN ? ELSE license END,"
                " icon_url=CASE WHEN ?!='' THEN ? ELSE icon_url END,"
                " url=CASE WHEN ?!='' THEN ? ELSE url END WHERE app_key=?",
                (info.get("latest_version", ""), time.time(),
                 info.get("description", ""), info.get("description", ""),
                 info.get("homepage", ""), info.get("homepage", ""),
                 info.get("repo_url", ""), info.get("repo_url", ""),
                 info.get("license", ""), info.get("license", ""),
                 info.get("icon_url", ""), info.get("icon_url", ""),
                 info.get("url", ""), info.get("url", ""), app_key))
            conn.commit()
        return {"app_key": app_key, "status": "ok",
                "latest_version": info.get("latest_version", "")}
    except Exception as e:
        msg = _friendly_version_error(e)
        with closing(db()) as conn:
            conn.execute("UPDATE version_sources SET checked_at=?, status='error', error=?"
                         " WHERE app_key=?",
                         (time.time(), msg[:300], app_key))
            conn.commit()
        return {"app_key": app_key, "status": "error", "error": msg,
                "rate_limited": bool(getattr(e, "rate_limited", False)),
                "reset_at": getattr(e, "reset_at", None)}

def version_check_loop():
    time.sleep(120)
    while True:
        try:
            s = get_settings()
            if s.get("version_check_enabled", "1") not in ("0", "false", ""):
                with closing(db()) as conn:
                    keys = [r[0] for r in conn.execute(
                        "SELECT app_key FROM version_sources WHERE provider!=''")]
                rate_stopped = False
                for k in keys:
                    r = _refresh_version_source(k)
                    if r.get("rate_limited"):
                        log("GitHub 限额已用完，定时版本刷新停批")
                        rate_stopped = True
                        break
                    time.sleep(0.3)  # 节流，避免一口气耗光限额
                hours0 = float(s.get("version_check_interval_hours") or 24)
                if not rate_stopped:
                    # 1.6.3 bug10：未绑定定期重试（限额恢复/新软件入库后
                    # 自动补绑），只查上个周期没查过的，后台任务不阻塞
                    _start_auto_match(
                        None, stale_before=time.time() - hours0 * 3600)
            hours = float(s.get("version_check_interval_hours") or 24)
        except Exception:
            hours = 24
            traceback.print_exc()
        time.sleep(max(1.0, hours) * 3600)

@app.get("/api/admin/version-sources")
def admin_version_sources(request: Request):
    require_admin(request)
    with closing(db()) as conn:
        apps = {}
        for r in conn.execute("SELECT app_key, app_name, publisher, version, identity, platform FROM files"):
            a = apps.setdefault(r[0], {"app_key": r[0], "app_name": r[1],
                                "publisher": r[2] or "", "library_latest_version": "",
                                "package": r[4] or "", "platforms": set()})
            a["platforms"].add(r[5])
            if r[3] and version_key(r[3]) > version_key(a["library_latest_version"]):
                a["library_latest_version"] = r[3]
        vs = {r["app_key"]: dict(r) for r in conn.execute("SELECT * FROM version_sources")}
    from .version_sources import preferred_providers
    out = []
    mismatch_count = 0
    for a in apps.values():
        v = vs.get(a["app_key"]) or {}
        a["platforms"] = sorted(a["platforms"])
        a["binding"] = {k: v.get(k, "") for k in
                        ("provider", "external_id", "url", "latest_version",
                         "checked_at", "status", "error")}
        # 1.6.8 bug18：已有平台错绑标记出来供一键/批量改绑
        mismatch = _binding_platform_mismatch(v.get("provider"),
                                              a["platforms"])
        a["binding"]["platform_mismatch"] = mismatch
        a["binding"]["suggested_providers"] = preferred_providers(
            a["platforms"])
        if mismatch:
            mismatch_count += 1
        try:
            a["candidates"] = json.loads(v.get("candidates") or "[]")
        except Exception:
            a["candidates"] = []
        out.append(a)
    out.sort(key=lambda a: a["app_name"].lower())
    s = get_settings()
    rate = None
    if s.get("version_check_enabled", "1") not in ("0", "false", ""):
        # 限额查询缓存 60 秒（/rate_limit 本身不耗限额，但别每次打开页面都等网络）
        cache = globals().setdefault("_rate_limit_cache", {})
        key = (bool(s.get("github_token")), _version_proxy())
        if cache.get("key") == key and time.time() - cache.get("at", 0) < 60:
            rate = cache.get("rate")
        else:
            try:
                from .version_sources import github_rate_limit
                rate = github_rate_limit(proxy=_version_proxy(),
                                         github_token=_github_token(), timeout=6)
            except Exception as e:
                rate = {"error": _friendly_version_error(e)}
            cache.update({"key": key, "at": time.time(), "rate": rate})
    return {"apps": out, "platform_mismatch_count": mismatch_count,
            "enabled": s.get("version_check_enabled", "1") not in ("0", "false", ""),
            "proxy": s.get("version_check_proxy", ""),
            "interval_hours": s.get("version_check_interval_hours", "24"),
            "github_token_set": bool(s.get("github_token")),
            "github_rate_limit": rate}

@app.put("/api/admin/version-sources")
async def admin_bind_version_source(request: Request):
    actor = require_admin(request); body = await request.json()
    app_key = str(body.get("app_key", "")).strip()
    provider = str(body.get("provider", "")).strip()
    external_id = str(body.get("external_id", "")).strip()
    # 手动填 GitHub 仓库地址兜底
    repo = str(body.get("repo_url", "")).strip()
    if repo and not provider:
        m = re.search(r"github\.com[/:]([^/]+/[^/#?]+)", repo)
        if m:
            provider, external_id = "github", m.group(1).removesuffix(".git")
    if not app_key or not provider or not external_id:
        raise HTTPException(status_code=400, detail="缺少 app_key/provider/external_id")
    with closing(db()) as conn:
        conn.execute(
            "INSERT INTO version_sources(app_key,provider,external_id,url,status,candidates)"
            " VALUES(?,?,?,?, 'bound','[]') ON CONFLICT(app_key) DO UPDATE SET"
            " provider=excluded.provider, external_id=excluded.external_id,"
            " url=excluded.url, status='bound', candidates='[]'",
            (app_key, provider, external_id, str(body.get("url", ""))))
        audit(conn, actor, "admin_version_source", None,
              f"{app_key} 绑定 {provider}:{external_id}",
              client_ip(request), request.headers.get("user-agent", ""))
        conn.commit()
    threading.Thread(target=_refresh_version_source, args=(app_key,),
                     daemon=True).start()
    return {"ok": True, "status": "bound", "refresh": "started"}

@app.delete("/api/admin/version-sources")
def admin_unbind_version_source(request: Request, app_key: str):
    actor = require_admin(request)
    with closing(db()) as conn:
        conn.execute("DELETE FROM version_sources WHERE app_key=?", (app_key,))
        audit(conn, actor, "admin_version_source", None, f"{app_key} 解绑版本源",
              client_ip(request), request.headers.get("user-agent", ""))
        conn.commit()
    return {"ok": True}

@app.post("/api/admin/version-sources/refresh")
async def admin_refresh_version_sources(request: Request):
    require_admin(request); body = await request.json()
    if body.get("app_key"):
        return {"ok": True, "results": [_refresh_version_source(str(body["app_key"]))]}
    def run():
        with closing(db()) as conn:
            keys = [r[0] for r in conn.execute(
                "SELECT app_key FROM version_sources WHERE provider!=''")]
        for k in keys:
            r = _refresh_version_source(k)
            if r.get("rate_limited"):
                log("GitHub 限额已用完，刷新全部停批")
                break
            time.sleep(0.3)
    threading.Thread(target=run, daemon=True).start()
    return {"ok": True, "status": "started"}

# ----- 1.6.3：自动匹配后台任务（进度/取消/汇总/限额预检/定期重试） -----
auto_match_state = {"running": False, "total": 0, "done": 0, "current": "",
                    "bound": 0, "pending": 0, "not_found": 0, "failed": 0,
                    "rate_limited": False, "error": "", "warning": "",
                    "cancelled": False, "started_at": None,
                    "finished_at": None, "results": []}
_auto_match_lock = threading.Lock()
_auto_match_cancel = threading.Event()
AUTO_MATCH_THRESHOLD = 0.85  # 1.6.3：名称精确命中（含 winget 厂商.软件名）可自动绑


def _auto_match_todo(only="", stale_before=None, fix_mismatch=False):
    with closing(db()) as conn:
        rows = conn.execute(
            "SELECT app_key, app_name, publisher, identity, platform"
            " FROM files"
            + (" WHERE app_key=?" if only else ""),
            (only,) if only else ()).fetchall()
        bound = {r[0]: r[1] for r in conn.execute(
            "SELECT app_key, provider FROM version_sources"
            " WHERE provider!=''")}
        checked = {r[0]: (r[1] or 0) for r in conn.execute(
            "SELECT app_key, checked_at FROM version_sources"
            " WHERE provider=''")}
    apps = {}
    for k, n, pub, ident, plat in rows:
        a = apps.setdefault(k, {"name": n, "publisher": pub or "",
                                "identity": ident or "", "platforms": set()})
        if not a["publisher"] and pub:
            a["publisher"] = pub
        if not a["identity"] and ident:
            a["identity"] = ident
        if plat:
            a["platforms"].add(plat)
    todo = []
    for k, a in apps.items():
        item = (k, a["name"], a["publisher"], a["identity"],
                sorted(a["platforms"]))
        if fix_mismatch:
            # 1.6.8 bug18：只处理已绑定的平台错绑（指定单个时无条件重查）
            if only or _binding_platform_mismatch(bound.get(k),
                                                  a["platforms"]):
                todo.append(item)
        elif only:
            todo.append(item)
        elif k in bound:
            continue
        elif stale_before is not None and checked.get(k, 0) > stale_before:
            continue  # 定期重试只查没查过/查过很久的，不反复耗限额
        else:
            todo.append(item)
    return todo


def _run_auto_match(actor, ip, ua, only="", stale_before=None,
                    fix_mismatch=False):
    from .version_sources import github_rate_limit, search_candidates
    try:
        todo = _auto_match_todo(only, stale_before, fix_mismatch)
        auto_match_state.update({"total": len(todo), "done": 0})
        if todo:
            # 限额预检：耗尽就别白跑，告诉用户几点恢复
            try:
                rl = github_rate_limit(proxy=_version_proxy(),
                                       github_token=_github_token(),
                                       timeout=6)
                remaining = rl.get("remaining")
                if remaining is not None and remaining <= 0:
                    auto_match_state.update({
                        "rate_limited": True,
                        "error": "GitHub API 限额已用完，"
                                 f"{rl.get('reset_text') or ''} 恢复后再自动"
                                 "匹配（或在版本监测配置 token 提升限额）"})
                    return
                if remaining is not None and remaining < len(todo):
                    auto_match_state["warning"] = (
                        f"GitHub 限额剩余 {remaining} 次，可能不够查完"
                        f" {len(todo)} 个软件，耗尽会停批，"
                        f"{rl.get('reset_text') or ''} 恢复")
            except Exception:
                pass  # 预检失败不阻塞，逐个查时再报错
        for idx, (app_key, name, publisher, identity,
                  platforms) in enumerate(todo):
            if _auto_match_cancel.is_set():
                auto_match_state["cancelled"] = True
                break
            auto_match_state["current"] = name or app_key
            if idx:
                # 节流分批；取消时立刻醒
                if _auto_match_cancel.wait(0.35):
                    auto_match_state["cancelled"] = True
                    break
            try:
                cands = search_candidates(name, publisher or "",
                                          identity or "",
                                          platforms=platforms,
                                          proxy=_version_proxy(),
                                          github_token=_github_token())
            except Exception as e:
                auto_match_state["failed"] += 1
                auto_match_state["results"].append(
                    {"app_key": app_key, "status": "error",
                     "error": _friendly_version_error(e)})
                auto_match_state["done"] += 1
                if getattr(e, "rate_limited", False):
                    auto_match_state.update({
                        "rate_limited": True,
                        "error": _friendly_version_error(e)})
                    break  # 限额耗尽停批，已完成的保留
                continue
            # 1.6.8 bug18：错平台候选永不自动绑（降权后也兜底排除）
            eligible = [c for c in cands
                        if not c.get("platform_mismatch")]
            best = eligible[0] if eligible else None
            if best and best.get("confidence", 0) >= AUTO_MATCH_THRESHOLD:
                with closing(db()) as conn:
                    conn.execute(
                        "INSERT INTO version_sources(app_key,provider,"
                        "external_id,url,description,homepage,repo_url,"
                        "license,icon_url,status,candidates)"
                        " VALUES(?,?,?,?,?,?,?,?,?,'bound','[]')"
                        " ON CONFLICT(app_key) DO UPDATE SET"
                        " provider=excluded.provider,"
                        " external_id=excluded.external_id,"
                        " url=excluded.url,"
                        " description=excluded.description,"
                        " homepage=excluded.homepage,"
                        " repo_url=excluded.repo_url,"
                        " license=excluded.license,"
                        " icon_url=excluded.icon_url, status='bound',"
                        " candidates='[]'",
                        (app_key, best["provider"], best["external_id"],
                         best.get("url", ""), best.get("description", ""),
                         best.get("homepage", ""), best.get("repo_url", ""),
                         best.get("license", ""), best.get("icon_url", "")))
                    conn.commit()
                rr = _refresh_version_source(app_key)
                auto_match_state["bound"] += 1
                auto_match_state["results"].append(
                    {"app_key": app_key, "status": "bound",
                     "provider": best["provider"],
                     "external_id": best["external_id"]})
                auto_match_state["done"] += 1
                if rr.get("rate_limited"):
                    auto_match_state.update({
                        "rate_limited": True,
                        "error": rr.get("error", "")})
                    break
            elif cands:
                with closing(db()) as conn:
                    if fix_mismatch:
                        # 没找到对平台高置信源：先解掉错绑，候选待确认，
                        # 不再拿别平台官网版本冒充更新
                        conn.execute(
                            "UPDATE version_sources SET provider='',"
                            " external_id='', latest_version='', error='',"
                            " status='pending', candidates=?, checked_at=?"
                            " WHERE app_key=?",
                            (json.dumps(cands[:5], ensure_ascii=False),
                             time.time(), app_key))
                    else:
                        conn.execute(
                            "INSERT INTO version_sources(app_key,status,"
                            "candidates,checked_at) VALUES(?,'pending',?,?)"
                            " ON CONFLICT(app_key) DO UPDATE SET"
                            " status='pending', candidates=excluded.candidates,"
                            " checked_at=excluded.checked_at",
                            (app_key,
                             json.dumps(cands[:5], ensure_ascii=False),
                             time.time()))
                    conn.commit()
                auto_match_state["pending"] += 1
                auto_match_state["results"].append(
                    {"app_key": app_key, "status": "pending",
                     "candidates": cands[:5]})
                auto_match_state["done"] += 1
            else:
                with closing(db()) as conn:
                    if fix_mismatch:
                        conn.execute(
                            "UPDATE version_sources SET provider='',"
                            " external_id='', latest_version='', error='',"
                            " status='not_found', candidates='[]',"
                            " checked_at=? WHERE app_key=?",
                            (time.time(), app_key))
                    else:
                        conn.execute(
                            "INSERT INTO version_sources(app_key,status,"
                            "candidates,checked_at)"
                            " VALUES(?,'not_found','[]',?)"
                            " ON CONFLICT(app_key) DO UPDATE SET"
                            " status='not_found', candidates='[]',"
                            " checked_at=excluded.checked_at",
                            (app_key, time.time()))
                    conn.commit()
                auto_match_state["not_found"] += 1
                auto_match_state["results"].append(
                    {"app_key": app_key, "status": "not_found"})
                auto_match_state["done"] += 1
        st = auto_match_state
        with closing(db()) as conn:
            audit(conn, actor, "admin_version_source", None,
                  ("平台错绑修复" if fix_mismatch else "自动匹配")
                  + f" {st['done']}/{st['total']} 个软件：新绑"
                  f" {st['bound']}，待确认 {st['pending']}，未找到"
                  f" {st['not_found']}，失败 {st['failed']}"
                  + ("（已取消）" if st["cancelled"] else "")
                  + ("（GitHub 限额停批）" if st["rate_limited"] else ""),
                  ip, ua)
            conn.commit()
    except Exception as e:
        auto_match_state["error"] = _friendly_version_error(e)
        traceback.print_exc()
    finally:
        auto_match_state.update({"running": False, "current": "",
                                 "finished_at": time.time()})
        _auto_match_lock.release()


def _start_auto_match(actor, ip="", ua="", only="", stale_before=None,
                      fix_mismatch=False):
    if not _auto_match_lock.acquire(blocking=False):
        return False
    _auto_match_cancel.clear()
    auto_match_state.update({
        "running": True, "total": 0, "done": 0, "current": "",
        "bound": 0, "pending": 0, "not_found": 0, "failed": 0,
        "rate_limited": False, "error": "", "warning": "",
        "cancelled": False, "started_at": time.time(),
        "finished_at": None, "results": [],
        "mode": "fix_mismatch" if fix_mismatch else "auto_match"})
    threading.Thread(target=_run_auto_match,
                     args=(actor, ip, ua, only, stale_before, fix_mismatch),
                     daemon=True).start()
    return True


@app.post("/api/admin/version-sources/auto-match")
async def admin_auto_match(request: Request):
    actor = require_admin(request); body = await request.json()
    only = str(body.get("app_key", "")).strip()
    started = _start_auto_match(actor, client_ip(request),
                                request.headers.get("user-agent", ""),
                                only=only)
    return {"ok": True,
            "status": "started" if started else "already_running",
            "state": dict(auto_match_state)}


@app.get("/api/admin/version-sources/auto-match/status")
def admin_auto_match_status(request: Request):
    require_admin(request)
    return dict(auto_match_state)


@app.post("/api/admin/version-sources/auto-match/cancel")
def admin_auto_match_cancel(request: Request):
    require_admin(request)
    _auto_match_cancel.set()
    return {"ok": True, "state": dict(auto_match_state)}


@app.post("/api/admin/version-sources/fix-platform-mismatch")
async def admin_fix_platform_mismatch(request: Request):
    """1.6.8 bug18：一键/批量修复平台错绑（后台任务，进度走
    auto-match/status）。不传 app_key 修全部错绑，传则只修该软件。
    找到对平台高置信源自动改绑；找不到先解错绑转待确认/未找到。"""
    actor = require_admin(request); body = await request.json()
    only = str(body.get("app_key", "")).strip()
    started = _start_auto_match(actor, client_ip(request),
                                request.headers.get("user-agent", ""),
                                only=only, fix_mismatch=True)
    return {"ok": True,
            "status": "started" if started else "already_running",
            "state": dict(auto_match_state)}


# ----- 手动编辑 / 重新识别 / 刮削 / 合并拆分 -----
@app.put("/api/admin/apps/meta")
async def admin_put_app_meta(request: Request):
    actor = require_admin(request); body = await request.json()
    app_key = str(body.get("app_key", "")).strip()
    if not app_key:
        raise HTTPException(status_code=400, detail="缺少 app_key")
    fields = ("display_name", "publisher", "description", "homepage",
              "repo_url", "license", "open_source", "silent_cmd")
    with closing(db()) as conn:
        if not conn.execute("SELECT 1 FROM files WHERE app_key=? LIMIT 1",
                            (app_key,)).fetchone():
            raise HTTPException(status_code=404, detail="软件不存在")
        old = conn.execute("SELECT * FROM app_meta WHERE app_key=?", (app_key,)).fetchone()
        vals = {f: str(body.get(f, (old[f] if old and f in old.keys() else "")) or "")[:2000]
                for f in fields}
        locked = body.get("locked_fields")
        if locked is None:
            locked = [f for f in fields if vals[f]]
        icon_file = old["icon_file"] if old else ""
        if body.get("icon_url"):
            icon_file = _download_icon(str(body["icon_url"]), app_key) or icon_file
        if body.get("icon_base64"):
            try:
                raw = base64.b64decode(str(body["icon_base64"]).split(",")[-1])
                from .parsers import to_png
                png = to_png(raw) or raw
                icon_file = "meta-" + hashlib.sha1(app_key.encode()).hexdigest() + ".png"
                (ICON_DIR / icon_file).write_bytes(png)
            except Exception as e:
                raise HTTPException(status_code=400, detail=f"图标处理失败：{e}")
        conn.execute(
            "INSERT INTO app_meta(app_key,display_name,publisher,description,homepage,"
            "repo_url,license,open_source,icon_file,locked_fields,updated_at,updated_by,"
            "silent_cmd)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(app_key) DO UPDATE SET"
            " display_name=excluded.display_name, publisher=excluded.publisher,"
            " description=excluded.description, homepage=excluded.homepage,"
            " repo_url=excluded.repo_url, license=excluded.license,"
            " open_source=excluded.open_source, icon_file=excluded.icon_file,"
            " locked_fields=excluded.locked_fields, updated_at=excluded.updated_at,"
            " updated_by=excluded.updated_by, silent_cmd=excluded.silent_cmd",
            (app_key, vals["display_name"], vals["publisher"], vals["description"],
             vals["homepage"], vals["repo_url"], vals["license"], vals["open_source"],
             icon_file, json.dumps(locked), time.time(), actor["username"],
             vals["silent_cmd"]))
        audit(conn, actor, "admin_edit_app", None, f"编辑 {app_key} 信息",
              client_ip(request), request.headers.get("user-agent", ""))
        conn.commit()
    return {"ok": True}

def _download_icon(url: str, app_key: str) -> str:
    if not url.startswith(("http://", "https://")):
        return ""
    try:
        from urllib.request import Request as UReq, urlopen
        handlers = []
        proxy = _version_proxy()
        if proxy:
            from urllib.request import ProxyHandler, build_opener
            opener = build_opener(ProxyHandler({"http": proxy, "https": proxy}))
            resp = opener.open(UReq(url, headers={"User-Agent": "SoftVault"}), timeout=15)
        else:
            resp = urlopen(UReq(url, headers={"User-Agent": "SoftVault"}), timeout=15)
        raw = resp.read(2 * 1024 * 1024)
        from .parsers import to_png
        png = to_png(raw)
        if not png:
            return ""
        icon_file = "meta-" + hashlib.sha1(app_key.encode()).hexdigest() + ".png"
        (ICON_DIR / icon_file).write_bytes(png)
        return icon_file
    except Exception:
        return ""

@app.delete("/api/admin/apps/meta")
def admin_delete_app_meta(request: Request, app_key: str):
    actor = require_admin(request)
    with closing(db()) as conn:
        conn.execute("DELETE FROM app_meta WHERE app_key=?", (app_key,))
        audit(conn, actor, "admin_edit_app", None, f"{app_key} 恢复自动信息",
              client_ip(request), request.headers.get("user-agent", ""))
        conn.commit()
    return {"ok": True}

@app.post("/api/admin/apps/reidentify")
async def admin_reidentify(request: Request):
    actor = require_admin(request); body = await request.json()
    app_key = str(body.get("app_key", "")).strip()
    from types import SimpleNamespace
    with closing(db()) as conn:
        rows = _app_rows(conn, app_key)
        if not rows:
            raise HTTPException(status_code=404, detail="软件不存在")
        done = failed = 0
        for r in rows:
            e = SimpleNamespace(rel_path=r["rel_path"], size=r["size"] or 0,
                                mtime=r["mtime"] or 0)
            try:
                _process_entry(conn, e); done += 1
            except Exception as exc:
                failed += 1
                log(f"重新识别失败 {r['rel_path']}：{exc}")
        _auto_merge_unnamed(conn)
        audit(conn, actor, "admin_edit_app", None,
              f"重新识别 {app_key}：成功 {done} 失败 {failed}",
              client_ip(request), request.headers.get("user-agent", ""))
        conn.commit()
    return {"ok": True, "done": done, "failed": failed}

@app.post("/api/admin/apps/scrape/search")
async def admin_scrape_search(request: Request):
    require_admin(request); body = await request.json()
    from .version_sources import search_candidates
    app_key = str(body.get("app_key", "")).strip()
    name = str(body.get("q", "")).strip()
    publisher = package = ""
    platforms = []
    with closing(db()) as conn:
        row = conn.execute("SELECT app_name,publisher,identity FROM files WHERE app_key=?"
                           " LIMIT 1", (app_key,)).fetchone()
        platforms = [r[0] for r in conn.execute(
            "SELECT DISTINCT platform FROM files WHERE app_key=?",
            (app_key,))]
    if row:
        name = name or row[0]; publisher = row[1] or ""; package = row[2] or ""
    try:
        cands = search_candidates(name, publisher, package,
                                  platforms=platforms,
                                  proxy=_version_proxy(),
                                  github_token=_github_token(), include_web=True)
    except Exception as e:
        raise HTTPException(status_code=502,
                            detail=f"刮削搜索失败：{_friendly_version_error(e)}")
    return {"ok": True, "candidates": cands}

@app.post("/api/admin/apps/scrape/apply")
async def admin_scrape_apply(request: Request):
    actor = require_admin(request); body = await request.json()
    app_key = str(body.get("app_key", "")).strip()
    cand = body.get("candidate") or {}
    if not app_key or not cand.get("provider"):
        raise HTTPException(status_code=400, detail="缺少 app_key/候选")
    with closing(db()) as conn:
        old = conn.execute("SELECT * FROM app_meta WHERE app_key=?", (app_key,)).fetchone()
        locked = set(json.loads(old["locked_fields"] or "[]")) if old else set()
        def pick(field, value):
            if field in locked and old and old[field]:
                return old[field]
            return value or (old[field] if old else "")
        vals = {
            "display_name": pick("display_name", cand.get("title", "")),
            "publisher": pick("publisher", cand.get("publisher", "")),
            "description": pick("description", cand.get("description", "")),
            "homepage": pick("homepage", cand.get("homepage", "")),
            "repo_url": pick("repo_url", cand.get("repo_url", "")),
            "license": pick("license", cand.get("license", "")),
            "open_source": pick("open_source", "是" if cand.get("license") else ""),
        }
        icon_file = old["icon_file"] if old else ""
        # 1.6.3 bug11：安装包已提取到图标时刮削不覆盖（仓库头像不是软件
        # 图标），仅无图标时才用候选图标填充
        has_extracted_icon = bool(conn.execute(
            "SELECT 1 FROM files WHERE app_key=? AND icon_file!=''"
            " LIMIT 1", (app_key,)).fetchone())
        if cand.get("icon_url") and "icon" not in locked \
                and not has_extracted_icon and not icon_file:
            icon_file = _download_icon(cand["icon_url"], app_key) or icon_file
        conn.execute(
            "INSERT INTO app_meta(app_key,display_name,publisher,description,homepage,"
            "repo_url,license,open_source,icon_file,locked_fields,updated_at,updated_by)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(app_key) DO UPDATE SET"
            " display_name=excluded.display_name, publisher=excluded.publisher,"
            " description=excluded.description, homepage=excluded.homepage,"
            " repo_url=excluded.repo_url, license=excluded.license,"
            " open_source=excluded.open_source, icon_file=excluded.icon_file,"
            " updated_at=excluded.updated_at, updated_by=excluded.updated_by",
            (app_key, vals["display_name"], vals["publisher"], vals["description"],
             vals["homepage"], vals["repo_url"], vals["license"], vals["open_source"],
             icon_file, json.dumps(sorted(locked)), time.time(), actor["username"]))
        if cand["provider"] not in ("wikipedia", "bing"):
            # 结构化源才绑定版本源；Wikipedia/Bing 只填信息不绑定查版本
            conn.execute(
                "INSERT INTO version_sources(app_key,provider,external_id,url,description,"
                "homepage,repo_url,license,icon_url,status,candidates)"
                " VALUES(?,?,?,?,?,?,?,?,?,'bound','[]')"
                " ON CONFLICT(app_key) DO UPDATE SET provider=excluded.provider,"
                " external_id=excluded.external_id, url=excluded.url,"
                " description=excluded.description, homepage=excluded.homepage,"
                " repo_url=excluded.repo_url, license=excluded.license,"
                " icon_url=excluded.icon_url, status='bound', candidates='[]'",
                (app_key, cand["provider"], cand.get("external_id", ""), cand.get("url", ""),
                 cand.get("description", ""), cand.get("homepage", ""),
                 cand.get("repo_url", ""), cand.get("license", ""), cand.get("icon_url", "")))
        audit(conn, actor, "admin_scrape", None,
              f"{app_key} 刮削绑定 {cand['provider']}:{cand.get('external_id','')}",
              client_ip(request), request.headers.get("user-agent", ""))
        conn.commit()
    threading.Thread(target=_refresh_version_source, args=(app_key,),
                     daemon=True).start()
    return {"ok": True, "status": "bound", "refresh": "started"}

@app.post("/api/admin/apps/merge")
async def admin_merge_apps(request: Request):
    actor = require_admin(request); body = await request.json()
    from_key = str(body.get("from_key", "")).strip()
    to_key = str(body.get("to_key", "")).strip()
    if not from_key or not to_key or from_key == to_key:
        raise HTTPException(status_code=400, detail="需要不同的 from_key/to_key")
    with closing(db()) as conn:
        target = conn.execute("SELECT app_name FROM files WHERE app_key=? LIMIT 1",
                              (to_key,)).fetchone()
        rows = _app_rows(conn, from_key)
        if not target or not rows:
            raise HTTPException(status_code=404, detail="软件不存在")
        for r in rows:
            conn.execute(
                "INSERT INTO file_overrides(rel_path,app_key,app_name,updated_at,updated_by)"
                " VALUES(?,?,?,?,?) ON CONFLICT(rel_path) DO UPDATE SET"
                " app_key=excluded.app_key, app_name=excluded.app_name,"
                " updated_at=excluded.updated_at, updated_by=excluded.updated_by",
                (r["rel_path"], to_key, target[0], time.time(), actor["username"]))
            conn.execute("UPDATE files SET app_key=?, app_name=? WHERE rel_path=?",
                         (to_key, target[0], r["rel_path"]))
        audit(conn, actor, "admin_edit_app", None, f"合并 {from_key} → {to_key}",
              client_ip(request), request.headers.get("user-agent", ""))
        conn.commit()
    return {"ok": True, "moved": len(rows)}

@app.put("/api/admin/files/{file_id}")
async def admin_edit_file(file_id: int, request: Request):
    actor = require_admin(request); body = await request.json()
    row = get_file(file_id)
    new_name = str(body.get("app_name", "")).strip()
    to_key = str(body.get("to_key", "")).strip()
    if new_name and not to_key:
        to_key = group_key({"app_name": new_name, "platform": body.get("platform") or row["platform"],
                            "publisher": "", "identity": ""})
    with closing(db()) as conn:
        conn.execute(
            "INSERT INTO file_overrides(rel_path,app_key,app_name,platform,arch,version,"
            "publisher,package_type,updated_at,updated_by) VALUES(?,?,?,?,?,?,?,?,?,?)"
            " ON CONFLICT(rel_path) DO UPDATE SET app_key=excluded.app_key,"
            " app_name=excluded.app_name, platform=excluded.platform,"
            " arch=excluded.arch, version=excluded.version,"
            " publisher=excluded.publisher, package_type=excluded.package_type,"
            " updated_at=excluded.updated_at,"
            " updated_by=excluded.updated_by",
            (row["rel_path"], to_key, new_name,
             str(body.get("platform", "")).strip(), str(body.get("arch", "")).strip(),
             str(body.get("version", "")).strip(),
             str(body.get("publisher", "")).strip(),
             str(body.get("package_type", "")).strip()
             if str(body.get("package_type", "")).strip() in
             ("installer", "portable", "single") else "",
             time.time(), actor["username"]))
        sets, args = [], []
        for f in ("platform", "arch", "version", "publisher", "package_type"):
            if str(body.get(f, "")).strip():
                if f == "package_type" and str(body[f]).strip() not in (
                        "installer", "portable", "single"):
                    continue
                sets.append(f"{f}=?"); args.append(str(body[f]).strip())
        if to_key:
            sets.append("app_key=?"); args.append(to_key)
        if new_name:
            sets.append("app_name=?"); args.append(new_name)
        if sets:
            conn.execute(f"UPDATE files SET {','.join(sets)} WHERE id=?",
                         args + [file_id])
        audit(conn, actor, "admin_edit_app", None,
              f"编辑文件 {row['rel_path']}", client_ip(request),
              request.headers.get("user-agent", ""))
        conn.commit()
    return {"ok": True, "app_key": to_key or row["app_key"]}


@app.get("/api/admin/merge-suggestions")
def admin_merge_suggestions(request: Request):
    """疑似同一软件提示：不同卡片同厂商+图标感知哈希接近（有名字的
    不自动合并，管理员在详情里用“合并到其他软件”一键合并）。"""
    require_admin(request)
    with closing(db()) as conn:
        rows = [dict(r) for r in conn.execute(
            "SELECT app_key,app_name,publisher,icon_hash,COUNT(*) n FROM files"
            " WHERE publisher!='' AND icon_hash!=''"
            " GROUP BY app_key,app_name,publisher,icon_hash")]
    out = []
    for i, a in enumerate(rows):
        for b in rows[i + 1:]:
            if a["app_key"] == b["app_key"]:
                continue
            if normalize_key(a["publisher"]) != normalize_key(b["publisher"]):
                continue
            if phash_distance(a["icon_hash"], b["icon_hash"]) <= 6:
                out.append({"a": {k: a[k] for k in
                                  ("app_key", "app_name", "publisher", "n")},
                            "b": {k: b[k] for k in
                                  ("app_key", "app_name", "publisher", "n")},
                            "reason": "同厂商 + 图标相同"})
    return {"suggestions": out}



# ---------- 1.6.0：统计/清理/SHA256/静默命令/分享/一键更新下载 ----------

def _default_silent_cmd(rows) -> str:
    """按最新文件类型给默认静默安装命令（可手动编辑保存覆盖）。"""
    if not rows:
        return ""
    f = next((r for r in rows if r.get("is_latest")), rows[0])
    name = f.get("name") or "setup.exe"
    ext = (f.get("ext") or "").lower()
    if ext == ".msi":
        return f'msiexec /i "{name}" /qn /norestart'
    if ext == ".exe":
        return f'"{name}" /S'
    if ext == ".deb":
        return f'sudo dpkg -i "{name}"'
    if ext == ".rpm":
        return f'sudo rpm -i "{name}"'
    if ext == ".apk":
        return f'adb install -r "{name}"'
    if ext == ".pkg":
        return f'sudo installer -pkg "{name}" -target /'
    if ext == ".dmg":
        return f'hdiutil attach "{name}"'
    if ext == ".appimage":
        return f'chmod +x "{name}" && ./"{name}"'
    return ""


# SHA256 后台计算：逐个低速算，不阻塞扫描/页面；算完存 DB
hash_state = {"running": False, "done": 0, "total": 0, "current": ""}

def _hash_one(row) -> str:
    h = hashlib.sha256()
    size = row["size"] or 0
    for chunk in source.open_range(row["rel_path"], 0, size):
        h.update(chunk)
    return h.hexdigest()

def hash_loop():
    while True:
        try:
            with closing(db()) as conn:
                rows = [dict(r) for r in conn.execute(
                    "SELECT id, rel_path, size FROM files WHERE sha256=''"
                    " ORDER BY size ASC LIMIT 50")]
                total = conn.execute(
                    "SELECT COUNT(*) FROM files WHERE sha256=''").fetchone()[0]
            if not rows:
                hash_state.update({"running": False, "done": 0, "total": 0,
                                   "current": ""})
                time.sleep(120)
                continue
            hash_state.update({"running": True, "total": total, "done": 0})
            for row in rows:
                if scan_state["running"]:
                    break  # 扫描优先，哈希让路
                hash_state["current"] = row["rel_path"]
                try:
                    digest = _hash_one(row)
                    with closing(db()) as conn:
                        conn.execute(
                            "UPDATE files SET sha256=?, sha256_at=? WHERE id=?"
                            " AND size=?", (digest, time.time(), row["id"],
                                            row["size"]))
                        conn.commit()
                except Exception as e:
                    log(f"SHA256 计算失败 {row['rel_path']}：{e}")
                    with closing(db()) as conn:
                        conn.execute(
                            "UPDATE files SET sha256='error', sha256_at=?"
                            " WHERE id=?", (time.time(), row["id"]))
                        conn.commit()
                hash_state["done"] += 1
                time.sleep(0.2)  # 限速，不抢 SMB 带宽
        except Exception:
            traceback.print_exc()
            time.sleep(60)


@app.get("/api/admin/cleanup")
def admin_cleanup(request: Request):
    """重复/旧版本清理建议：只列建议，删除须管理员勾选+二级确认。"""
    require_admin(request)
    with closing(db()) as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM files")]
    by_app = {}
    for r in rows:
        by_app.setdefault(r["app_key"], []).append(r)
    suggestions = []
    reclaimable = 0
    for app_key, files in by_app.items():
        subgroups = {}
        for f in files:
            subgroups.setdefault((f["platform"], f["arch"], f["channel"]),
                                 []).append(f)
        old_files = []
        for sub in subgroups.values():
            if len(sub) < 2:
                continue
            best = max(version_key(f["version"], f["version_code"]) for f in sub)
            if best[0] == 0:
                continue
            for f in sub:
                if version_key(f["version"], f["version_code"]) < best:
                    old_files.append(f)
        if old_files:
            size = sum(f["size"] or 0 for f in old_files)
            reclaimable += size
            suggestions.append({
                "app_key": app_key,
                "app_name": _display_app_name(files[0]["app_name"],
                                              files[0]["publisher"] or ""),
                "total_files": len(files),
                "total_size": sum(f["size"] or 0 for f in files),
                "old_files": [{"id": f["id"], "name": f["name"],
                               "version": f["version"], "platform": f["platform"],
                               "arch": f["arch"], "size": f["size"] or 0,
                               "rel_path": f["rel_path"]}
                              for f in sorted(old_files,
                                              key=lambda x: version_key(x["version"]),
                                              reverse=True)],
                "reclaimable_size": size})
    suggestions.sort(key=lambda x: -x["reclaimable_size"])
    # 重复文件（同 SHA256）
    by_hash = {}
    for r in rows:
        if r.get("sha256") and r["sha256"] != "error":
            by_hash.setdefault(r["sha256"], []).append(r)
    duplicates = []
    for digest, files in by_hash.items():
        if len(files) < 2:
            continue
        duplicates.append({
            "sha256": digest, "size": files[0]["size"] or 0,
            "wasted_size": (files[0]["size"] or 0) * (len(files) - 1),
            "files": [{"id": f["id"], "name": f["name"],
                       "app_name": f["app_name"], "rel_path": f["rel_path"]}
                      for f in files]})
    duplicates.sort(key=lambda x: -x["wasted_size"])
    return {"suggestions": suggestions[:100],
            "reclaimable_size": reclaimable,
            "duplicates": duplicates[:100],
            "hash": dict(hash_state),
            "note": "仅为建议，不会自动删除；勾选后点批量删除，"
                    "经二级确认真删除原文件（不可恢复）。"}


@app.post("/api/admin/files/delete")
async def admin_delete_files(request: Request):
    """真删除安装包原文件（仅管理员）：须 confirm=true（前端二级确认后才带）。

    逐个删来源原文件，成功才清 DB 条目/覆盖/分享链接/无引用图标并审计；
    失败保留 DB 记录并回报原因。扫描进行中拒绝，避免与扫描竞态。
    """
    actor = require_admin(request)
    body = await request.json()
    if body.get("confirm") is not True:
        raise HTTPException(status_code=400,
                            detail="删除需二级确认（confirm=true）")
    ids = []
    for v in body.get("file_ids") or []:
        try:
            ids.append(int(v))
        except (TypeError, ValueError):
            continue
    ids = list(dict.fromkeys(ids))[:200]
    if not ids:
        raise HTTPException(status_code=400, detail="未选择要删除的文件")
    if scan_state["running"]:
        raise HTTPException(status_code=409,
                            detail="扫描进行中，请等扫描完成后再删除")
    deleted, failed = [], []
    for fid in ids:
        with closing(db()) as conn:
            row = conn.execute("SELECT * FROM files WHERE id=?",
                               (fid,)).fetchone()
        if not row:
            failed.append({"id": fid, "name": "", "error": "记录不存在"})
            continue
        row = dict(row)
        try:
            source.delete_file(row["rel_path"])
        except Exception as e:
            failed.append({"id": fid, "name": row["name"],
                           "rel_path": row["rel_path"],
                           "error": f"删除原文件失败：{e}"})
            continue
        with closing(db()) as conn:
            conn.execute("DELETE FROM files WHERE id=?", (fid,))
            conn.execute("DELETE FROM file_overrides WHERE rel_path=?",
                         (row["rel_path"],))
            conn.execute("DELETE FROM share_links WHERE file_id=?", (fid,))
            icon = row.get("icon_file") or ""
            if icon and not conn.execute(
                    "SELECT 1 FROM files WHERE icon_file=? LIMIT 1",
                    (icon,)).fetchone():
                (ICON_DIR / icon).unlink(missing_ok=True)
            audit(conn, actor, "admin_delete_file", None,
                  f"删除 {row['app_name']} · {row['name']}"
                  f"（{row['rel_path']}，{row['size'] or 0} 字节）",
                  client_ip(request), request.headers.get("user-agent", ""))
            conn.commit()
        deleted.append({"id": fid, "name": row["name"],
                        "rel_path": row["rel_path"], "size": row["size"] or 0})
    return {"ok": True, "deleted": deleted, "failed": failed,
            "freed_size": sum(d["size"] for d in deleted)}


# ----- 免登录分享链接（仅管理员生成，可撤销/限期/限次） -----
@app.post("/api/admin/share-links")
async def admin_create_share_link(request: Request):
    actor = require_admin(request); body = await request.json()
    file_id = int(body.get("file_id") or 0)
    row = get_file(file_id)
    hours = float(body.get("expires_hours") or 72)
    hours = max(1.0, min(hours, 24 * 365))
    max_dl = int(body.get("max_downloads") or 0)
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    expires = time.time() + hours * 3600
    with closing(db()) as conn:
        cur = conn.execute(
            "INSERT INTO share_links(token_hash,file_id,created_by,"
            "created_by_name,created_at,expires_at,max_downloads)"
            " VALUES(?,?,?,?,?,?,?)",
            (token_hash, file_id, actor["id"], actor["username"],
             time.time(), expires, max(0, max_dl)))
        link_id = cur.lastrowid
        audit(conn, actor, "admin_share_link", None,
              f"为 {row['app_name']} · {row['name']} 生成分享链接"
              f"（{hours:g} 小时，限 {max_dl or '不限'} 次）",
              client_ip(request), request.headers.get("user-agent", ""))
        conn.commit()
    return {"ok": True, "id": link_id, "token": token,
            "url": f"/share/{token}", "expires_at": expires,
            "max_downloads": max_dl,
            "file_name": row["name"], "app_name": row["app_name"]}


@app.get("/api/admin/share-links")
def admin_list_share_links(request: Request):
    require_admin(request)
    with closing(db()) as conn:
        rows = [dict(r) for r in conn.execute(
            "SELECT s.id,s.file_id,s.created_by_name,s.created_at,s.expires_at,"
            "s.max_downloads,s.download_count,s.revoked,s.last_download_at,"
            "s.last_ip,f.name AS file_name,f.app_name,f.rel_path"
            " FROM share_links s LEFT JOIN files f ON f.id=s.file_id"
            " ORDER BY s.id DESC LIMIT 200")]
    now = time.time()
    for r in rows:
        r["state"] = ("revoked" if r["revoked"] else
                      "expired" if r["expires_at"] and r["expires_at"] < now else
                      "exhausted" if r["max_downloads"]
                      and r["download_count"] >= r["max_downloads"] else "active")
    return {"links": rows}


@app.delete("/api/admin/share-links/{link_id}")
def admin_revoke_share_link(link_id: int, request: Request):
    actor = require_admin(request)
    with closing(db()) as conn:
        conn.execute("UPDATE share_links SET revoked=1 WHERE id=?", (link_id,))
        audit(conn, actor, "admin_share_link", None,
              f"撤销分享链接 #{link_id}", client_ip(request),
              request.headers.get("user-agent", ""))
        conn.commit()
    return {"ok": True}


@app.get("/share/{token}")
def share_download(token: str, request: Request):
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    with closing(db()) as conn:
        link = conn.execute("SELECT * FROM share_links WHERE token_hash=?",
                            (token_hash,)).fetchone()
        if not link or link["revoked"]:
            raise HTTPException(status_code=404, detail="分享链接不存在或已撤销")
        if link["expires_at"] and link["expires_at"] < time.time():
            raise HTTPException(status_code=410, detail="分享链接已过期")
        if link["max_downloads"] and \
                link["download_count"] >= link["max_downloads"]:
            raise HTTPException(status_code=410, detail="分享链接下载次数已用完")
        row = conn.execute("SELECT * FROM files WHERE id=?",
                           (link["file_id"],)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="文件已不存在")
        row = dict(row)
        # Range 续传不重复计数：只在起始请求计数
        range_header = request.headers.get("range", "")
        m = re.match(r"bytes=(\d*)-", range_header)
        start = int(m.group(1)) if m and m.group(1) else 0
        if start == 0:
            conn.execute(
                "UPDATE share_links SET download_count=download_count+1,"
                "last_download_at=?, last_ip=? WHERE id=?",
                (time.time(), client_ip(request), link["id"]))
            conn.execute(
                "INSERT INTO download_logs(ts,user_id,username,ip,file_id,"
                "rel_path,app_key,app_name) VALUES(?,?,?,?,?,?,?,?)",
                (time.time(), None, f"分享链接#{link['id']}",
                 client_ip(request), row["id"], row["rel_path"],
                 row["app_key"], row["app_name"]))
            audit(conn, None, "share_download", None,
                  f"{row['app_name']} · {row['name']}（分享链接#{link['id']}）",
                  client_ip(request), request.headers.get("user-agent", ""))
            conn.commit()
    size = row["size"] or 0
    end = size - 1
    status = 200
    m = re.match(r"bytes=(\d*)-(\d*)", range_header)
    if m and size:
        if m.group(2):
            end = min(int(m.group(2)), size - 1)
        if start > end:
            raise HTTPException(status_code=416, detail="Range 不合法")
        status = 206
    length = end - start + 1 if size else 0
    headers = {"Content-Disposition":
               f"attachment; filename*=UTF-8''{quote(row['name'])}",
               "Content-Length": str(length), "Accept-Ranges": "bytes"}
    if status == 206:
        headers["Content-Range"] = f"bytes {start}-{end}/{size}"
    return StreamingResponse(source.open_range(row["rel_path"], start, length),
                             status_code=status,
                             media_type="application/octet-stream",
                             headers=headers)


# ----- 一键更新下载 -----
def _friendly_download_error(e) -> str:
    """一键下载失败转人话（bug12：不再只显示“未找到（404）”）。"""
    msg = str(e)
    if getattr(e, "status", None) == 404 or "404" in msg:
        return ("官网/仓库未找到可下载的新版安装包（404）：可能绑错仓库"
                "（如 fork 没有 release 安装包）或该版本未提供安装包，"
                "请在详情核对绑定后重试")
    if "没有匹配平台的安装包资产" in msg:
        return ("绑定仓库的最新版没有匹配平台的安装包（可能只发源码或"
                "绑的是 fork），请核对绑定后重试")
    return msg


def _update_target(rows, provider, platform=""):
    """一键下载的目标行（bug17 多平台按子组分别下）：指定平台时只取
    库内该平台（Android/Android TV 互通）的最新版，没有返回 None；
    未指定时单平台源（Homebrew/winget/F-Droid）优先取库内该平台
    最新版，库内没有时取总体最新版，随后平台校验明确拒绝（bug16）。"""
    from .version_sources import provider_platforms
    if platform:
        compat = {platform} | ({"android", "android-tv"}
                               if platform in ("android", "android-tv")
                               else set())
        pool = [r for r in rows if r["platform"] in compat]
        if not pool:
            return None
        return max(pool, key=lambda r: version_key(r["version"],
                                                   r["version_code"]))
    plats = provider_platforms(provider)
    pool = [r for r in rows if r["platform"] in plats] if plats else []
    return max(pool or rows,
               key=lambda r: version_key(r["version"], r["version_code"]))


update_state = {"running": False, "app_key": "", "app_name": "",
                "platform": "", "status": "", "progress": 0, "total": 0,
                "error": "", "result": "", "started_at": None}
_update_lock = threading.Lock()

def _download_update(app_key: str, actor: dict, ip: str, ua: str,
                     platform: str = ""):
    from .version_sources import fetch_download_asset
    try:
        with closing(db()) as conn:
            vs = conn.execute("SELECT * FROM version_sources WHERE app_key=?",
                              (app_key,)).fetchone()
            rows = _app_rows(conn, app_key)
            if not vs or not vs["provider"]:
                raise ValueError("该软件未绑定版本源，先刮削/绑定再下载")
            if not rows:
                raise ValueError("软件不存在")
            vs = dict(vs)
        latest = _update_target(rows, vs["provider"], platform)
        if latest is None:
            raise ValueError(f"库内没有 {platform} 版安装包，"
                             "不能按该平台一键下载")
        asset = fetch_download_asset(
            vs["provider"], vs["external_id"],
            platform=latest["platform"], arch=latest["arch"] or "",
            proxy=_version_proxy(), github_token=_github_token(),
            existing_name=Path(latest["rel_path"]).name)
        filename = Path(asset["name"]).name
        if not filename or not is_installer_file(filename):
            raise ValueError(f"官网资产不是可收录的安装包：{filename}")
        # 放回该软件现有文件所在目录（同目录新版本并排）
        parent = latest["rel_path"].rsplit("/", 1)[0] \
            if "/" in latest["rel_path"] else ""
        rel_path = f"{parent}/{filename}" if parent else filename
        if any(r["rel_path"] == rel_path for r in rows):
            raise ValueError(f"库里已有同名文件 {filename}，可能已是最新")
        update_state.update({"status": f"下载 {filename}",
                             "total": asset.get("size") or 0, "progress": 0})
        from urllib.request import ProxyHandler, Request as UReq, build_opener, urlopen
        headers = {"User-Agent": "SoftVault"}
        if _github_token() and "api.github.com" in asset["url"]:
            headers["Authorization"] = f"Bearer {_github_token()}"
        proxy = _version_proxy()
        opener = build_opener(ProxyHandler({"http": proxy, "https": proxy})) \
            if proxy else None
        resp = (opener.open(UReq(asset["url"], headers=headers), timeout=60)
                if opener else urlopen(UReq(asset["url"], headers=headers),
                                       timeout=60))
        def chunks():
            while True:
                chunk = resp.read(1024 * 512)
                if not chunk:
                    break
                update_state["progress"] += len(chunk)
                yield chunk
        try:
            written = source.write_stream(rel_path, chunks())
            saved_to = rel_path
        except Exception as write_err:
            fallback = (get_settings().get("update_fallback_dir") or "").strip()
            if not fallback:
                raise PermissionError(
                    f"写入来源失败（SMB 账号可能只读）：{write_err}。"
                    "请给 SMB 账号写权限，或在后台来源设置填"
                    "「更新下载备选目录」（容器内可写路径）后重试")
            # 备选目录：重新下载一份落本地（上次流已消费）
            resp2 = (opener.open(UReq(asset["url"], headers=headers), timeout=60)
                     if opener else urlopen(UReq(asset["url"], headers=headers),
                                            timeout=60))
            update_state["progress"] = 0
            dest = Path(fallback) / filename
            dest.parent.mkdir(parents=True, exist_ok=True)
            written = 0
            with open(dest.with_name(filename + ".part"), "wb") as f:
                while True:
                    chunk = resp2.read(1024 * 512)
                    if not chunk:
                        break
                    f.write(chunk); written += len(chunk)
                    update_state["progress"] = written
            os.replace(dest.with_name(filename + ".part"), dest)
            saved_to = str(dest) + "（备选目录，未自动入库，"
            saved_to += "请手动移入共享后重新扫描）"
            update_state.update({"status": "done", "result": saved_to})
            with closing(db()) as conn:
                audit(conn, actor, "admin_update_download", None,
                      f"{latest['app_name']} 下载新版 {asset.get('version','')}"
                      f" 到备选目录 {dest}（{written} 字节）", ip, ua)
                conn.commit()
            return
        update_state.update({"status": "done",
                             "result": f"已保存到 {saved_to}（{written} 字节），"
                                       "正在扫描入库"})
        with closing(db()) as conn:
            audit(conn, actor, "admin_update_download", None,
                  f"{latest['app_name']} 一键下载新版 "
                  f"{asset.get('version','')} → {rel_path}（{written} 字节）",
                  ip, ua)
            conn.commit()
        threading.Thread(target=do_scan, daemon=True).start()
    except Exception as e:
        update_state.update({"status": "error",
                             "error": _friendly_download_error(e)[:500]})
        log(f"一键更新下载失败 {app_key}：{e}")
    finally:
        update_state["running"] = False
        _update_lock.release()


@app.post("/api/admin/apps/update-download/preview")
async def admin_update_download_preview(request: Request):
    """一键下载前预览将下载的文件（bug15：确认弹窗显示文件名/大小/版本）。"""
    require_admin(request); body = await request.json()
    app_key = str(body.get("app_key", "")).strip()
    if not app_key:
        raise HTTPException(status_code=400, detail="缺少 app_key")
    want_platform = str(body.get("platform", "")).strip().lower()
    from .version_sources import (asset_platform, fetch_download_asset,
                                  platform_mismatch_message)
    with closing(db()) as conn:
        vs = conn.execute("SELECT * FROM version_sources WHERE app_key=?",
                          (app_key,)).fetchone()
        rows = _app_rows(conn, app_key)
    if not vs or not vs["provider"]:
        raise HTTPException(status_code=400,
                            detail="该软件未绑定版本源，先刮削/绑定再下载")
    if not rows:
        raise HTTPException(status_code=404, detail="软件不存在")
    latest = _update_target(rows, vs["provider"], want_platform)
    if latest is None:
        return {"ok": True, "app_name": rows[0]["app_name"], "filename": "",
                "size": 0, "version": "", "provider": vs["provider"],
                "external_id": vs["external_id"], "platform": want_platform,
                "arch": "", "asset_platform": "", "platform_mismatch": True,
                "can_download": False,
                "warning": f"平台不匹配：库内没有 {want_platform} 版"
                           "安装包，不能按该平台一键下载",
                "current_version": "", "existing_name": ""}
    try:
        # bug16：单平台源预览放行以便展示将下载的文件 + 红色警告
        # （PixPin Homebrew 的 mac dmg）；bug17：多平台源先按库内
        # 平台过滤资产，过滤后无资产直接报不匹配，不再回退取任意
        # 平台资产展示（CamDeck 选 apk 再拦截的教训）。
        asset = fetch_download_asset(
            vs["provider"], vs["external_id"],
            platform=latest["platform"], arch=latest["arch"] or "",
            proxy=_version_proxy(), github_token=_github_token(),
            existing_name=Path(latest["rel_path"]).name,
            allow_platform_mismatch=True)
    except Exception as e:
        if "没有匹配平台" not in str(e):
            raise HTTPException(status_code=502,
                                detail=_friendly_download_error(e)[:500])
        return {"ok": True, "app_name": latest["app_name"], "filename": "",
                "size": 0, "version": "", "provider": vs["provider"],
                "external_id": vs["external_id"],
                "platform": latest["platform"],
                "arch": latest["arch"] or "", "asset_platform": "",
                "platform_mismatch": True, "can_download": False,
                "warning": "平台不匹配：" + _friendly_download_error(e),
                "current_version": latest["version"] or "",
                "existing_name": Path(latest["rel_path"]).name}
    filename = Path(asset["name"]).name
    warning = platform_mismatch_message(vs["provider"],
                                        latest["platform"], filename)
    return {"ok": True, "app_name": latest["app_name"],
            "filename": filename,
            "size": asset.get("size") or 0,
            "version": asset.get("version") or "",
            "provider": vs["provider"], "external_id": vs["external_id"],
            "platform": latest["platform"], "arch": latest["arch"] or "",
            "asset_platform": asset_platform(vs["provider"], filename),
            "platform_mismatch": bool(warning),
            "can_download": not warning,
            "warning": warning,
            "current_version": latest["version"] or "",
            "existing_name": Path(latest["rel_path"]).name}

@app.post("/api/admin/apps/update-download")
async def admin_update_download(request: Request):
    actor = require_admin(request); body = await request.json()
    app_key = str(body.get("app_key", "")).strip()
    if not app_key:
        raise HTTPException(status_code=400, detail="缺少 app_key")
    want_platform = str(body.get("platform", "")).strip().lower()
    # bug16：后端同步校验平台，绕过预览直接调 API 也拒绝
    from .version_sources import platform_mismatch_message
    with closing(db()) as conn:
        vs = conn.execute("SELECT * FROM version_sources WHERE app_key=?",
                          (app_key,)).fetchone()
        rows = _app_rows(conn, app_key)
    if not vs or not vs["provider"]:
        raise HTTPException(status_code=400,
                            detail="该软件未绑定版本源，先刮削/绑定再下载")
    if not rows:
        raise HTTPException(status_code=404, detail="软件不存在")
    target = _update_target(rows, vs["provider"], want_platform)
    if target is None:
        raise HTTPException(status_code=400,
                            detail=f"平台不匹配：库内没有 {want_platform} "
                                   "版安装包，不能按该平台一键下载")
    mismatch = platform_mismatch_message(vs["provider"],
                                         target["platform"])
    if mismatch:
        raise HTTPException(status_code=400, detail=mismatch)
    if not _update_lock.acquire(blocking=False):
        return {"ok": False, "status": "already_running",
                "message": "已有更新下载在进行"}
    with closing(db()) as conn:
        row = conn.execute("SELECT app_name FROM files WHERE app_key=? LIMIT 1",
                           (app_key,)).fetchone()
    update_state.update({"running": True, "app_key": app_key,
                         "platform": target["platform"],
                         "app_name": row[0] if row else app_key,
                         "status": "查询官网资产", "progress": 0, "total": 0,
                         "error": "", "result": "",
                         "started_at": time.time()})
    threading.Thread(target=_download_update,
                     args=(app_key, actor, client_ip(request),
                           request.headers.get("user-agent", ""),
                           want_platform),
                     daemon=True).start()
    return {"ok": True, "status": "started"}


@app.get("/api/admin/update-download/status")
def admin_update_download_status(request: Request):
    require_admin(request)
    return dict(update_state)


@app.post("/api/admin/update-download/clear")
def admin_update_download_clear(request: Request):
    """清除上次更新下载的失败/完成提示（bug12）。"""
    require_admin(request)
    if update_state.get("running"):
        raise HTTPException(status_code=409, detail="更新下载进行中，不能清除")
    update_state.update({"status": "", "error": "", "result": "",
                         "progress": 0, "total": 0})
    return {"ok": True, "state": dict(update_state)}


static_dir = Path(__file__).parent / "static"
app.mount("/", StaticFiles(directory=static_dir, html=True), name="static")
