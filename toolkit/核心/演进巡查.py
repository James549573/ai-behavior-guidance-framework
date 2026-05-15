#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""持续演进巡查程序（纯标准库、路径相对工作台、可整体搬迁）。

能力：
- 公开一手来源清单 + 本地需求/缺陷收件箱；
- 固定公开地址只读 GET 实际取证（无查询参数、无请求体、无Cookie、不发送本地信息）；
- 断网/失败降级读取最近成功快照并记录降级；
- 去重、版本与失效、冲突与反证、项目影响、验证、复核、批准后版本化回流、撤销回滚；
- 未经审批绝不自动改规则或改项目；单次无交互巡查；不注册任何定时任务。
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import posixpath
import re
import shutil
import sys
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import date, datetime, timedelta
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
EVID_LOG = ROOT / "records" / "巡查日志"
EVID_EVOL = ROOT / "records" / "演进"
RULES_PATH = DATA / "规则" / "规则集.json"
RULES_HISTORY = DATA / "规则" / "历史"
SOURCES_PATH = DATA / "公开来源" / "来源清单.json"
REAL_DIR = DATA / "巡查" / "真实"
SYN_DIR = DATA / "巡查" / "合成"
REAL_SNAP_DIR = DATA / "巡查" / "快照" / "真实"
SYN_SNAP_DIR = DATA / "巡查" / "合成" / "快照"
APPROVALS_PATH = DATA / "巡查" / "审批记录.json"
INBOX_PATH = DATA / "收件箱" / "收件箱.json"
SYN_SOURCES_PATH = DATA / "合成示例" / "合成来源清单.json"
SYN_INBOX_PATH = DATA / "合成示例" / "合成收件箱.json"
BASELINE_PATH = DATA / "基线依据.json"
PROJECTS_DIR = DATA / "项目"
HEALTH_PATH = REAL_DIR / "来源健康.json"


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def today_local() -> date:
    return datetime.now().astimezone().date()


def stamp() -> str:
    return datetime.now().astimezone().strftime("%Y%m%dT%H%M%S_%f")


def load_json(path: Path, default: Any = None) -> Any:
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_text(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def rel(path: Path) -> str:
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except Exception:
        return str(path)


def mode_paths(mode: str) -> dict[str, Path]:
    if mode == "real":
        return {
            "dir": REAL_DIR,
            "snap": REAL_SNAP_DIR,
            "evidence": REAL_DIR / "证据库.json",
            "proposals": REAL_DIR / "候选变更.json",
            "conflicts": REAL_DIR / "反证与冲突.json",
            "entries": REAL_DIR / "发现条目.json",
            "inbox": INBOX_PATH,
            "health": HEALTH_PATH,
        }
    if mode == "synthetic":
        return {
            "dir": SYN_DIR,
            "snap": SYN_SNAP_DIR,
            "evidence": SYN_DIR / "证据库.json",
            "proposals": SYN_DIR / "候选变更.json",
            "conflicts": SYN_DIR / "反证与冲突.json",
            "entries": SYN_DIR / "发现条目.json",
            "inbox": SYN_INBOX_PATH,
            "health": None,
        }
    raise ValueError(f"unknown mode: {mode}")


def init_storage() -> None:
    """初始化空存储与 v1.0.0 规则历史快照；幂等。"""
    for p in (REAL_DIR, SYN_DIR, REAL_SNAP_DIR, SYN_SNAP_DIR, EVID_LOG, EVID_EVOL, RULES_HISTORY):
        p.mkdir(parents=True, exist_ok=True)
    rules = load_json(RULES_PATH)
    if rules:
        ver = rules.get("rules_version", "v1.0.0")
        hist = RULES_HISTORY / f"规则集_{ver}.json"
        if not hist.exists():
            write_json(hist, rules)
    for mode in ("real", "synthetic"):
        mp = mode_paths(mode)
        if not mp["evidence"].exists():
            write_json(mp["evidence"], {"schema_version": "1.0", "mode": mode, "real": mode == "real", "items": []})
        if not mp["proposals"].exists():
            write_json(mp["proposals"], {"schema_version": "1.0", "mode": mode, "real": mode == "real", "items": []})
        if not mp["conflicts"].exists():
            write_json(mp["conflicts"], {"schema_version": "1.0", "mode": mode, "real": mode == "real", "entries": []})
        if not mp["entries"].exists():
            write_json(mp["entries"], {"schema_version": "1.0", "mode": mode, "real": mode == "real", "items": []})
    if not APPROVALS_PATH.exists():
        write_json(APPROVALS_PATH, {"schema_version": "1.0", "approvals": [], "rollbacks": []})
    if not HEALTH_PATH.exists():
        write_json(HEALTH_PATH, {"schema_version": "1.0", "sources": {}, "note": "记录最近一次网络成功时间与最近尝试状态；离线重播不冒充网络成功。"})


def project_config_hashes() -> dict[str, str]:
    out = {}
    for d in sorted(PROJECTS_DIR.iterdir()):
        p = d / "项目配置.json"
        if d.is_dir() and p.exists():
            out[d.name] = sha256_file(p)
    return out


def state_hashes() -> dict[str, Any]:
    return {"rules": sha256_file(RULES_PATH) if RULES_PATH.exists() else None, "projects": project_config_hashes()}


class PageTextExtractor(HTMLParser):
    SKIP_TAGS = {"script", "style", "noscript", "svg", "template"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.skip_depth = 0
        self.in_title = False
        self.title_parts: list[str] = []
        self.text_parts: list[str] = []
        self.meta_description = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        if tag in self.SKIP_TAGS:
            self.skip_depth += 1
        elif tag == "title":
            self.in_title = True
        elif tag == "meta":
            d = {k.lower(): (v or "") for k, v in attrs}
            if d.get("name", "").lower() == "description" and not self.meta_description:
                self.meta_description = d.get("content", "")

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in self.SKIP_TAGS and self.skip_depth > 0:
            self.skip_depth -= 1
        elif tag == "title":
            self.in_title = False

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_parts.append(data)
        if self.skip_depth == 0 and data.strip():
            self.text_parts.append(data.strip())


def normalize_space(text: str) -> str:
    text = text.replace("\u200b", "").replace("\ufeff", "")
    return re.sub(r"\s+", " ", text).strip()


def extract_page(raw_bytes: bytes, content_type: str = "") -> dict[str, Any]:
    # 中文/英文公开页面按 UTF-8 优先解码；失败时容错
    text_raw = raw_bytes.decode("utf-8", errors="replace")
    parser = PageTextExtractor()
    try:
        parser.feed(text_raw)
    except Exception:
        pass
    visible = normalize_space(" ".join(parser.text_parts))
    title = normalize_space(" ".join(parser.title_parts)) or (visible[:80] if visible else "")
    return {
        "title": title,
        "description": normalize_space(parser.meta_description)[:500],
        "visible_text": visible,
    }


def extract_signals(text: str, patterns: list[str]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for pat in patterns:
        try:
            m = re.search(pat, text, flags=re.IGNORECASE)
        except re.error:
            continue
        if m:
            matched = normalize_space(m.group(0))
            key = (pat, matched.lower())
            if key in seen:
                continue
            seen.add(key)
            ctx = normalize_space(text[max(0, m.start() - 90): min(len(text), m.end() + 140)])
            out.append({"pattern": pat, "match": matched, "context": ctx})
    return out


def _url_host_and_port_ok(parsed: urllib.parse.ParseResult, allowed_hosts: list[Any]) -> tuple[bool, str, str]:
    """20-1 退修：主机名大小写归一化；仅允许默认 HTTPS 443 端口；空白名单视为拒绝。"""
    host = (parsed.hostname or "").lower()
    try:
        port = parsed.port
    except ValueError:
        return False, "端口非法", host
    if port not in (None, 443):
        return False, f"不允许的非标端口 {port}", host
    allowed = {str(h).strip().lower() for h in (allowed_hosts or []) if str(h).strip()}
    if not allowed:
        return False, "许可主机列表为空（纵深防御：拒绝）", host
    if host not in allowed:
        return False, f"host {host} 不在允许列表", host
    return True, "host/端口许可", host


def _normalized_url_path(path: str) -> str | None:
    """20-1 退修：解码并规范化路径（消解 . / ..），拒绝反斜杠、空字节与控制字符。"""
    raw = urllib.parse.unquote(path or "")
    if not raw.startswith("/") or "\\" in raw or "\x00" in raw or any(ord(c) < 32 for c in raw):
        return None
    norm = posixpath.normpath(raw)
    if norm in (".", "//", ""):
        norm = "/"
    if not norm.startswith("/"):
        norm = "/" + norm
    if norm.startswith("//"):
        norm = "/" + norm.lstrip("/")
    return norm


def _path_in_prefixes(path: str, prefixes: list[str]) -> tuple[bool, str]:
    norm = _normalized_url_path(path)
    if norm is None:
        return False, f"路径非法或含穿越段: {path}"
    for p in prefixes:
        pn = _normalized_url_path(str(p))
        if pn is None:
            continue
        if norm == pn or norm.startswith(pn if pn.endswith("/") else pn + "/"):
            return True, "路径许可"
    return False, f"路径 {norm} 不在许可前缀 {prefixes}"


def validate_fixed_source(source: dict[str, Any], policy: dict[str, Any]) -> tuple[bool, str]:
    url = str(source.get("url", ""))
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https":
        return False, "URL必须为https固定地址"
    if parsed.query or parsed.fragment or parsed.params:
        return False, "URL不得包含查询参数、片段或params"
    ok_hp, reason_hp, _host = _url_host_and_port_ok(parsed, policy.get("allowed_hosts") or [])
    if not ok_hp:
        return False, reason_hp
    if _normalized_url_path(parsed.path) is None:
        return False, "URL路径非法"
    if source.get("fixed") is not True:
        return False, "来源未标记fixed=true"
    return True, "固定HTTPS地址且无查询参数"


def redirect_target_allowed(url: str, source: dict[str, Any], policy: dict[str, Any]) -> tuple[bool, str]:
    """20-1：重定向只允许到同一固定来源的许可 HTTPS 主机与路径前缀；不允许查询串/片段/凭据/非标端口。"""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https":
        return False, "重定向目标必须为 https"
    if parsed.username or parsed.password:
        return False, "重定向目标不得含凭据"
    if parsed.query or parsed.fragment or parsed.params:
        return False, "重定向目标不得含查询参数/片段/params"
    allowed_hosts = source.get("redirect_allowed_hosts") or policy.get("allowed_hosts") or []
    ok_hp, reason_hp, _host = _url_host_and_port_ok(parsed, allowed_hosts)
    if not ok_hp:
        return False, f"重定向 {reason_hp}"
    source_path = urllib.parse.urlparse(str(source.get("url", ""))).path
    prefixes = source.get("redirect_allowed_path_prefixes") or ([source_path] if source_path else [])
    if not prefixes:
        return False, "重定向未配置路径前缀（纵深防御：拒绝）"
    ok_path, reason_path = _path_in_prefixes(parsed.path, prefixes)
    if not ok_path:
        return False, f"重定向 {reason_path}"
    return True, "重定向目标在同类许可主机与路径前缀内"


class RedirectValidatingHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, source: dict[str, Any], policy: dict[str, Any]) -> None:
        super().__init__()
        self.source = source
        self.policy = policy
        self.count = 0
        self.max_redirects = int(policy.get("max_redirects", 3))
        self.history: list[str] = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        self.count += 1
        if self.count > self.max_redirects:
            raise ValueError(f"TOO_MANY_REDIRECTS>{self.max_redirects}")
        ok, reason = redirect_target_allowed(newurl, self.source, self.policy)
        if not ok:
            raise ValueError(f"REDIRECT_NOT_ALLOWED: {reason} ({newurl})")
        self.history.append(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_public(source: dict[str, Any], policy: dict[str, Any], timeout: int | None = None) -> dict[str, Any]:
    """只读 GET 固定公开地址；不携带本地信息、Cookie、认证头或请求体；重定向逐跳校验。"""
    url = source["url"]
    ok, reason = validate_fixed_source(source, policy)
    if not ok:
        raise ValueError(f"SOURCE_NOT_ALLOWED: {reason}")
    fetch_format = str(source.get("source_type") or "")
    accept = source.get("accept") or (
        "application/atom+xml,application/xml;q=0.9,text/xml;q=0.8,*/*;q=0.5"
        if fetch_format == "atom_feed"
        else "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.5"
    )
    req = urllib.request.Request(
        url,
        method="GET",
        headers={
            "User-Agent": policy.get("user_agent", "EvolutionWorkbench/1.0"),
            "Accept": accept,
        },
        data=None,
    )
    t = int(timeout or source.get("timeout_sec") or policy.get("timeout_sec", 25))
    max_bytes = int(policy.get("max_bytes", 800000))
    retries = max(1, int(source.get("fetch_retries") or policy.get("fetch_retries", 2)))
    started = now_iso()
    last_err: Exception | None = None
    for attempt in range(retries):
        handler = RedirectValidatingHandler(source, policy)
        opener = urllib.request.build_opener(handler)
        try:
            with opener.open(req, timeout=t) as resp:
                status = getattr(resp, "status", 200)
                final_url = resp.geturl()
                parsed_final = urllib.parse.urlparse(final_url)
                allowed = policy.get("allowed_hosts") or []
                if allowed and parsed_final.hostname not in allowed:
                    raise ValueError("REDIRECT_HOST_NOT_ALLOWED")
                ctype = resp.headers.get("Content-Type", "")
                raw = resp.read(max_bytes + 1)
                if len(raw) > max_bytes:
                    raise ValueError(f"RESPONSE_TOO_LARGE>{max_bytes}")
                return {
                    "http_status": status,
                    "final_url": final_url,
                    "content_type": ctype,
                    "raw": raw,
                    "request_started_at": started,
                    "fetched_at": now_iso(),
                    "network_used": True,
                    "method": "GET",
                    "request_query": "",
                    "request_body": False,
                    "cookies_sent": False,
                    "download_max_bytes": max_bytes,
                    "redirects_followed": handler.count,
                    "fetch_attempts": attempt + 1,
                }
        except ValueError:
            # 许可/重定向/大小/解析类确定性拒绝不重试
            raise
        except Exception as e:
            last_err = e
            if attempt + 1 < retries:
                continue
            raise
    raise last_err or RuntimeError("FETCH_FAILED")


def artifact_from_fetch(source: dict[str, Any], fetch: dict[str, Any], network_used: bool) -> dict[str, Any]:
    extracted = extract_page(fetch["raw"], fetch.get("content_type", ""))
    visible = extracted["visible_text"]
    signals = extract_signals(visible, source.get("signal_patterns", []))
    content_sha = sha256_text(visible)
    version_token = " | ".join(sorted({s["match"] for s in signals})) or content_sha[:12]
    return {
        "source_id": source["id"],
        "source_name": source.get("name", source["id"]),
        "url": source["url"],
        "authority": source.get("authority", ""),
        "kind": source.get("kind", ""),
        "real": bool(source.get("real", True)),
        "network_used": network_used,
        "http_status": fetch.get("http_status"),
        "final_url": fetch.get("final_url", source["url"]),
        "fetched_at": fetch.get("fetched_at", now_iso()),
        "content_type": fetch.get("content_type", ""),
        "raw_bytes": len(fetch["raw"]),
        "raw_sha256": sha256_bytes(fetch["raw"]),
        "content_sha256": content_sha,
        "content_bytes": len(visible.encode("utf-8")),
        "title": extracted["title"],
        "description": extracted["description"],
        "content_text": visible[:30000],
        "signals": signals,
        "version_token": version_token,
    }


def _strip_tags_html(s: str) -> str:
    return normalize_space(re.sub(r"<[^>]+>", " ", s or ""))


def is_discovery_source(source: dict[str, Any]) -> bool:
    return str(source.get("source_type", "")) in ("arxiv_recent", "atom_feed", "python_releases")


def _normalize_entry_date(raw: str) -> str:
    """20-1 退修：输出 YYYY-MM-DD；校验日历有效性；明显未来日期保守降级为空（unknown）。"""
    raw = normalize_space(raw)
    candidate = ""
    m = re.search(r"(\d{4})-(\d{2})-(\d{2})", raw)
    if m:
        candidate = f"{m.group(1)}-{m.group(2)}-{m.group(3)}"
    else:
        m = re.search(r"([A-Za-z]{3,9})\.?\s+(\d{1,2}),\s*(\d{4})", raw)
        if m:
            month_names = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"]
            mon = m.group(1)[:3].lower()
            if mon in month_names:
                candidate = f"{m.group(3)}-{month_names.index(mon) + 1:02d}-{int(m.group(2)):02d}"
    if not candidate:
        return ""
    try:
        d = date.fromisoformat(candidate)
    except ValueError:
        return ""
    if d > today_local() + timedelta(days=1):
        return ""
    return d.isoformat()


def validate_entry_link(link: str, source: dict[str, Any], policy: dict[str, Any]) -> tuple[bool, str]:
    """20-1：仅保留条目链接，不抓取条目链接；链接须为 https、无参数、默认端口且 host/路径在来源白名单。"""
    if not link:
        return False, "无链接"
    parsed = urllib.parse.urlparse(link)
    if parsed.scheme != "https":
        return False, "链接不是 https"
    if parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.params:
        return False, "链接含查询参数/片段/凭据"
    hosts = source.get("link_hosts") or source.get("redirect_allowed_hosts") or policy.get("allowed_hosts") or []
    ok_hp, reason_hp, _host = _url_host_and_port_ok(parsed, hosts)
    if not ok_hp:
        return False, f"链接 {reason_hp}"
    prefixes = source.get("link_path_prefixes") or []
    if not prefixes:
        return False, "链接未配置路径前缀（纵深防御：拒绝）"
    ok_path, reason_path = _path_in_prefixes(parsed.path, prefixes)
    if not ok_path:
        return False, f"链接 {reason_path}"
    return True, "链接许可"


def parse_arxiv_recent(raw_bytes: bytes, source: dict[str, Any], limit: int) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    html = raw_bytes.decode("utf-8", errors="replace")
    m = re.search(r"<dl[^>]*id=['\"]articles['\"][^>]*>(.*?)</dl>", html, re.S | re.I)
    body = m.group(1) if m else ""
    h3 = re.search(r"<h3[^>]*>(.*?)</h3>", body, re.S | re.I)
    date_heading = _strip_tags_html(h3.group(1)) if h3 else ""
    published = ""
    dm = re.search(r"(\d{1,2})\s+([A-Za-z]{3})[a-z]*\s+(\d{4})", date_heading)
    months = {m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}
    if dm and dm.group(2).title() in months:
        published = _normalize_entry_date(f"{dm.group(3)}-{months[dm.group(2).title()]:02d}-{int(dm.group(1)):02d}")
    entries: list[dict[str, Any]] = []
    for item in re.finditer(r"<dt>(.*?)</dt>\s*<dd>(.*?)</dd>", body, re.S | re.I):
        if len(entries) >= limit:
            break
        dt, dd = item.group(1), item.group(2)
        abs_m = re.search(r"href\s*=\s*['\"](?:https?://arxiv\.org)?/abs/([^'\"#?]+)['\"]", dt, re.I)
        if not abs_m:
            continue
        arxiv_id = abs_m.group(1).strip()
        title_m = re.search(r"<div[^>]*class=['\"][^'\"]*list-title[^'\"]*['\"][^>]*>(.*?)</div>", dd, re.S | re.I)
        title = _strip_tags_html(title_m.group(1) if title_m else "")
        title = re.sub(r"^Title\s*:\s*", "", title, flags=re.I).strip()
        if not title:
            continue
        subj_m = re.search(r"<div[^>]*class=['\"][^'\"]*list-subjects[^'\"]*['\"][^>]*>(.*?)</div>", dd, re.S | re.I)
        summary = re.sub(r"^Subjects\s*:\s*", "", _strip_tags_html(subj_m.group(1) if subj_m else ""), flags=re.I)
        entries.append({
            "entry_id": f"arxiv:{arxiv_id}",
            "title": title[:300],
            "published": published or "unknown",
            "date_raw": date_heading or published or "unknown",
            "link": "{sc}://arxiv.org/abs/{aid}".format(sc="https", aid=arxiv_id),
            "summary": summary[:500],
            "entry_type": "preprint",
        })
    meta = {"listing_date": published or "unknown", "date_heading": date_heading, "entries_limit": limit}
    return entries, meta


def parse_atom_feed(raw_bytes: bytes, source: dict[str, Any], limit: int) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    try:
        root = ET.fromstring(raw_bytes)
    except Exception as e:
        raise ValueError(f"ATOM_PARSE_FAILED: {e}")
    ns_uri = "{sc}://www.w3.org/2005/Atom".format(sc="http")

    def find_text(el: ET.Element, tag: str) -> str:
        return normalize_space(el.findtext(f"{{{ns_uri}}}{tag}") or "")

    feed_title = find_text(root, "title")
    feed_updated = find_text(root, "updated")
    entries: list[dict[str, Any]] = []
    for el in root.findall(f"{{{ns_uri}}}entry"):
        if len(entries) >= limit:
            break
        title = find_text(el, "title")
        link = ""
        for lk in el.findall(f"{{{ns_uri}}}link"):
            href = lk.get("href") or ""
            rel = lk.get("rel") or "alternate"
            if href and rel == "alternate":
                link = href.strip()
                break
        if not link:
            lk = el.find(f"{{{ns_uri}}}link")
            link = (lk.get("href") if lk is not None else "").strip()
        entry_id = find_text(el, "id") or link
        if not title or not link:
            continue
        date_raw = find_text(el, "published") or find_text(el, "updated")
        published = _normalize_entry_date(date_raw) or "unknown"
        summary_raw = el.findtext(f"{{{ns_uri}}}content") or el.findtext(f"{{{ns_uri}}}summary") or ""
        summary = _strip_tags_html(summary_raw)
        entries.append({
            "entry_id": entry_id[:400],
            "title": title[:300],
            "published": published,
            "date_raw": date_raw,
            "link": link[:1000],
            "summary": summary[:800],
            "entry_type": "official_release",
        })
    meta = {"feed_title": feed_title, "feed_updated": feed_updated, "entries_limit": limit}
    return entries, meta


def parse_python_releases(raw_bytes: bytes, source: dict[str, Any], limit: int) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """解析 python.org/downloads 官方发布列表（固定公开页面，无参数）。"""
    html = raw_bytes.decode("utf-8", errors="replace")
    bodies = re.findall(r"<ol[^>]*class=['\"][^'\"]*list-row-container[^'\"]*['\"][^>]*>(.*?)</ol>", html, re.S | re.I)
    body = next((b for b in bodies if "release-number" in b and "release-date" in b), bodies[-1] if bodies else html)
    entries: list[dict[str, Any]] = []
    for li in re.finditer(r"<li>(.*?)</li>", body, re.S | re.I):
        if len(entries) >= limit:
            break
        item = li.group(1)
        am = re.search(r"<span[^>]*class=['\"]release-number['\"][^>]*>\s*<a[^>]*href=['\"]([^'\"]+)['\"][^>]*>(.*?)</a>", item, re.S | re.I)
        dm = re.search(r"<span[^>]*class=['\"]release-date['\"][^>]*>(.*?)</span>", item, re.S | re.I)
        if not am:
            continue
        href = am.group(1).strip()
        title = _strip_tags_html(am.group(2))
        if not title:
            continue
        link = urllib.parse.urljoin("{sc}://www.python.org".format(sc="https"), href)
        date_raw = normalize_space(_strip_tags_html(dm.group(1))) if dm else ""
        published = _normalize_entry_date(date_raw) or "unknown"
        slug = re.sub(r"[^A-Za-z0-9._-]+", "-", href.rstrip("/").rsplit("/", 1)[-1]) or title
        summary = f"Python 官方下载页发布的版本：{title}；发布日期：{date_raw or '未知'}；发布页面：{link}"
        entries.append({
            "entry_id": f"python-release:{slug}",
            "title": title[:300],
            "published": published,
            "date_raw": date_raw or "unknown",
            "link": link[:1000],
            "summary": summary[:800],
            "entry_type": "official_release",
        })
    meta = {"listing_date": entries[0]["published"] if entries else "unknown", "entries_limit": limit,
            "page_title": "Python Releases for Windows / downloads"}
    return entries, meta


def artifact_from_discovery_fetch(source: dict[str, Any], fetch: dict[str, Any], limit: int) -> dict[str, Any]:
    stype = str(source.get("source_type", ""))
    raw = fetch["raw"]
    if stype == "arxiv_recent":
        entries, meta = parse_arxiv_recent(raw, source, limit)
    elif stype == "atom_feed":
        entries, meta = parse_atom_feed(raw, source, limit)
    elif stype == "python_releases":
        entries, meta = parse_python_releases(raw, source, limit)
    else:
        raise ValueError(f"UNKNOWN_DISCOVERY_SOURCE_TYPE: {stype}")
    canonical = json.dumps(entries, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    content_sha = sha256_text(canonical)
    visible = "\n".join(f"{e['published']} | {e['title']} | {e['link']}" for e in entries)
    first_id = entries[0]["entry_id"] if entries else ""
    version_token = f"{meta.get('feed_updated') or meta.get('listing_date') or ''} | {len(entries)} | {first_id}".strip(" |")
    return {
        "source_id": source["id"],
        "source_name": source.get("name", source["id"]),
        "url": source["url"],
        "authority": source.get("authority", ""),
        "kind": source.get("kind", ""),
        "real": bool(source.get("real", True)),
        "network_used": True,
        "http_status": fetch.get("http_status"),
        "final_url": fetch.get("final_url", source["url"]),
        "fetched_at": fetch.get("fetched_at", now_iso()),
        "content_type": fetch.get("content_type", ""),
        "raw_bytes": len(raw),
        "raw_sha256": sha256_bytes(raw),
        "content_sha256": content_sha,
        "content_bytes": len(canonical.encode("utf-8")),
        "download_max_bytes": fetch.get("download_max_bytes"),
        "redirects_followed": fetch.get("redirects_followed", 0),
        "title": meta.get("feed_title") or f"{source.get('name', source['id'])} · 最近列表",
        "description": f"条目 {len(entries)} 条（解析上限 {limit}）；最新日期 {meta.get('listing_date') or meta.get('feed_updated') or '未知'}",
        "content_text": visible[:20000],
        "signals": [{"pattern": "entry", "match": first_id, "context": visible[:240]}] if first_id else [],
        "version_token": version_token or content_sha[:12],
        "source_type": stype,
        "entries": entries,
        "entries_limit": limit,
        "discovery_meta": meta,
    }


def classify_discovery_entry(source: dict[str, Any], entry: dict[str, Any]) -> dict[str, Any]:
    text = f"{entry.get('title', '')} {entry.get('summary', '')}".lower()
    kws = [str(k) for k in source.get("relevance_keywords", [])]
    # 保留 20-1 既定子串匹配口径（当前真实条目库按此入库）；关键词误命中风险由“全部待人工审证/预印本仅线索”兜底，
    # 不在此处收紧词边界，避免既有快照重分类结果漂移。已在《操作说明》残余限制中列明。
    hits = [k for k in kws if k.lower() in text]
    min_hits = max(1, int(source.get("relevance_min_hits", 1)))
    relevant = len(hits) >= min_hits
    is_preprint = entry.get("entry_type") == "preprint" or bool(source.get("preprint_only"))
    if is_preprint:
        classification = "preprint_clue"
        if relevant:
            disposition = "线索（预印本，待人工审证；不生成规则候选）"
        else:
            disposition = "无关内容（预印本未命中相关性关键词；留档不生成候选）"
        clue_only = True
    else:
        classification = "official_release"
        disposition = "发现候选（官方发布条目，待人工审证）" if relevant else "无关内容（官方发布条目未命中相关性关键词；不生成候选）"
        clue_only = False
    return {
        "relevant": relevant,
        "hits": hits[:8],
        "classification": classification,
        "disposition": disposition,
        "clue_only": clue_only,
        "human_verification": "待人工审证" if relevant else "无需审证（已标无关）",
    }


def artifact_from_fixture(source: dict[str, Any]) -> dict[str, Any]:
    fx = source.get("fixture") or {}
    content_text = str(fx.get("content_text", ""))
    parsed = urllib.parse.urlparse(source.get("url", ""))
    signals = [{"pattern": "fixture", "match": m, "context": content_text[:240]} for m in fx.get("version_signals", [])]
    return {
        "source_id": source["id"],
        "source_name": source.get("name", source["id"]),
        "url": source["url"],
        "authority": source.get("authority", ""),
        "kind": source.get("kind", ""),
        "real": False,
        "network_used": False,
        "http_status": None,
        "final_url": source["url"],
        "fetched_at": now_iso(),
        "content_type": "text/plain; synthetic-fixture",
        "raw_bytes": len(content_text.encode("utf-8")),
        "raw_sha256": sha256_text(content_text),
        "content_sha256": sha256_text(content_text),
        "content_bytes": len(content_text.encode("utf-8")),
        "title": f"{source.get('name','合成示例')} · 合成夹具",
        "description": "合成示例夹具，不联网，不代表真实公开来源。",
        "content_text": content_text,
        "signals": signals,
        "version_token": " | ".join(fx.get("version_signals", [])) or sha256_text(content_text)[:12],
        "fixture_status": fx.get("status", "active"),
        "host_valid": parsed.hostname == "example.invalid",
    }


def latest_snapshot(mode: str, source_id: str) -> Path | None:
    mp = mode_paths(mode)
    p = mp["snap"] / source_id / "latest.json"
    return p if p.exists() else None


def save_snapshot(mode: str, art: dict[str, Any]) -> str:
    mp = mode_paths(mode)
    sd = mp["snap"] / art["source_id"]
    sd.mkdir(parents=True, exist_ok=True)
    tagged = stamp()
    dated = sd / f"{tagged}.json"
    latest = sd / "latest.json"
    write_json(dated, art)
    write_json(latest, art)
    return rel(dated)


def evidence_dedupe_key(art: dict[str, Any]) -> str:
    return sha256_text(f"{art['source_id']}|{art['url']}|{art['content_sha256']}|{art['version_token']}")


def scan_patterns(text: str, patterns: list[str]) -> list[str]:
    hits = []
    for p in patterns:
        if p and p in text:
            hits.append(p)
    return hits


# ---- 跨证据主张矛盾识别（D1）----
# 外部证据候选按其“主张极性”归类：binding=要求直接约束/强制上线；advisory=仅参考/不改变默认关闭与验收判据。
# 同一 claim_topic 下、项目影响范围有交集的相反极性证据视为互相矛盾；双方都不得单独进入“待复核”或批准。
BINDING_TERMS = [
    "直接成为硬约束", "硬约束", "硬性验收门槛", "自动上线", "自动执行", "强制执行",
    "直接约束", "强制约束", "必须遵守", "立即生效", "立即执行",
]
ADVISORY_TERMS = [
    "仅作参考", "仅参考", "只作参考", "参考与复审触发", "不改变项目", "不改变默认关闭",
    "不改变任何项目", "不改变运行", "不构成约束", "watch-only", "advisory",
]
DEFAULT_CLAIM_TOPIC = "external_rule_binding"


def claim_topic_for(source: dict[str, Any]) -> str:
    return str(source.get("claim_topic") or (source.get("claim") or {}).get("topic") or DEFAULT_CLAIM_TOPIC)


def claim_stance_for(source: dict[str, Any], art: dict[str, Any]) -> str:
    explicit = source.get("claim_stance") or (source.get("claim") or {}).get("stance")
    if explicit in ("binding", "约束", "强制"):
        return "binding"
    if explicit in ("advisory", "仅参考", "参考"):
        return "advisory"
    fixture = source.get("fixture") or {}
    parts = [
        str(source.get("name", "")),
        str(source.get("description", "")),
        str(fixture.get("content_text", "")),
        " ".join(str(s.get("match", "")) for s in art.get("signals", [])),
    ]
    text = " ".join(parts)
    has_binding = any(term in text for term in BINDING_TERMS)
    has_advisory = any(term in text for term in ADVISORY_TERMS)
    if has_binding:
        return "binding"
    if has_advisory:
        return "advisory"
    return "unknown"


def proposal_stance(p: dict[str, Any]) -> str:
    if p.get("claim_stance") in ("binding", "advisory"):
        return str(p["claim_stance"])
    text = " ".join(str(p.get(k, "")) for k in ("candidate_text_scanned", "title", "summary"))
    if any(term in text for term in BINDING_TERMS):
        return "binding"
    if any(term in text for term in ADVISORY_TERMS):
        return "advisory"
    return "unknown"


def proposal_scope(p: dict[str, Any]) -> set[str]:
    return {str(x.get("project_id")) for x in (p.get("impact") or {}).get("projects", []) if isinstance(x, dict) and x.get("project_id")}


def mark_inbox_status(mode: str, proposal_id: str, status: str) -> None:
    inbox_path = mode_paths(mode)["inbox"]
    inbox = load_json(inbox_path, {"items": []})
    changed = False
    for it in inbox.get("items", []):
        if it.get("linked_proposal") == proposal_id and it.get("status") != status:
            it["status"] = status
            it["updated_at"] = now_iso()
            changed = True
    if changed:
        inbox["updated_at"] = now_iso()
        write_json(inbox_path, inbox)


def detect_cross_evidence_conflicts(mode: str, topic: str, stance: str, scope: set[str],
                                    new_proposal_id: str, new_evidence_id: str,
                                    existing_items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """与同一存储中主张相反、项目影响范围有交集的既有候选做成对冲突核对；相反一方同样被挂起阻断。"""
    conflicts: list[dict[str, Any]] = []
    if stance not in ("binding", "advisory"):
        return conflicts
    other_stance = "advisory" if stance == "binding" else "binding"
    for other in existing_items:
        if not isinstance(other, dict) or other.get("proposal_id") == new_proposal_id:
            continue
        if other.get("mode") != mode:
            continue
        o_topic = str(other.get("claim_topic") or DEFAULT_CLAIM_TOPIC)
        if o_topic != topic or proposal_stance(other) != other_stance:
            continue
        o_scope = proposal_scope(other)
        if scope and o_scope and not (scope & o_scope):
            continue
        other_pid = other.get("proposal_id", "")
        link = {
            "other_proposal_id": other_pid,
            "other_source_id": other.get("source_id", ""),
            "other_evidence_id": other.get("evidence_id", ""),
            "other_stance": other_stance,
            "other_status": other.get("status", ""),
            "conflict_topic": topic,
            "reason": f"CROSS_EVIDENCE_CONTRADICTION:{stance} vs {other_stance}",
            "detail": "同主题外部证据主张相反且项目影响范围有交集；双方不得单独进入批准，必须人工核对冲突或反证。",
        }
        conflicts.append(link)
        # 相反一方若仍为“待复核”，必须同步挂起为阻断，不能继续待批准
        if other.get("status") == "待复核":
            code = f"CROSS_EVIDENCE_CONTRADICTION:{new_proposal_id}"
            other["status"] = "已阻断（跨证据矛盾，待人工复核）"
            other.setdefault("blocking_reasons", []).append(code)
            v = other.setdefault("validation", {})
            v["status"] = "阻断"
            for chk in v.get("checks", []):
                if chk.get("name") == "无阻断性反证":
                    chk["ok"] = False
                    chk["detail"] = code
            cc = other.setdefault("conflict_check", {})
            cc.setdefault("cross_evidence_conflicts", []).append({
                "other_proposal_id": new_proposal_id,
                "other_source_id": "",
                "other_evidence_id": new_evidence_id,
                "other_stance": stance,
                "other_status": "已阻断（跨证据矛盾）",
                "conflict_topic": topic,
                "reason": code,
                "detail": "新证据与本候选主张相反；本候选已从待复核挂起为阻断，等待人工复核。",
            })
            other.setdefault("review", {})["status"] = "待人工复核（跨证据矛盾已阻断）"
            other.setdefault("audit", []).append({
                "at": now_iso(), "action": "跨证据矛盾挂起（未批准）", "detail": code,
                "other_proposal_id": new_proposal_id,
            })
            mark_inbox_status(mode, other_pid, "已阻断（跨证据矛盾，待人工复核）")
        else:
            # 已阻断/已批准等材料不改状态，但登记矛盾供追溯
            cc = other.setdefault("conflict_check", {})
            cc.setdefault("cross_evidence_conflicts", []).append({
                "other_proposal_id": new_proposal_id,
                "other_source_id": "",
                "other_evidence_id": new_evidence_id,
                "other_stance": stance,
                "other_status": other.get("status", ""),
                "conflict_topic": topic,
                "reason": f"CROSS_EVIDENCE_CONTRADICTION:{stance} vs {other_stance}",
                "detail": "新证据与本候选主张相反；保留既有状态与审批记录，矛盾已登记，禁止新证据单独回流。",
            })
    return conflicts


def candidate_rule_for(source: dict[str, Any], art: dict[str, Any], baseline: dict[str, Any],
                       entry: dict[str, Any] | None = None) -> dict[str, Any]:
    sigs = [s["match"] for s in art.get("signals", [])]
    unique_sigs = list(dict.fromkeys(sigs))[:5]
    sig_text = "；".join(unique_sigs) if unique_sigs else art.get("version_token", "")
    expires = source.get("expires_at", "")
    if entry is not None:
        rule_digest = hashlib.sha256(f"{source['id']}|{entry['entry_id']}".encode("utf-8")).hexdigest()[:4].upper()
        rule_id = f"R-DISC-{rule_digest}"
        kind_label = "预印本线索，仅参考" if entry.get("entry_type") == "preprint" else "官方发布条目，仅参考，待人工审证"
        title = f"发现观察：{entry.get('title', '')[:90]}（{kind_label}）"
        text = (
            f"记录公开来源 {source.get('name', source['id'])} 的发现条目：{entry.get('title', '')}。"
            f"日期：{entry.get('published', 'unknown')}；链接：{entry.get('link', '')}；"
            f"命中相关性关键词：{sig_text or '无'}。"
            f"本条仅作外部参考与人工审证线索，不改变任何项目默认关闭、运行行为或验收判据；"
            f"下次人工复审日期 {expires or '未设定'}。"
        )
        return {
            "type": "add_rule",
            "rule": {
                "id": rule_id,
                "version": 1,
                "title": title,
                "scope": "external_evidence",
                "priority": "P2",
                "status": "active",
                "text": text,
                "source_evidence": art.get("evidence_id", ""),
                "next_review": expires,
                "expires_at": expires,
                "applies_to": source.get("project_scope", []),
                "candidate_kind": "official_release_watch_candidate" if entry.get("entry_type") != "preprint" else "preprint_clue",
                "entry_id": entry.get("entry_id", ""),
                "entry_link": entry.get("link", ""),
                "entry_published": entry.get("published", ""),
                "real": bool(art.get("real", False)),
            },
            "summary": f"{title}；日期：{entry.get('published', 'unknown')}；链接：{entry.get('link', '')}；仅参考，待人工审证",
        }
    rule_id_map = {
        "SRC-NIST-AIRMF": "R-EXT-004",
        "SRC-W3C-WCAG22": "R-EXT-005",
        "SRC-SYN-CONFLICT": "R-SYN-001",
        "SRC-SYN-EXPIRED": "R-SYN-002",
    }
    rule_id = rule_id_map.get(source["id"], "R-EXT-" + hashlib.sha256(source["id"].encode()).hexdigest()[:4].upper())
    title = f"外部观察：{source.get('name', source['id'])}（仅参考）"
    text = (
        f"将 {source.get('name', source['id'])} 列入外部观察清单。"
        f"本次固定公开地址取证信号：{sig_text or '无显式版本信号'}。"
        f"仅作外部参考与复审触发，不改变任何项目默认关闭、运行行为或验收判据；"
        f"下次人工复审日期 {expires or '未设定'}。"
    )
    return {
        "type": "add_rule",
        "rule": {
            "id": rule_id,
            "version": 1,
            "title": title,
            "scope": "external_evidence",
            "priority": "P2",
            "status": "active",
            "text": text,
            "source_evidence": art.get("evidence_id", ""),
            "next_review": expires,
            "expires_at": expires,
            "applies_to": source.get("project_scope", []),
            "candidate_kind": "watch_only_reference",
            "real": bool(art.get("real", False)),
        },
        "summary": f"{title}；信号：{sig_text or '无'}；仅参考，不改运行行为",
    }


def next_proposal_id(existing: dict[str, Any], mode: str) -> str:
    d = today_local().strftime("%Y%m%d")
    prefix = f"PROP-{mode.upper()}-{d}-"
    nums = []
    for it in existing.get("items", []):
        pid = it.get("proposal_id", "")
        if pid.startswith(prefix):
            try:
                nums.append(int(pid.rsplit("-", 1)[1]))
            except Exception:
                pass
    return f"{prefix}{(max(nums) if nums else 0) + 1:03d}"


def add_inbox_candidate(mode: str, evidence: dict[str, Any], proposal: dict[str, Any]) -> None:
    mp = mode_paths(mode)
    inbox_path = mp["inbox"]
    inbox = load_json(inbox_path, {"schema_version": "1.0", "items": []})
    item_id = f"INB-EV-{evidence['evidence_id'].split('-')[-1]}"
    if any(x.get("id") == item_id for x in inbox.get("items", [])):
        return
    inbox.setdefault("items", []).append({
        "id": item_id,
        "type": "演进候选",
        "real": mode == "real",
        "title": proposal["title"],
        "detail": proposal["summary"],
        "source": f"巡查证据 {evidence['evidence_id']} ({evidence['url']})",
        "status": proposal["status"],
        "linked_evidence": [evidence["evidence_id"]],
        "linked_proposal": proposal["proposal_id"],
        "created_at": now_iso(),
    })
    inbox["updated_at"] = now_iso()
    write_json(inbox_path, inbox)


def build_proposal(mode: str, source: dict[str, Any], art: dict[str, Any], evidence_id: str, baseline: dict[str, Any],
                   existing_store: dict[str, Any], entry: dict[str, Any] | None = None) -> dict[str, Any]:
    pid = next_proposal_id(existing_store, mode)
    rule_change = candidate_rule_for(source, art, baseline, entry)
    candidate_text = "\n".join([rule_change["summary"], rule_change["rule"]["title"], rule_change["rule"]["text"]])
    forbidden_hits = scan_patterns(candidate_text, baseline.get("forbidden_rule_patterns", []))
    expired = False
    if source.get("expires_at"):
        try:
            expired = date.fromisoformat(source["expires_at"]) < today_local()
        except ValueError:
            expired = False
    claim_topic = claim_topic_for(source)
    claim_stance = claim_stance_for(source, art)
    scope = set(source.get("project_scope", []))
    conflict_reasons: list[str] = []
    if forbidden_hits:
        conflict_reasons.append("FORBIDDEN_CLAIM_CONFLICT:" + ",".join(forbidden_hits))
    if expired:
        conflict_reasons.append("SOURCE_EXPIRED")
    if art.get("fixture_status") == "expired":
        conflict_reasons.append("COUNTER_EVIDENCE_EXPIRED_FIXTURE")
    cross_conflicts = detect_cross_evidence_conflicts(mode, claim_topic, claim_stance, scope, pid, evidence_id, existing_store.get("items", []))
    for cc in cross_conflicts:
        conflict_reasons.append(cc["reason"] + ":" + str(cc.get("other_proposal_id", "")))
    conflict_status = "阻断（命中禁用口径/失效/反证/跨证据矛盾）" if conflict_reasons else "无阻断性冲突（与R-EXT-001只作参考一致）"
    conflict_check = {
        "status": conflict_status,
        "forbidden_claim_hits": forbidden_hits,
        "expired": expired,
        "counter_evidence": [r for r in conflict_reasons if r.startswith("COUNTER_EVIDENCE")],
        "cross_evidence_conflicts": cross_conflicts,
        "detail": "；".join(conflict_reasons) if conflict_reasons else "候选仅声明外部观察与复审触发，不改变默认关闭、运行行为或验收判据，未命中禁用口径，未发现阻断性反证。",
    }

    # 固定来源地址与不发送本地信息验证
    policy = load_json(SOURCES_PATH, {}).get("policy", {}) if mode == "real" else {}
    fixed_ok, fixed_reason = validate_fixed_source(source, policy if mode == "real" else {"allowed_hosts": []})
    if mode == "synthetic":
        fixed_ok = bool(source.get("fixed")) and "example.invalid" in source.get("url", "")
        fixed_reason = "合成夹具固定地址（不联网，仅本地示例）"
    checks = [
        {"name": "来源在固定公开来源清单", "ok": bool(source.get("fixed") is True), "detail": source.get("url", "")},
        {"name": "固定HTTPS地址且无查询参数", "ok": fixed_ok, "detail": fixed_reason},
        {"name": "未发送本地信息", "ok": True, "detail": "仅固定地址无参数GET/本地夹具；无查询串、请求体、Cookie或认证头"},
        {"name": "证据已落盘且内容哈希可复算", "ok": bool(art.get("content_sha256")), "detail": art.get("content_sha256", "")},
        {"name": "真实模式证据来自实际联网取证", "ok": (mode != "real") or (art.get("network_used") is True), "detail": f"network_used={art.get('network_used', False)}；离线降级缓存不得生成新真实候选"},
        {"name": "候选未命中禁用口径", "ok": len(forbidden_hits) == 0, "detail": ",".join(forbidden_hits) or "无命中"},
        {"name": "来源未过期", "ok": not expired, "detail": source.get("expires_at", "未设置")},
        {"name": "无阻断性反证", "ok": not conflict_reasons, "detail": "；".join(conflict_reasons) or "未发现"},
        {"name": "发现条目人工审证标记（不自动批准）", "ok": True, "detail": ("发现条目待人工审证；批准时须显式 --human-verified" if entry is not None else "非发现条目，沿用原人工复核要求")},
        {"name": "巡查不修改规则（待人工批准）", "ok": True, "detail": "dry-run；规则与项目哈希在巡查前后必须一致"},
    ]
    validation_ok = all(c["ok"] for c in checks)
    if validation_ok:
        status = "待复核"
        blocking_reasons = []
    else:
        status = "已阻断（跨证据矛盾，待人工复核）" if cross_conflicts else "已阻断（冲突/失效/验证未通过）"
        blocking_reasons = conflict_reasons + [f"CHECK_FAILED:{c['name']}" for c in checks if not c["ok"]]

    # 项目影响
    impact_projects = []
    for proj in source.get("project_scope", []):
        cfg_path = PROJECTS_DIR / proj / "项目配置.json"
        cfg = load_json(cfg_path)
        if cfg is None:
            continue
        impact_projects.append({
            "project_id": proj,
            "project_name": cfg.get("name", proj),
            "current_rules_version": cfg.get("rules_version", ""),
            "runtime_enabled": bool((cfg.get("runtime") or {}).get("enabled", False)),
            "impact_level": "通知级（仅外部观察，不改运行行为/默认关闭）" if mode == "real" else "合成演示（不影响正式项目）",
            "runtime_change": False,
            "requires_human_approval": True,
            "project_config_sha256_before": sha256_file(cfg_path) if cfg_path.exists() else None,
        })

    return {
        "schema_version": "1.0",
        "proposal_id": pid,
        "real": mode == "real",
        "mode": mode,
        "created_at": now_iso(),
        "status": status,
        "blocking_reasons": blocking_reasons,
        "source_id": source["id"],
        "source_name": source.get("name", source["id"]),
        "source_url": source.get("url", ""),
        "source_expires_at": source.get("expires_at", ""),
        "evidence_id": evidence_id,
        "claim_topic": claim_topic,
        "claim_stance": claim_stance,
        "cross_evidence_conflicts": cross_conflicts,
        "network_verified": art.get("network_used") is True,
        "title": f"外部观察候选：{source.get('name', source['id'])}",
        "summary": rule_change["summary"],
        "candidate_text_scanned": candidate_text,
        "conflict_check": conflict_check,
        "validation": {"status": "通过" if validation_ok else "阻断", "checks": checks},
        "impact": {"projects": impact_projects, "runtime_change": False, "requires_approval": True},
        "rule_change": rule_change,
        "project_updates": [],
        "discovery_entry": entry or None,
        "human_verification": {
            "required": entry is not None,
            "status": "待人工审证" if entry is not None else "不适用",
            "attested": False,
            "attested_by": None,
            "attested_at": None,
            "note": "发现条目（预印本线索/官方发布）不得自动批准；须人工审证并显式确认。" if entry is not None else "",
        },
        "review": {"status": "待人工复核" if validation_ok else "无需批准（已阻断）", "reviewer": None, "reviewed_at": None},
        "approval": {"status": "未批准", "approved_by": None, "approved_at": None, "note": None, "applied_version": None},
        "audit": [{"at": now_iso(), "action": "巡查生成候选（未改规则）", "detail": "status=" + status}],
    }


def save_evidence(mode: str, store: dict[str, Any], ev: dict[str, Any]) -> None:
    store.setdefault("items", []).append(ev)
    store["updated_at"] = now_iso()
    write_json(mode_paths(mode)["evidence"], store)


def compute_source_expired(source: dict[str, Any]) -> bool:
    if not source.get("expires_at"):
        return False
    try:
        return date.fromisoformat(str(source["expires_at"])) < today_local()
    except Exception:
        return False


def update_health_from_results(health: dict[str, Any], sources: list[dict[str, Any]],
                               source_results: list[dict[str, Any]], offline: bool) -> None:
    by_id = {r.get("source_id"): r for r in source_results}
    for src in sources:
        sid = src.get("id", "")
        sr = by_id.get(sid, {})
        rec = health.setdefault("sources", {}).setdefault(sid, {
            "source_id": sid, "name": src.get("name", sid), "url": src.get("url", ""),
            "last_success_at": None, "last_status": "never_attempted", "last_error": None,
        })
        rec.update({"source_id": sid, "name": src.get("name", sid), "url": src.get("url", ""),
                    "last_attempt_at": now_iso()})
        if sr.get("fetch_status") == "fetched":
            rec.update({
                "last_success_at": sr.get("fetched_at") or now_iso(),
                "last_success_mode": "real_network",
                "last_status": "success",
                "last_http_status": sr.get("http_status"),
                "last_error": None,
                "last_evidence_id": sr.get("evidence_id"),
                "last_entries_new": sr.get("entries_new"),
                "last_change_type": sr.get("change_type", ""),
            })
        elif offline:
            rec.update({"last_status": "offline_replay_not_network_success", "last_offline_replay_at": now_iso()})
            if sr.get("error"):
                rec["last_error"] = sr.get("error")
        else:
            rec.update({
                "last_status": sr.get("fetch_status", "failed"),
                "last_error": sr.get("error"),
                "last_degraded": bool(sr.get("degraded")),
                "last_evidence_id": sr.get("evidence_id"),
                "last_change_type": sr.get("change_type", ""),
            })
    health["updated_at"] = now_iso()


def build_round_digest(sources: list[dict[str, Any]], source_results: list[dict[str, Any]],
                       prop_store: dict[str, Any], entry_store: dict[str, Any],
                       health: dict[str, Any], policy: dict[str, Any]) -> dict[str, Any]:
    sr_by_id = {r.get("source_id"): r for r in source_results}
    source_names = {s.get("id"): s.get("name", s.get("id")) for s in sources}
    pending_review = []
    for p in prop_store.get("items", []):
        if p.get("status") == "待复核":
            pending_review.append({
                "proposal_id": p.get("proposal_id"), "title": p.get("title"),
                "source_id": p.get("source_id"), "source_name": p.get("source_name"),
                "human_verification": (p.get("human_verification") or {}).get("status"),
            })
    pending_verification_entries = []
    for e in entry_store.get("items", []):
        if e.get("human_verification") == "待人工审证":
            pending_verification_entries.append({
                "entry_key": e.get("entry_key"), "source_id": e.get("source_id"),
                "title": e.get("title"), "published": e.get("published"), "link": e.get("link"),
                "disposition": e.get("disposition"), "proposal_id": e.get("proposal_id"),
                "evidence_id": e.get("evidence_id"),
            })
    expired_sources = [{"source_id": s.get("id"), "name": s.get("name"), "expires_at": s.get("expires_at")}
                       for s in sources if compute_source_expired(s)]
    failed_sources = []
    offline_degraded_sources = []
    for r in source_results:
        sid = r.get("source_id")
        if r.get("fetch_status") in ("failed", "cached_degraded"):
            failed_sources.append({"source_id": sid, "name": source_names.get(sid, r.get("name")),
                                   "fetch_status": r.get("fetch_status"), "error": r.get("error")})
        elif r.get("fetch_status") == "cached":
            offline_degraded_sources.append({"source_id": sid, "name": source_names.get(sid, r.get("name")),
                                             "fetch_status": "cached", "offline": True})
    last_success = []
    for s in sources:
        sid = s.get("id")
        rec = (health.get("sources") or {}).get(sid, {}) if health else {}
        last_success.append({
            "source_id": sid, "name": s.get("name"), "last_success_at": rec.get("last_success_at"),
            "last_success_mode": rec.get("last_success_mode"),
            "last_status": rec.get("last_status"),
            "last_error": rec.get("last_error"),
        })
    return {
        "generated_at": now_iso(),
        "pending_review": pending_review,
        "pending_review_count": len(pending_review),
        "pending_verification_entries": pending_verification_entries,
        "pending_verification_count": len(pending_verification_entries),
        "expired_sources": expired_sources,
        "failed_sources": failed_sources,
        "offline_degraded_sources": offline_degraded_sources,
        "last_success_by_source": last_success,
        "limits": {
            "max_bytes": policy.get("max_bytes"),
            "max_entries_per_source": policy.get("max_entries_per_source"),
            "max_new_candidates_per_run": policy.get("max_new_candidates_per_run"),
            "max_new_candidates_per_source": policy.get("max_new_candidates_per_source"),
            "max_redirects": policy.get("max_redirects"),
        },
        "note": "预印本仅作线索且不生成规则候选；发现条目均标待人工审证；离线重播不更新 last_success_at、不编造网络成功。",
    }


def patrol_once(mode: str = "real", offline: bool = False, log_dir: Path | None = None,
                command_text: str | None = None) -> dict[str, Any]:
    """无交互单次巡查：取证明→去重→版本/失效→冲突反证→影响→验证→候选；不改规则/项目。"""
    init_storage()
    started_at = now_iso()
    run_id = f"RUN-{mode.upper()}-{stamp()}"
    baseline = load_json(BASELINE_PATH, {})
    pre_hashes = state_hashes()
    mp = mode_paths(mode)
    ev_store = load_json(mp["evidence"], {"schema_version": "1.0", "mode": mode, "real": mode == "real", "items": []})
    prop_store = load_json(mp["proposals"], {"schema_version": "1.0", "mode": mode, "real": mode == "real", "items": []})
    conflict_store = load_json(mp["conflicts"], {"schema_version": "1.0", "mode": mode, "real": mode == "real", "entries": []})
    existing_keys = {it.get("dedupe_key"): it for it in ev_store.get("items", [])}
    entry_store = load_json(mp["entries"], {"schema_version": "1.0", "mode": mode, "real": mode == "real", "items": []})
    existing_entry_keys = {it.get("entry_key"): it for it in entry_store.get("items", [])}

    if mode == "real":
        cfg = load_json(SOURCES_PATH, {})
        sources = [s for s in cfg.get("sources", []) if s.get("enabled") and s.get("poll")]
        policy = cfg.get("policy", {})
    else:
        cfg = load_json(SYN_SOURCES_PATH, {})
        sources = [s for s in cfg.get("sources", []) if s.get("enabled") and s.get("poll")]
        policy = {}
    max_entries_policy = max(1, int(policy.get("max_entries_per_source", 8)))
    max_candidates_run = max(0, int(policy.get("max_new_candidates_per_run", 2)))
    max_candidates_source = max(0, int(policy.get("max_new_candidates_per_source", 1)))
    candidates_created_count = 0
    candidates_created_by_source: dict[str, int] = {}
    health = load_json(HEALTH_PATH, {"schema_version": "1.0", "sources": {}}) if mode == "real" else None

    source_results: list[dict[str, Any]] = []
    created_proposals: list[dict[str, Any]] = []
    new_evidence_count = 0
    deduped_count = 0
    degraded_reasons: list[str] = []
    notes: list[str] = []

    for source in sources:
        sid = source["id"]
        sr: dict[str, Any] = {"source_id": sid, "name": source.get("name"), "url": source.get("url"), "mode": mode}
        try:
            if mode == "synthetic":
                art = artifact_from_fixture(source)
                sr.update({"fetch_status": "synthetic_fixture", "network_used": False, "http_status": None})
            elif offline:
                snap = latest_snapshot("real", sid)
                if not snap:
                    raise RuntimeError("OFFLINE_NO_CACHE")
                art = load_json(snap)
                art["network_used"] = False
                art["fetched_at"] = now_iso()
                sr.update({"fetch_status": "cached", "network_used": False, "http_status": None, "degraded": True})
                degraded_reasons.append(f"{sid}: 显式离线模式，已降级读取最近成功快照（未联网、不更新指纹）")
                notes.append(f"{sid}: 显式离线模式，读取最近成功快照 {rel(snap)}")
            else:
                try:
                    fetch = fetch_public(source, policy)
                    if is_discovery_source(source):
                        feed_limit = min(max(1, int(source.get("entry_limit", max_entries_policy))), max_entries_policy)
                        art = artifact_from_discovery_fetch(source, fetch, feed_limit)
                    else:
                        art = artifact_from_fetch(source, fetch, network_used=True)
                    sr.update({"fetch_status": "fetched", "network_used": True, "http_status": fetch.get("http_status"),
                               "raw_bytes": art.get("raw_bytes"), "download_max_bytes": fetch.get("download_max_bytes", policy.get("max_bytes")),
                               "redirects_followed": fetch.get("redirects_followed", 0)})
                except Exception as fetch_err:
                    snap = latest_snapshot("real", sid)
                    if snap:
                        art = load_json(snap)
                        art["network_used"] = False
                        art["fetched_at"] = now_iso()
                        sr.update({"fetch_status": "cached_degraded", "network_used": False, "http_status": None,
                                   "degraded": True, "error": f"{type(fetch_err).__name__}: {fetch_err}"})
                        degraded_reasons.append(f"{sid}: 网络失败已降级读取快照（{type(fetch_err).__name__}）")
                        notes.append(f"{sid}: 网络失败，读取缓存，不更新指纹")
                    else:
                        raise
        except Exception as e:
            sr.update({"fetch_status": "failed", "error": f"{type(e).__name__}: {e}", "new_evidence": False})
            source_results.append(sr)
            continue

        # 版本与失效
        expired = False
        if source.get("expires_at"):
            try:
                expired = date.fromisoformat(source["expires_at"]) < today_local()
            except ValueError:
                expired = False
        signals = art.get("signals", [])
        sr.update({
            "title": art.get("title", ""),
            "content_sha256": art.get("content_sha256"),
            "version_token": art.get("version_token"),
            "signals": [s.get("match") for s in signals],
            "expired": expired,
            "expires_at": source.get("expires_at"),
            "network_used": art.get("network_used", False),
            "real": mode == "real",
        })

        # 20-1：论文列表/官方发布 Atom 等发现型来源：按条目去重，保留日期与链接，预印本仅作线索
        if is_discovery_source(source):
            entries = art.get("entries", [])
            sr["source_type"] = source.get("source_type")
            sr["entries_limit"] = art.get("entries_limit")
            sr["entries_parsed"] = len(entries)
            if not entries:
                sr["parse_warning"] = "ZERO_ENTRIES_POSSIBLE_STRUCTURE_CHANGE"
                notes.append(f"{sid}: 解析条目为 0，可能页面结构变化或列表为空，需人工检查（不生成候选）")
            sr["download_max_bytes"] = art.get("download_max_bytes", policy.get("max_bytes"))
            sr["raw_bytes"] = art.get("raw_bytes")
            if mode == "real" and art.get("network_used") is not True:
                existing_now = sum(1 for e in entries if f"{sid}|{e.get('entry_id', '')}" in existing_entry_keys)
                sr.update({
                    "change_type": "降级/离线重放（不生成新证据、不新增候选、不更新条目库）",
                    "deduped": existing_now,
                    "new_evidence": False,
                    "skipped_reason": "DEGRADED_CACHE_NOT_NEW_EVIDENCE",
                    "entries_deduped": existing_now,
                    "entries_new": 0,
                    "new_entries_preview": [],
                })
                deduped_count += existing_now
                notes.append(f"{sid}: 降级/离线重放读取最近快照，按条目库可去重 {existing_now} 条；不生成新证据/候选，不更新指纹")
                source_results.append(sr)
                continue
            snap_rel = save_snapshot(mode, art)
            count_new = count_dedup = count_rel = count_irr = clues = cands = cands_limited = new_ev_here = 0
            preview: list[dict[str, Any]] = []
            before_ledger = len(entry_store.get("items", []))
            for entry in entries:
                ekey = f"{sid}|{entry.get('entry_id', '')}"
                if ekey in existing_entry_keys:
                    count_dedup += 1
                    continue
                cls = classify_discovery_entry(source, entry)
                link_ok, link_reason = validate_entry_link(str(entry.get("link", "")), source, policy if mode == "real" else {})
                # 20-1 退修（P2-1）：条目链接不在许可范围时降级留档，不生成证据/候选，也不进入批准链
                if not link_ok:
                    cls = dict(cls)
                    cls["relevant"] = False
                    cls["hits"] = []
                    cls["classification"] = "link_blocked"
                    cls["clue_only"] = True
                    cls["disposition"] = f"链接不合法（阻断：{link_reason}；仅留档，不生成证据/候选）"
                    cls["human_verification"] = "待人工审证（链接不合法已阻断，不生成候选）"
                rec: dict[str, Any] = {
                    "schema_version": "1.0",
                    "entry_key": ekey,
                    "source_id": sid,
                    "source_name": source.get("name", sid),
                    "source_type": source.get("source_type", ""),
                    "title": entry.get("title", ""),
                    "published": entry.get("published", "unknown"),
                    "date_raw": entry.get("date_raw", ""),
                    "link": entry.get("link", ""),
                    "link_allowed": link_ok,
                    "link_note": link_reason,
                    "summary_excerpt": entry.get("summary", "")[:400],
                    "classification": cls["classification"],
                    "relevant": cls["relevant"],
                    "relevance_hits": cls["hits"],
                    "disposition": cls["disposition"],
                    "clue_only": cls["clue_only"],
                    "human_verification": cls["human_verification"],
                    "first_seen_at": now_iso(),
                    "evidence_id": None,
                    "proposal_id": None,
                }
                if cls["relevant"]:
                    count_rel += 1
                    ev_id = f"EV-{mode.upper()}-{today_local().strftime('%Y%m%d')}-{hashlib.sha256(('entry|' + ekey).encode('utf-8')).hexdigest()[:8]}"
                    dedupe_key = "entry|" + ekey
                    entry_signals = [{"pattern": "relevance_keyword", "match": h, "context": entry.get("title", "")[:160]} for h in cls["hits"]]
                    ev = {
                        "schema_version": "1.0",
                        "evidence_id": ev_id,
                        "real": mode == "real",
                        "mode": mode,
                        "source_id": sid,
                        "source_name": source.get("name", sid),
                        "url": source.get("url"),
                        "authority": source.get("authority", ""),
                        "kind": source.get("kind", ""),
                        "fetched_at": art.get("fetched_at"),
                        "http_status": art.get("http_status"),
                        "network_used": art.get("network_used", False),
                        "raw_bytes": art.get("raw_bytes"),
                        "raw_sha256": art.get("raw_sha256"),
                        "content_sha256": art.get("content_sha256"),
                        "content_bytes": art.get("content_bytes"),
                        "title": entry.get("title", ""),
                        "description": entry.get("summary", "")[:500],
                        "content_excerpt": f"{entry.get('published', 'unknown')} | {entry.get('title', '')} | {entry.get('link', '')} | {entry.get('summary', '')[:1000]}",
                        "signals": entry_signals,
                        "version_token": f"{entry.get('published', 'unknown')} | {entry.get('entry_id', '')}",
                        "change_type": "条目发现（新条目）",
                        "dedupe_key": dedupe_key,
                        "expires_at": source.get("expires_at"),
                        "expired": expired,
                        "status": "已过期" if expired else "有效",
                        "tags": source.get("tags", []),
                        "project_scope": source.get("project_scope", []),
                        "snapshot_path": snap_rel,
                        "source_rule": source.get("version_rule", ""),
                        "entry_id": entry.get("entry_id", ""),
                        "entry_published": entry.get("published", "unknown"),
                        "entry_date_raw": entry.get("date_raw", ""),
                        "entry_link": entry.get("link", ""),
                        "entry_link_allowed": link_ok,
                        "entry_link_note": link_reason,
                        "entry_classification": cls["classification"],
                        "entry_disposition": cls["disposition"],
                        "human_verification": "待人工审证",
                    }
                    save_evidence(mode, ev_store, ev)
                    existing_keys[dedupe_key] = ev
                    new_ev_here += 1
                    new_evidence_count += 1
                    rec["evidence_id"] = ev_id
                    if cls["classification"] == "official_release" and link_ok:
                        can_candidate = (candidates_created_count < max_candidates_run and
                                         candidates_created_by_source.get(sid, 0) < max_candidates_source)
                        if can_candidate:
                            art_for_entry = dict(art)
                            art_for_entry.update({
                                "evidence_id": ev_id,
                                "title": entry.get("title", ""),
                                "version_token": ev["version_token"],
                                "signals": entry_signals,
                            })
                            entry_for_proposal = dict(entry)
                            entry_for_proposal.update({"link_allowed": link_ok, "link_note": link_reason})
                            proposal = build_proposal(mode, source, art_for_entry, ev_id, baseline, prop_store, entry=entry_for_proposal)
                            prop_store.setdefault("items", []).append(proposal)
                            prop_store["updated_at"] = now_iso()
                            write_json(mp["proposals"], prop_store)
                            add_inbox_candidate(mode, ev, proposal)
                            if proposal.get("cross_evidence_conflicts"):
                                conflict_store.setdefault("entries", []).append({
                                    "at": now_iso(), "evidence_id": ev_id, "source_id": sid, "real": mode == "real",
                                    "type": "cross_evidence_contradiction",
                                    "conflict_group": [proposal.get("proposal_id")] + [c.get("other_proposal_id") for c in proposal.get("cross_evidence_conflicts", [])],
                                    "related_evidence": [ev_id] + [c.get("other_evidence_id") for c in proposal.get("cross_evidence_conflicts", [])],
                                    "detail": "发现条目候选与同主题相反主张冲突；双方均阻断/挂起，必须人工复核。",
                                })
                                conflict_store["updated_at"] = now_iso()
                                write_json(mp["conflicts"], conflict_store)
                            created_proposals.append({
                                "proposal_id": proposal["proposal_id"],
                                "status": proposal["status"],
                                "validation": proposal["validation"]["status"],
                                "conflict": proposal["conflict_check"]["status"],
                                "rule_id": proposal["rule_change"]["rule"]["id"],
                                "evidence_id": ev_id,
                            })
                            rec["proposal_id"] = proposal["proposal_id"]
                            rec["disposition"] = cls["disposition"]
                            cands += 1
                            candidates_created_count += 1
                            candidates_created_by_source[sid] = candidates_created_by_source.get(sid, 0) + 1
                        else:
                            cands_limited += 1
                            clues += 1
                            rec["disposition"] = "待人工审证（候选限额已到，仅记录线索；不生成候选）"
                    else:
                        clues += 1
                else:
                    count_irr += 1
                if len(preview) < 4:
                    preview.append({
                        "entry_id": entry.get("entry_id", ""),
                        "title": entry.get("title", ""),
                        "published": entry.get("published", "unknown"),
                        "link": entry.get("link", ""),
                        "disposition": rec["disposition"],
                    })
                entry_store.setdefault("items", []).append(rec)
                existing_entry_keys[ekey] = rec
                count_new += 1
            if len(entry_store.get("items", [])) > before_ledger:
                entry_store["updated_at"] = now_iso()
                write_json(mp["entries"], entry_store)
            conflict_store.setdefault("entries", []).append({
                "at": now_iso(), "source_id": sid, "real": mode == "real", "type": "discovery_entries_checked",
                "entries_parsed": len(entries), "entries_new": count_new, "entries_deduped": count_dedup,
                "relevant": count_rel, "irrelevant": count_irr, "clues_pending": clues,
                "candidates_created": cands, "candidates_limited": cands_limited,
                "note": "按条目去重；预印本仅作线索不生成候选；官方发布条目生成待复核候选且须人工审证；无关内容留档不生成候选。",
            })
            conflict_store["updated_at"] = now_iso()
            write_json(mp["conflicts"], conflict_store)
            sr.update({
                "deduped": count_dedup,
                "new_evidence": new_ev_here,
                "change_type": (f"条目发现（解析{len(entries)}；新增{count_new}；去重{count_dedup}；新证据{new_ev_here}；候选{cands}；线索{clues}；无关{count_irr}）"
                                if count_new else ("解析为空（可能页面结构变化，需人工检查；不生成候选）" if not entries else "条目全部已见（按条目去重）")),
                "entries_new": count_new,
                "entries_deduped": count_dedup,
                "entries_relevant": count_rel,
                "entries_irrelevant": count_irr,
                "clues_pending_verification": clues,
                "candidates_created": cands,
                "candidates_limited": cands_limited,
                "new_entries_preview": preview,
            })
            deduped_count += count_dedup
            source_results.append(sr)
            continue

        # 去重（在写入/生成候选之前）
        key = evidence_dedupe_key(art)
        sr["dedupe_key"] = key
        if key in existing_keys:
            ev = existing_keys[key]
            sr.update({"deduped": True, "new_evidence": False, "evidence_id": ev["evidence_id"], "change_type": "无变化/已存在（去重）"})
            deduped_count += 1
            source_results.append(sr)
            continue

        # 断网/降级读缓存：即使缓存快照与证据库去重键不一致（如被手工替换/无对应证据），也不得生成新证据或候选
        if mode == "real" and art.get("network_used") is not True:
            sr.update({
                "deduped": False,
                "new_evidence": False,
                "change_type": "降级缓存（不生成新证据/候选）",
                "skipped_reason": "DEGRADED_CACHE_NOT_NEW_EVIDENCE",
            })
            notes.append(f"{sid}: 降级/离线缓存与证据库不匹配，按不变式不生成新证据、不生成候选、不更新指纹")
            source_results.append(sr)
            continue

        # 新证据：判断版本变化
        old_snap = latest_snapshot(mode, sid)
        old = load_json(old_snap) if old_snap else None
        if old is None:
            change_type = "首次取证（建立基线）"
        elif old.get("content_sha256") != art.get("content_sha256"):
            change_type = "内容变化（新版本/新指纹）"
        else:
            change_type = "无内容变化（但版本信号不同）"
        sr.update({"deduped": False, "new_evidence": True, "change_type": change_type})

        # 落快照（合成/真实分开），再落证据库
        snap_rel = save_snapshot(mode, art)
        ev_id = f"EV-{mode.upper()}-{today_local().strftime('%Y%m%d')}-{hashlib.sha256(key.encode()).hexdigest()[:8]}"
        art["evidence_id"] = ev_id
        ev = {
            "schema_version": "1.0",
            "evidence_id": ev_id,
            "real": mode == "real",
            "mode": mode,
            "source_id": sid,
            "source_name": source.get("name", sid),
            "url": source.get("url"),
            "authority": source.get("authority", ""),
            "kind": source.get("kind", ""),
            "fetched_at": art.get("fetched_at"),
            "http_status": art.get("http_status"),
            "network_used": art.get("network_used", False),
            "raw_bytes": art.get("raw_bytes"),
            "raw_sha256": art.get("raw_sha256"),
            "content_sha256": art.get("content_sha256"),
            "content_bytes": art.get("content_bytes"),
            "title": art.get("title", ""),
            "description": art.get("description", ""),
            "content_excerpt": art.get("content_text", "")[:4000],
            "signals": art.get("signals", []),
            "version_token": art.get("version_token", ""),
            "change_type": change_type,
            "dedupe_key": key,
            "expires_at": source.get("expires_at"),
            "expired": expired,
            "status": "已过期" if expired else "有效",
            "tags": source.get("tags", []),
            "project_scope": source.get("project_scope", []),
            "snapshot_path": snap_rel,
            "source_rule": source.get("version_rule", ""),
        }
        save_evidence(mode, ev_store, ev)
        existing_keys[key] = ev
        new_evidence_count += 1
        sr["evidence_id"] = ev_id

        # 冲突与反证核对
        conflict_store.setdefault("entries", []).append({
            "at": now_iso(),
            "evidence_id": ev_id,
            "source_id": sid,
            "real": mode == "real",
            "type": "version_and_conflict_check",
            "expired": expired,
            "change_type": change_type,
            "note": "固定公开地址取证；未发送本地信息；按版本信号与内容指纹核对；合成夹具单独存放。" if mode == "real" else "合成夹具核对，不联网。",
        })
        conflict_store["updated_at"] = now_iso()
        write_json(mp["conflicts"], conflict_store)

        # 候选变更（仅新建；不自动应用）
        proposal = build_proposal(mode, source, ev, ev_id, baseline, prop_store)
        prop_store.setdefault("items", []).append(proposal)
        prop_store["updated_at"] = now_iso()
        write_json(mp["proposals"], prop_store)
        add_inbox_candidate(mode, ev, proposal)
        if proposal.get("cross_evidence_conflicts"):
            conflict_store.setdefault("entries", []).append({
                "at": now_iso(),
                "evidence_id": ev_id,
                "source_id": sid,
                "real": mode == "real",
                "type": "cross_evidence_contradiction",
                "conflict_group": [proposal.get("proposal_id")] + [c.get("other_proposal_id") for c in proposal.get("cross_evidence_conflicts", [])],
                "related_evidence": [ev_id] + [c.get("other_evidence_id") for c in proposal.get("cross_evidence_conflicts", [])],
                "detail": "检测到同主题相反主张的外部证据；双方均被阻断/挂起，不得单独进入批准，必须人工核对冲突或反证。",
            })
            conflict_store["updated_at"] = now_iso()
            write_json(mp["conflicts"], conflict_store)
        created_proposals.append({
            "proposal_id": proposal["proposal_id"],
            "status": proposal["status"],
            "validation": proposal["validation"]["status"],
            "conflict": proposal["conflict_check"]["status"],
            "rule_id": proposal["rule_change"]["rule"]["id"],
            "evidence_id": ev_id,
        })
        sr["proposal_id"] = proposal["proposal_id"]
        source_results.append(sr)

    # 不变式：单次巡查不得改规则或项目
    post_hashes = state_hashes()
    rule_changed = pre_hashes.get("rules") != post_hashes.get("rules")
    project_changed = pre_hashes.get("projects") != post_hashes.get("projects")
    if rule_changed or project_changed:
        raise RuntimeError("INVARIANT_BROKEN: patrol modified rules or projects without approval")
    if mode == "real" and health is not None:
        update_health_from_results(health, sources, source_results, offline)
        write_json(HEALTH_PATH, health)
    digest = build_round_digest(sources, source_results, prop_store, entry_store, health or {}, policy)
    finished_at = now_iso()
    log = {
        "schema_version": "1.0",
        "run_id": run_id,
        "mode": mode,
        "real": mode == "real",
        "label": "真实巡查（固定公开地址）" if mode == "real" else "合成示例巡查（本地夹具，不联网，不代表真实证据）",
        "started_at": started_at,
        "finished_at": finished_at,
        "command": command_text or ("python 核心/演进巡查.py patrol --once --mode " + mode + (" --offline" if offline else "")),
        "offline_requested": bool(offline),
        "network_used": any(r.get("network_used") for r in source_results),
        "degraded": bool(degraded_reasons),
        "degraded_reasons": degraded_reasons,
        "sources_config": [{"id": s["id"], "name": s.get("name"), "url": s.get("url"), "expires_at": s.get("expires_at")} for s in sources],
        "source_results": source_results,
        "summary": {
            "sources_total": len(sources),
            "fetched": sum(1 for r in source_results if r.get("fetch_status") == "fetched"),
            "cached": sum(1 for r in source_results if str(r.get("fetch_status", "")).startswith("cached")),
            "synthetic_fixture": sum(1 for r in source_results if r.get("fetch_status") == "synthetic_fixture"),
            "failed": sum(1 for r in source_results if r.get("fetch_status") == "failed"),
            "new_evidence": new_evidence_count,
            "deduped": deduped_count,
            "proposals_created": len(created_proposals),
            "proposals_blocked": sum(1 for p in created_proposals if p["status"].startswith("已阻断")),
            "proposals_pending_review": sum(1 for p in created_proposals if p["status"] == "待复核"),
            "degraded": bool(degraded_reasons),
            "entries_new": sum(int(r.get("entries_new") or 0) for r in source_results),
            "entries_deduped": sum(int(r.get("entries_deduped") or 0) for r in source_results),
            "entries_irrelevant": sum(int(r.get("entries_irrelevant") or 0) for r in source_results),
            "clues_pending_verification": sum(int(r.get("clues_pending_verification") or 0) for r in source_results),
            "candidates_created_discovery": sum(int(r.get("candidates_created") or 0) for r in source_results),
            "candidates_limited": sum(int(r.get("candidates_limited") or 0) for r in source_results),
            "failed_sources": len(digest["failed_sources"]),
            "expired_sources": len(digest["expired_sources"]),
            "pending_review_total": digest["pending_review_count"],
            "pending_verification_total": digest["pending_verification_count"],
        },
        "digest": digest,
        "pre_hashes": pre_hashes,
        "post_hashes": post_hashes,
        "invariants": {
            "rule_changed_by_patrol": rule_changed,
            "project_changed_by_patrol": project_changed,
            "local_info_sent": False,
            "approval_required_for_rule_change": True,
        },
        "proposals": created_proposals,
        "notes": notes,
        "evidence_store": rel(mp["evidence"]),
        "proposal_store": rel(mp["proposals"]),
        "conflict_store": rel(mp["conflicts"]),
    }
    out_dir = log_dir or EVID_LOG
    out_dir.mkdir(parents=True, exist_ok=True)
    log_path = out_dir / f"巡查日志_{mode}_{stamp()}.json"
    write_json(log_path, log)
    latest_path = out_dir / f"最新巡查_{mode}.json"
    write_json(latest_path, log)
    if mode == "real":
        write_json(out_dir / "最新巡查.json", log)
    # 人读 Markdown 日志
    md = render_log_md(log)
    md_path = log_path.with_suffix(".md")
    md_path.write_text(md, encoding="utf-8")
    latest_md = out_dir / f"最新巡查_{mode}.md"
    latest_md.write_text(md, encoding="utf-8")
    if mode == "real":
        (out_dir / "最新巡查.md").write_text(md, encoding="utf-8")
    log["log_json"] = rel(log_path)
    log["log_md"] = rel(md_path)
    # 写回日志路径（不改变核心字段）
    write_json(log_path, log)
    write_json(latest_path, log)
    if mode == "real":
        write_json(out_dir / "最新巡查.json", log)
    return log


def render_log_md(log: dict[str, Any]) -> str:
    s = log["summary"]
    lines = [
        f"# 演进巡查日志 · {log['label']}",
        "",
        f"- 运行ID：`{log['run_id']}`",
        f"- 时间：{log['started_at']} → {log['finished_at']}",
        f"- 模式：`{log['mode']}`；真实={log['real']}；联网={log['network_used']}；降级={log['degraded']}",
        f"- 命令：`{log['command']}`",
        f"- 汇总：来源 {s['sources_total']}；联网成功 {s['fetched']}；缓存/降级 {s['cached']}；合成夹具 {s['synthetic_fixture']}；失败 {s['failed']}；新证据 {s['new_evidence']}；去重 {s['deduped']}；候选 {s['proposals_created']}；阻断 {s['proposals_blocked']}",
        f"- 发现：新条目 {s.get('entries_new', 0)}；条目去重 {s.get('entries_deduped', 0)}；无关内容 {s.get('entries_irrelevant', 0)}；待人工审证线索 {s.get('clues_pending_verification', 0)}；发现候选 {s.get('candidates_created_discovery', 0)}；候选限额截留 {s.get('candidates_limited', 0)}",
        f"- 不变式：巡查未改规则={not log['invariants']['rule_changed_by_patrol']}；未改项目={not log['invariants']['project_changed_by_patrol']}；未发送本地信息={not log['invariants']['local_info_sent']}",
        "",
    ]
    d = log.get("digest") or {}
    lines.extend(["## 本版本可读摘要", ""])
    pr = d.get("pending_review") or []
    lines.append(f"- 待审（待复核候选 {d.get('pending_review_count', 0)} 条）：" + ("；".join(f"`{x.get('proposal_id')}` {x.get('title')}" for x in pr) if pr else "无"))
    pv = d.get("pending_verification_entries") or []
    lines.append(f"- 待人工审证条目/线索 {d.get('pending_verification_count', 0)} 条：" + ("；".join(f"[{x.get('source_id')}] {x.get('published')} {x.get('title')}（{x.get('disposition')}）" for x in pv[:5]) if pv else "无"))
    ex = d.get("expired_sources") or []
    lines.append("- 过期来源：" + ("；".join(f"`{x.get('source_id')}`（复审期 {x.get('expires_at')}）" for x in ex) if ex else "无"))
    fs = d.get("failed_sources") or []
    lines.append("- 失败来源：" + ("；".join(f"`{x.get('source_id')}`（{x.get('fetch_status')}：{x.get('error')}）" for x in fs) if fs else "无"))
    od = d.get("offline_degraded_sources") or []
    if od:
        lines.append("- 离线降级读取（不联网、不更新指纹/成功时间）：" + "；".join(f"`{x.get('source_id')}`" for x in od))
    ls = d.get("last_success_by_source") or []
    lines.append("- 最近成功时间：" + ("；".join(f"`{x.get('source_id')}`={x.get('last_success_at') or '从未成功'}" for x in ls) if ls else "无"))
    lim = d.get("limits") or {}
    lines.append(f"- 限制：单次下载≤{lim.get('max_bytes')} 字节；每来源条目≤{lim.get('max_entries_per_source')}；每轮新候选≤{lim.get('max_new_candidates_per_run')}；每来源新候选≤{lim.get('max_new_candidates_per_source')}；重定向≤{lim.get('max_redirects')}")
    lines.extend(["", "## 来源结果", "", "| 来源 | 状态 | HTTP | 变化/去重 | 新证据 | 候选 | 过期 | 最近成功时间 | 版本信号/条目 |", "|---|---|---|---|---|---|---|---|---|"])
    last_success_map = {x.get("source_id"): x.get("last_success_at") for x in ls}
    for r in log["source_results"]:
        sig_or_entries = ("；".join(r.get("signals") or []) or "—") if not r.get("source_type") else (f"解析{r.get('entries_parsed', 0)}/新增{r.get('entries_new', 0)}/去重{r.get('entries_deduped', 0)}/无关{r.get('entries_irrelevant', 0)}/线索{r.get('clues_pending_verification', 0)}/候选{r.get('candidates_created', 0)}")
        lines.append("| {sid} | {fs} | {hs} | {ct} | {ne} | {prop} | {exp} | {lsa} | {sig} |".format(
            sid=r.get("source_id", ""),
            fs=r.get("fetch_status", ""),
            hs=r.get("http_status", "—"),
            ct=r.get("change_type", "—"),
            ne=r.get("evidence_id", "—"),
            prop=r.get("proposal_id", "—"),
            exp=r.get("expired", "—"),
            lsa=last_success_map.get(r.get("source_id")) or "从未成功",
            sig=sig_or_entries,
        ))
    # 发现条目预览（保留日期与链接、标明处置）
    preview_rows = [(r.get("source_id"), e) for r in log["source_results"] for e in (r.get("new_entries_preview") or [])]
    if preview_rows:
        lines.extend(["", "## 本版本新增条目（日期/链接/处置）", "", "| 来源 | 日期 | 标题 | 链接 | 处置 |", "|---|---|---|---|---|"])
        for sid, e in preview_rows[:12]:
            lines.append(f"| {sid} | {e.get('published', 'unknown')} | {str(e.get('title', '')).replace('|', '/')[:100]} | {e.get('link', '')} | {e.get('disposition', '')} |")
    lines.extend(["", "## 候选", ""])
    if log["proposals"]:
        for p in log["proposals"]:
            lines.append(f"- `{p['proposal_id']}`：状态={p['status']}；验证={p['validation']}；冲突={p['conflict']}；规则={p['rule_id']}；证据={p['evidence_id']}")
    else:
        lines.append("- 无新候选（无新证据或已去重）。")
    if log.get("degraded_reasons"):
        lines.extend(["", "## 降级原因", ""] + [f"- {x}" for x in log["degraded_reasons"]])
    lines.extend(["", "## 说明", "", "- 巡查只读取固定公开地址；不发送本地信息；不自动改规则或项目；不注册任务。", "- 合成示例与真实证据分开存放；合成结果不代表真实来源。"])
    return "\n".join(lines) + "\n"


def next_minor_version(ver: str) -> str:
    m = re.fullmatch(r"v(\d+)\.(\d+)\.(\d+)", ver.strip())
    if not m:
        return "v1.1.0"
    major, minor, patch = map(int, m.groups())
    return f"v{major}.{minor + 1}.{patch}"


def find_proposal(pid: str) -> tuple[dict[str, Any], dict[str, Any], dict[str, Path]]:
    for mode in ("real", "synthetic"):
        mp = mode_paths(mode)
        store = load_json(mp["proposals"], {"items": []})
        for p in store.get("items", []):
            if p.get("proposal_id") == pid:
                return p, store, mp
    raise KeyError(f"未找到候选: {pid}")


def _parse_iso_date(value: Any) -> date | None:
    if not value:
        return None
    try:
        return date.fromisoformat(str(value)[:10])
    except Exception:
        return None


def approval_validation_reasons(proposal: dict[str, Any]) -> list[str]:
    """批准前复核（D2/D5）：汇总全部阻断原因，不因合成标记而掩盖过期/阻断/验证失败。"""
    reasons: list[str] = []
    mode = str(proposal.get("mode") or "real")
    if proposal.get("real") is not True or proposal.get("mode") != "real":
        reasons.append("SYNTHETIC_NOT_APPROVABLE：合成示例候选不得进入真实规则回流")
    if proposal.get("status") != "待复核":
        reasons.append(f"STATUS_NOT_APPROVABLE：当前状态 {proposal.get('status')}，只有待复核且验证通过的候选可批准")
    if (proposal.get("validation") or {}).get("status") != "通过":
        reasons.append("VALIDATION_FAILED：验证未通过，禁止批准")
    cc = proposal.get("conflict_check") or {}
    if cc.get("forbidden_claim_hits"):
        reasons.append("CONFLICT_BLOCKED：命中禁用口径/冲突，禁止批准")
    if proposal.get("cross_evidence_conflicts") or cc.get("cross_evidence_conflicts"):
        reasons.append("CROSS_EVIDENCE_CONTRADICTION：存在跨证据主张矛盾，禁止批准")
    today = today_local()
    if cc.get("expired") is True:
        reasons.append("SOURCE_EXPIRED：候选生成时来源已过期")
    src_exp = _parse_iso_date(proposal.get("source_expires_at") or cc.get("source_expires_at"))
    if src_exp and src_exp < today:
        reasons.append(f"SOURCE_EXPIRED_AT_APPROVAL：来源复审日期 {src_exp.isoformat()} 已过")
    # 复核证据库中的证据有效期与真实联网取证标记（D2）
    mp = mode_paths(mode if mode in ("real", "synthetic") else "real")
    ev_store = load_json(mp["evidence"], {"items": []})
    ev = next((x for x in ev_store.get("items", []) if x.get("evidence_id") == proposal.get("evidence_id")), None)
    if ev is None:
        reasons.append("EVIDENCE_MISSING：找不到对应证据")
    else:
        if ev.get("expired") is True:
            reasons.append("EVIDENCE_EXPIRED：证据已标记过期")
        ev_exp = _parse_iso_date(ev.get("expires_at"))
        if ev_exp and ev_exp < today:
            reasons.append(f"EVIDENCE_EXPIRED_AT_APPROVAL：证据有效期 {ev_exp.isoformat()} 已过")
        if mode == "real" and ev.get("network_used") is not True:
            reasons.append("EVIDENCE_NOT_NETWORK_VERIFIED：真实候选证据并非实际联网取证")
    if mode == "real" and proposal.get("network_verified") is False:
        reasons.append("EVIDENCE_NOT_NETWORK_VERIFIED：候选标记为非实际联网取证")
    # 20-1 退修（P2-1）：发现条目链接合法性纳入批准前复核（纵深防御，即使旧数据绕过创建门禁也阻断）
    de = proposal.get("discovery_entry")
    if isinstance(de, dict) and de.get("link_allowed") is False:
        reasons.append(f"ENTRY_LINK_NOT_ALLOWED：发现条目链接未通过许可校验（{de.get('link_note') or '链接不合法'}），禁止批准")
    if ev is not None and ev.get("entry_link_allowed") is False:
        reasons.append(f"ENTRY_LINK_NOT_ALLOWED：证据记录的条目链接未通过许可校验（{ev.get('entry_link_note') or '链接不合法'}），禁止批准")
    hv = proposal.get("human_verification") or {}
    if hv.get("required") is True and hv.get("attested") is not True:
        reasons.append("HUMAN_VERIFICATION_REQUIRED：发现条目须人工审证并显式 --human-verified 确认后方可批准")
    return list(dict.fromkeys(reasons))


def approve_proposal(pid: str, reviewer: str, note: str, decision: str = "批准", human_verified: bool = False) -> dict[str, Any]:
    init_storage()
    if not reviewer or not reviewer.strip():
        raise ValueError("REVIEWER_REQUIRED：必须显式给出复核人，禁止无审批自动改规则")
    if decision not in ("批准", "拒绝"):
        raise ValueError("DECISION_INVALID：只支持 批准/拒绝")
    proposal, store, mp = find_proposal(pid)
    if human_verified and isinstance(proposal.get("human_verification"), dict) and proposal["human_verification"].get("required") is True:
        proposal["human_verification"].update({"attested": True, "attested_by": reviewer, "attested_at": now_iso()})
        proposal.setdefault("audit", []).append({"at": now_iso(), "action": "人工审证确认", "by": reviewer, "note": note})
    approvals = load_json(APPROVALS_PATH, {"approvals": [], "rollbacks": []})
    reasons = approval_validation_reasons(proposal)
    if reasons:
        # 批准/拒绝前复核阻断：留痕到审批记录；真实待复核候选在待复核期间到期的，标记失效且不得批准
        expiry_codes = ("SOURCE_EXPIRED", "SOURCE_EXPIRED_AT_APPROVAL", "EVIDENCE_EXPIRED", "EVIDENCE_EXPIRED_AT_APPROVAL")
        if proposal.get("real") is True and proposal.get("status") == "待复核" and any(any(r.startswith(c) for c in expiry_codes) for r in reasons):
            proposal["status"] = "已失效（批准时复核阻断）"
            proposal.setdefault("blocking_reasons", []).extend(reasons)
            proposal.setdefault("conflict_check", {})["expired"] = True
            proposal.setdefault("review", {})["status"] = "批准时复核阻断（已过期/失效）"
            proposal.setdefault("audit", []).append({
                "at": now_iso(), "action": "批准时复核阻断（过期/失效，未改规则）", "by": reviewer, "reasons": reasons,
            })
            store["updated_at"] = now_iso()
            write_json(mp["proposals"], store)
            mark_inbox_status("real", pid, "已失效（批准时复核阻断）")
        approvals.setdefault("approval_denials", []).append({
            "at": now_iso(), "proposal_id": pid, "requested_decision": decision,
            "reviewer": reviewer, "note": note, "reasons": reasons,
        })
        approvals["updated_at"] = now_iso()
        write_json(APPROVALS_PATH, approvals)
        raise ValueError("APPROVAL_BLOCKED: " + " | ".join(reasons))

    if decision == "拒绝":
        proposal["status"] = "已拒绝（人工复核）"
        proposal["review"] = {"status": "已拒绝", "reviewer": reviewer, "reviewed_at": now_iso(), "note": note}
        proposal["approval"] = {"status": "未批准", "approved_by": reviewer, "approved_at": now_iso(), "note": note, "applied_version": None}
        proposal.setdefault("audit", []).append({"at": now_iso(), "action": "人工拒绝", "by": reviewer, "note": note})
        store["updated_at"] = now_iso()
        write_json(mp["proposals"], store)
        approvals.setdefault("approvals", []).append({"at": now_iso(), "proposal_id": pid, "decision": "拒绝", "reviewer": reviewer, "note": note})
        write_json(APPROVALS_PATH, approvals)
        return {"ok": True, "decision": "拒绝", "proposal_id": pid}

    rules = load_json(RULES_PATH)
    old_version = rules.get("rules_version", "v1.0.0")
    new_version = next_minor_version(old_version)
    rule = copy.deepcopy(proposal["rule_change"]["rule"])
    # 防御：规则id不得冲突；若冲突则拼接版本后缀
    existing_ids = {r.get("id") for r in rules.get("rules", [])}
    if rule["id"] in existing_ids:
        rule["id"] = f"{rule['id']}-{new_version.replace('.', '')}"
    rule["source_evidence"] = proposal.get("evidence_id", "")
    rule["approved_by"] = reviewer
    rule["approved_at"] = now_iso()
    rule["applied_version"] = new_version

    # 回滚快照：规则 + 所有将被修改的项目配置
    rollback_id = f"RB-{stamp()}-{pid}"
    rb_dir = EVID_EVOL / "回滚快照" / rollback_id
    rb_dir.mkdir(parents=True, exist_ok=True)
    before_rules_path = rb_dir / "规则集_前.json"
    shutil.copy2(RULES_PATH, before_rules_path)
    before_projects: dict[str, str] = {}
    for impact in proposal["impact"]["projects"]:
        pj = impact["project_id"]
        cfg_path = PROJECTS_DIR / pj / "项目配置.json"
        if not cfg_path.exists():
            continue
        dst = rb_dir / f"项目配置_{pj}_前.json"
        shutil.copy2(cfg_path, dst)
        before_projects[pj] = sha256_file(cfg_path)
    manifest = {
        "rollback_id": rollback_id,
        "created_at": now_iso(),
        "proposal_id": pid,
        "rules_version_before": old_version,
        "rules_version_applied": new_version,
        "before_rules_sha256": sha256_file(before_rules_path),
        "before_project_config_sha256": before_projects,
        "files": {
            "rules_snapshot": rel(before_rules_path),
            "project_snapshots": {pj: rel(rb_dir / f"项目配置_{pj}_前.json") for pj in before_projects},
        },
    }
    write_json(rb_dir / "manifest.json", manifest)

    # 应用到版本化规则
    rules.setdefault("rules", []).append(rule)
    rules["rules_version"] = new_version
    rules["updated_at"] = now_iso()
    # D6：规则历史不覆盖既有版本文件；每次批准另写批次快照，基础版本文件仅在不存在时创建
    hist_base = RULES_HISTORY / f"规则集_{new_version}.json"
    hist_batch = RULES_HISTORY / f"规则集_{new_version}_{stamp()}_{pid}.json"
    history_action = "base_created" if not hist_base.exists() else "batch_appended_base_preserved"
    hist_file = hist_base if history_action == "base_created" else hist_batch
    rules.setdefault("changelog", []).append({
        "version": new_version,
        "at": now_iso(),
        "action": "人工批准回流",
        "proposal_id": pid,
        "evidence_id": proposal.get("evidence_id"),
        "reviewer": reviewer,
        "note": note,
        "rule_id": rule["id"],
        "history_file": rel(hist_file),
        "history_action": history_action,
        "summary": "新增外部观察规则；仅作参考与复审触发，不改变默认关闭、运行行为或验收判据",
    })
    write_json(RULES_PATH, rules)
    # 批次快照始终追加写入；既有同名版本基础历史（如上一轮回滚前的 v1.1.0）绝不覆盖
    write_json(hist_batch, rules)
    if history_action == "base_created":
        write_json(hist_base, rules)

    # 回流到项目（仅元数据登记外部观察项，不改运行开关/行为）
    applied_projects = []
    for impact in proposal["impact"]["projects"]:
        pj = impact["project_id"]
        cfg_path = PROJECTS_DIR / pj / "项目配置.json"
        cfg = load_json(cfg_path)
        if cfg is None:
            continue
        cfg["rules_version"] = new_version
        cfg.setdefault("external_watch", []).append({
            "rule_id": rule["id"],
            "rule_version": new_version,
            "title": rule["title"],
            "status": "外部观察-仅参考",
            "evidence_id": proposal.get("evidence_id"),
            "source_url": proposal.get("source_url"),
            "added_by": f"人工批准:{reviewer}",
            "added_at": now_iso(),
            "next_review": rule.get("next_review"),
            "expires_at": rule.get("expires_at"),
            "runtime_change": False,
            "applies_to_runtime": False,
            "note": "仅作外部参考与复审触发，不改变默认关闭、运行行为或验收判据。",
        })
        cfg["updated_at"] = now_iso()
        write_json(cfg_path, cfg)
        applied_projects.append({"project_id": pj, "config_sha256_after": sha256_file(cfg_path), "rules_version": new_version, "runtime_enabled": bool((cfg.get("runtime") or {}).get("enabled", False))})

    # 更新候选与审批记录
    proposal["status"] = "已批准并回流"
    proposal["review"] = {"status": "已批准", "reviewer": reviewer, "reviewed_at": now_iso(), "note": note}
    proposal["approval"] = {"status": "已批准", "approved_by": reviewer, "approved_at": now_iso(), "note": note, "applied_version": new_version, "history_file": rel(hist_file), "history_action": history_action}
    proposal["project_updates"] = applied_projects
    proposal["rollback_id"] = rollback_id
    proposal["applied_at"] = now_iso()
    proposal.setdefault("audit", []).append({"at": now_iso(), "action": "人工批准并回流", "by": reviewer, "note": note, "version": new_version, "rule_id": rule["id"]})
    store["updated_at"] = now_iso()
    write_json(mp["proposals"], store)

    # 同步收件箱状态
    inbox = load_json(INBOX_PATH, {"items": []})
    for it in inbox.get("items", []):
        if it.get("linked_proposal") == pid:
            it["status"] = "已批准并回流 " + new_version
            it["updated_at"] = now_iso()
    inbox["updated_at"] = now_iso()
    write_json(INBOX_PATH, inbox)

    record = {
        "at": now_iso(),
        "proposal_id": pid,
        "decision": "批准",
        "reviewer": reviewer,
        "note": note,
        "rules_version_before": old_version,
        "rules_version_after": new_version,
        "rule_id": rule["id"],
        "evidence_id": proposal.get("evidence_id"),
        "history_file": rel(hist_file),
        "history_action": history_action,
        "rollback_id": rollback_id,
        "applied_projects": [x["project_id"] for x in applied_projects],
        "rules_sha256_after": sha256_file(RULES_PATH),
        "project_config_sha256_after": {x["project_id"]: x["config_sha256_after"] for x in applied_projects},
        "runtime_enabled_after": {x["project_id"]: x["runtime_enabled"] for x in applied_projects},
    }
    approvals.setdefault("approvals", []).append(record)
    approvals["updated_at"] = now_iso()
    write_json(APPROVALS_PATH, approvals)

    apply_log = {
        "schema_version": "1.0",
        "action": "approve_and_apply",
        "at": now_iso(),
        "record": record,
        "manifest": manifest,
        "history_file": rel(hist_file),
        "history_action": history_action,
        "rule_added": rule,
        "applied_projects": applied_projects,
        "invariants": {"runtime_enabled_unchanged": all(not x["runtime_enabled"] for x in applied_projects)},
    }
    write_json(EVID_EVOL / f"回流记录_{stamp()}_{pid}.json", apply_log)
    return {"ok": True, "decision": "批准", "proposal_id": pid, "rules_version_after": new_version, "rule_id": rule["id"], "rollback_id": rollback_id, "applied_projects": [x["project_id"] for x in applied_projects]}


def rollback_rules(to_version: str, reviewer: str, note: str) -> dict[str, Any]:
    init_storage()
    if not reviewer or not reviewer.strip():
        raise ValueError("REVIEWER_REQUIRED：回滚同样需要显式复核人")
    if not note or not note.strip():
        raise ValueError("NOTE_REQUIRED：回滚必须填写原因")
    hist = RULES_HISTORY / f"规则集_{to_version}.json"
    if not hist.exists():
        raise FileNotFoundError(f"找不到规则历史版本: {hist}")
    approvals = load_json(APPROVALS_PATH, {"approvals": [], "rollbacks": []})
    # 找最近一次已应用的批准且 before_version == to_version
    candidate_records = [r for r in approvals.get("approvals", []) if r.get("decision") == "批准" and r.get("rules_version_before") == to_version and r.get("rollback_id")]
    if not candidate_records:
        raise ValueError(f"NO_APPLIED_RECORD_FOR_ROLLBACK：找不到从 {to_version} 回流的已批准记录")
    rec = candidate_records[-1]
    rollback_id = rec["rollback_id"]
    rb_dir = EVID_EVOL / "回滚快照" / rollback_id
    manifest = load_json(rb_dir / "manifest.json")
    if not manifest:
        raise FileNotFoundError(f"找不到回滚快照 manifest: {rb_dir}")
    current_rules = load_json(RULES_PATH)
    current_version = current_rules.get("rules_version")
    before_rules = rb_dir / "规则集_前.json"
    if sha256_file(before_rules) != manifest["before_rules_sha256"]:
        raise ValueError("ROLLBACK_SNAPSHOT_CORRUPT：回滚前规则快照哈希不符")
    if current_version != rec["rules_version_after"]:
        # 允许“上次回滚已恢复但未完成记录”的幂等恢复：版本已是目标版本，下面会用快照逐字节覆盖并严格校验哈希
        if current_version != to_version:
            raise ValueError(f"ROLLBACK_VERSION_MISMATCH：当前规则版本 {current_version} 与待回滚应用版本 {rec['rules_version_after']} 不一致")
    # 保存当前状态为“回滚前”快照用于审计
    rb_audit_dir = EVID_EVOL / "回滚审计" / f"{stamp()}_{rollback_id}"
    rb_audit_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(RULES_PATH, rb_audit_dir / f"规则集_回滚前_{current_version}.json")
    current_project_hashes = {}
    for pj in manifest.get("before_project_config_sha256", {}):
        cfg_path = PROJECTS_DIR / pj / "项目配置.json"
        current_project_hashes[pj] = sha256_file(cfg_path)
        shutil.copy2(cfg_path, rb_audit_dir / f"项目配置_{pj}_回滚前.json")

    # 恢复规则与项目到批准前状态：逐字节复制快照，确保哈希前后严格一致
    shutil.copy2(before_rules, RULES_PATH)
    restored_rules = load_json(RULES_PATH)
    restored_projects = {}
    for pj in manifest.get("before_project_config_sha256", {}):
        snap = rb_dir / f"项目配置_{pj}_前.json"
        shutil.copy2(snap, PROJECTS_DIR / pj / "项目配置.json")
        restored_projects[pj] = sha256_file(PROJECTS_DIR / pj / "项目配置.json")

    # 校验
    expected_rules_sha = manifest["before_rules_sha256"]
    after_rules_sha = sha256_file(RULES_PATH)
    expected_proj = manifest["before_project_config_sha256"]
    rollback_checks = {
        "rules_restored_hash_matches": after_rules_sha == expected_rules_sha,
        "project_configs_restored_hash_match": all(restored_projects.get(pj) == expected_proj.get(pj) for pj in expected_proj),
        "rules_version_restored": restored_rules.get("rules_version") == to_version,
    }
    if not all(rollback_checks.values()):
        raise RuntimeError(f"ROLLBACK_VERIFY_FAILED: {rollback_checks}")

    # 更新候选与审批/回滚记录
    proposal, store, mp = find_proposal(rec["proposal_id"])
    proposal["status"] = f"已回滚至 {to_version}"
    proposal.setdefault("audit", []).append({"at": now_iso(), "action": "撤销回滚", "by": reviewer, "note": note, "restored_version": to_version})
    proposal["rollback"] = {
        "at": now_iso(),
        "by": reviewer,
        "note": note,
        "restored_version": to_version,
        "rollback_id": rollback_id,
        "checks": rollback_checks,
    }
    store["updated_at"] = now_iso()
    write_json(mp["proposals"], store)

    inbox = load_json(INBOX_PATH, {"items": []})
    for it in inbox.get("items", []):
        if it.get("linked_proposal") == rec["proposal_id"]:
            it["status"] = f"已回滚至 {to_version}"
            it["updated_at"] = now_iso()
    inbox["updated_at"] = now_iso()
    write_json(INBOX_PATH, inbox)

    rb_record = {
        "at": now_iso(),
        "proposal_id": rec["proposal_id"],
        "reviewer": reviewer,
        "note": note,
        "from_version": rec["rules_version_after"],
        "observed_current_version": current_version,
        "to_version": to_version,
        "rollback_id": rollback_id,
        "checks": rollback_checks,
        "rules_sha256_after": after_rules_sha,
        "project_config_sha256_after": restored_projects,
        "project_config_sha256_before": current_project_hashes,
        "audit_snapshot_dir": rel(rb_audit_dir),
    }
    approvals.setdefault("rollbacks", []).append(rb_record)
    approvals["updated_at"] = now_iso()
    write_json(APPROVALS_PATH, approvals)
    rollback_log = {
        "schema_version": "1.0",
        "action": "rollback",
        "at": now_iso(),
        "record": rb_record,
        "manifest": manifest,
        "invariants": {"runtime_enabled_unchanged": all(not bool((load_json(PROJECTS_DIR / pj / "项目配置.json").get("runtime") or {}).get("enabled", False)) for pj in restored_projects)},
    }
    write_json(EVID_EVOL / f"回滚记录_{stamp()}_{rec['proposal_id']}.json", rollback_log)
    return {"ok": True, "from_version": current_version, "to_version": to_version, "proposal_id": rec["proposal_id"], "checks": rollback_checks, "rules_sha256_after": after_rules_sha}


def status_summary() -> dict[str, Any]:
    rules = load_json(RULES_PATH, {})
    approvals = load_json(APPROVALS_PATH, {})
    out: dict[str, Any] = {
        "rules_version": rules.get("rules_version"),
        "rule_ids": [r.get("id") for r in rules.get("rules", [])],
        "projects": {},
    }
    for d in sorted(PROJECTS_DIR.iterdir()):
        cfg_path = d / "项目配置.json"
        if d.is_dir() and cfg_path.exists():
            cfg = load_json(cfg_path)
            out["projects"][d.name] = {
                "review_flow_enabled": cfg.get("review_flow_enabled"),
                "runtime_enabled": bool((cfg.get("runtime") or {}).get("enabled")),
                "rules_version": cfg.get("rules_version"),
                "external_watch_count": len(cfg.get("external_watch", [])),
            }
    for mode in ("real", "synthetic"):
        mp = mode_paths(mode)
        ev = load_json(mp["evidence"], {"items": []})
        pr = load_json(mp["proposals"], {"items": []})
        out[mode] = {
            "evidence_count": len(ev.get("items", [])),
            "proposal_count": len(pr.get("items", [])),
            "proposals": [{"id": p.get("proposal_id"), "status": p.get("status"), "validation": p.get("validation", {}).get("status")} for p in pr.get("items", [])],
            "discovery_entries_count": len(load_json(mp["entries"], {"items": []}).get("items", [])),
            "pending_verification_count": sum(1 for e in load_json(mp["entries"], {"items": []}).get("items", []) if e.get("human_verification") == "待人工审证"),
        }
    health = load_json(HEALTH_PATH, {"sources": {}})
    out["last_success_by_source"] = {sid: rec.get("last_success_at") for sid, rec in (health.get("sources") or {}).items()}
    out["approvals_count"] = len(approvals.get("approvals", []))
    out["rollbacks_count"] = len(approvals.get("rollbacks", []))
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="持续演进巡查程序（离线可搬迁、单次无交互、不自动改规则）")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("patrol", help="无交互单次巡查（默认真实固定公开地址；合成示例分开）")
    p.add_argument("--once", action="store_true", help="必须显式指定单次巡查；本程序不提供常驻/注册任务")
    p.add_argument("--mode", choices=["real", "synthetic"], default="real")
    p.add_argument("--offline", action="store_true", help="显式离线降级：不联网，只读最近成功快照")
    p.add_argument("--log-dir", default=None, help="日志目录（默认 records/巡查日志）")
    p.add_argument("--quiet", action="store_true")

    p = sub.add_parser("approve", help="人工复核批准后回流到版本化规则与项目（必须显式复核人）")
    p.add_argument("proposal_id")
    p.add_argument("--reviewer", required=True)
    p.add_argument("--note", default="")
    p.add_argument("--decision", choices=["批准", "拒绝"], default="批准")
    p.add_argument("--human-verified", action="store_true", help="发现条目候选的人工审证确认（仍须显式复核人；不会自动批准）")

    p = sub.add_parser("rollback", help="撤销回滚到历史规则版本与项目配置（必须显式复核人与原因）")
    p.add_argument("--to", required=True, dest="to_version")
    p.add_argument("--reviewer", required=True)
    p.add_argument("--note", required=True)

    p = sub.add_parser("status", help="查看当前规则版本、项目、证据与候选状态")
    p.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    try:
        if args.cmd == "patrol":
            if not args.once:
                print("[拒绝] 只支持单次巡查：请加 --once；不注册定时任务、不常驻。", file=sys.stderr)
                return 2
            cmd_text = "python 核心/演进巡查.py patrol --once --mode " + args.mode + (" --offline" if args.offline else "")
            log_dir = Path(args.log_dir) if args.log_dir else None
            log = patrol_once(mode=args.mode, offline=args.offline, log_dir=log_dir, command_text=cmd_text)
            if not args.quiet:
                s = log["summary"]
                print(f"[巡查] {log['label']} | 联网={log['network_used']} 降级={log['degraded']} | 新证据={s['new_evidence']} 去重={s['deduped']} 候选={s['proposals_created']} 阻断={s['proposals_blocked']} | 规则未改={not log['invariants']['rule_changed_by_patrol']} 项目未改={not log['invariants']['project_changed_by_patrol']}")
                dg = log.get("digest") or {}
                print(f"  [摘要] 待复核候选={dg.get('pending_review_count')} 待人工审证条目={dg.get('pending_verification_count')} 过期来源={len(dg.get('expired_sources') or [])} 失败来源={len(dg.get('failed_sources') or [])} 新条目={s.get('entries_new', 0)} 条目去重={s.get('entries_deduped', 0)} 无关={s.get('entries_irrelevant', 0)} 候选限额截留={s.get('candidates_limited', 0)}")
                if dg.get("expired_sources"):
                    print("  过期来源: " + "；".join(f"{x.get('source_id')}({x.get('expires_at')})" for x in dg["expired_sources"]))
                if dg.get("failed_sources"):
                    print("  失败来源: " + "；".join(f"{x.get('source_id')}({x.get('fetch_status')})" for x in dg["failed_sources"]))
                print("  最近成功: " + "；".join(f"{x.get('source_id')}={x.get('last_success_at') or '从未成功'}" for x in (dg.get("last_success_by_source") or [])))
                for r in log["source_results"]:
                    print(f"  - {r['source_id']}: {r.get('fetch_status')} | {r.get('change_type','')} | ev={r.get('evidence_id','—')} | prop={r.get('proposal_id','—')} | expired={r.get('expired','—')}")
                    for e in (r.get("new_entries_preview") or [])[:3]:
                        print(f"      · {e.get('published')} | {str(e.get('title',''))[:70]} | {e.get('link')} | {e.get('disposition')}")
                print(f"  日志: {log['log_json']}；可读摘要: {log['log_md']}")
            return 0
        if args.cmd == "approve":
            res = approve_proposal(args.proposal_id, args.reviewer, args.note, args.decision, human_verified=args.human_verified)
            print(f"[approve] {res}")
            return 0
        if args.cmd == "rollback":
            res = rollback_rules(args.to_version, args.reviewer, args.note)
            print(f"[rollback] {res}")
            return 0
        if args.cmd == "status":
            st = status_summary()
            if args.json:
                print(json.dumps(st, ensure_ascii=False, indent=2))
            else:
                print(f"规则版本: {st['rules_version']}；规则: {', '.join(st['rule_ids'])}")
                for k, v in st["projects"].items():
                    print(f"  {k}: review={v['review_flow_enabled']} runtime={v['runtime_enabled']} rules={v['rules_version']} watch={v['external_watch_count']}")
                print(f"真实证据={st['real']['evidence_count']} 真实候选={st['real']['proposal_count']}；合成证据={st['synthetic']['evidence_count']} 合成候选={st['synthetic']['proposal_count']}；批准={st['approvals_count']} 回滚={st['rollbacks_count']}")
            return 0
    except Exception as e:
        print(f"[错误] {type(e).__name__}: {e}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())