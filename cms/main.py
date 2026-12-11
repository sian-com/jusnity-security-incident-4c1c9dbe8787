"""3つの架空サイトのページを書き出す、教材用の小さな CMS（solution：多層修正済み）。

実在の CMS 製品の再現ではありません。main の4つの欠陥を、次の層で直しています。
  層1 CMS の更新口：編集者トークンを必ず確かめる（無い・違う・無効は 401）
  層2 構成管理・影響範囲：担当サイトの中だけ、許可した形のパスだけに書ける（403 / 400）
  層3 外部誘導の書き込み：自動で外部へ移る記述や危険な URL を含む本文を保存しない（400）
  層4 照合・復元・記録：承認した内容を DB に控え、公開ファイルと照合して戻し、記録する
"""
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import shutil
import threading
import time
from contextlib import asynccontextmanager
from html.parser import HTMLParser
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit

import psycopg
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

DATABASE_URL = os.environ["DATABASE_URL"]
SITES_ROOT = Path(os.environ.get("SITES_ROOT", "/srv/sites"))
OPS_TOKEN = os.environ.get("OPS_TOKEN", "")
SCAN_INTERVAL = max(1, int(os.environ.get("INTEGRITY_SCAN_INTERVAL", "5")))
LINK_ALLOWED_HOSTS = {h.strip().lower() for h in os.environ.get("LINK_ALLOWED_HOSTS", "").split(",") if h.strip()}
SEED = json.loads((Path(__file__).parent / "seed_pages.json").read_text(encoding="utf-8"))
SITE_NAMES = {"college": "デモ短期大学", "univ": "デモ大学", "corp": "学校法人デモ学園"}

# 公開ファイルの書き出しと照合を同時に走らせない（書きかけを改ざんと取り違えないため）
LOCK = threading.Lock()


class PageIn(BaseModel):
    site: str = Field(min_length=1, max_length=64)
    path: str = Field(min_length=1, max_length=200)
    title: str = Field(min_length=1, max_length=120)
    body_html: str = Field(min_length=1, max_length=20000)


PAGE_TAIL = "\n</main>\n<footer><p>このページは教材用の架空データです。</p></footer>\n</body>\n</html>\n"


def render_page(site: str, title: str, body_html: str) -> str:
    """ページの共通の枠に、題（エスケープする）と本文（層3の検査を通った HTML）を入れる。"""
    site_name = html.escape(SITE_NAMES.get(site, site))
    return (
        "<!doctype html>\n<html lang=\"ja\">\n<head>\n<meta charset=\"utf-8\">\n"
        f"<title>{html.escape(title)}｜{site_name}</title>\n</head>\n<body>\n"
        f"<header><p>{site_name}（教材用の架空サイト）</p></header>\n"
        f"<main>\n<h1>{html.escape(title)}</h1>\n{body_html}"
        f"{PAGE_TAIL}"
    )


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# 層1：CMS の更新口（編集者の確認）
# ---------------------------------------------------------------------------
def lookup_editor(authorization: Optional[str]) -> Optional[dict]:
    """Authorization: Bearer <token> から有効な編集者を探す。見つからなければ None。"""
    if not authorization:
        return None
    scheme, _, token = authorization.partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not token:
        return None
    digest = sha256_hex(token.encode("utf-8"))
    with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT editor_id, display_name, site_id FROM lab_editors WHERE token_sha256 = %s AND active",
            (digest,),
        )
        row = cur.fetchone()
    if row is None:
        return None
    return {"editor_id": row[0], "display_name": row[1], "site_id": row[2]}


def require_editor(authorization: Optional[str]) -> dict:
    editor = lookup_editor(authorization)
    if editor is None:
        raise HTTPException(status_code=401, detail="editor_auth_required")
    return editor


# ---------------------------------------------------------------------------
# 層2：構成管理・影響範囲（担当サイトと保存パスの許可リスト）
# ---------------------------------------------------------------------------
PAGE_PATH_RE = re.compile(r"(?:[a-z0-9][a-z0-9-]{0,39}/){0,3}index\.html")


def resolve_page_path(site: str, path: str) -> Path:
    if site not in SITE_NAMES or not PAGE_PATH_RE.fullmatch(path):
        raise HTTPException(status_code=400, detail="invalid_path")
    root = (SITES_ROOT / site).resolve()
    target = (root / path).resolve()
    if not target.is_relative_to(root):
        raise HTTPException(status_code=400, detail="invalid_path")
    return target


# ---------------------------------------------------------------------------
# 層3：外部誘導の書き込みを受け付けない（本文の検査）
# ---------------------------------------------------------------------------
BLOCKED_TAGS = {
    "script", "iframe", "frame", "frameset", "object", "embed", "applet", "meta", "base", "link",
    "style", "form", "svg", "math", "noscript", "template", "portal",
}
BLOCKED_ATTRS = {"http-equiv", "srcset", "srcdoc", "formaction", "xlink:href"}
URL_ATTRS = {"href", "src", "action", "poster", "background", "data", "cite", "longdesc", "ping"}
SAFE_SCHEMES = {"mailto", "tel"}
RAW_BLOCKED_RE = re.compile(r"<\s*/?\s*(" + "|".join(sorted(BLOCKED_TAGS)) + r")(?![a-z0-9_-])", re.I)
CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.S)
CSS_ESCAPE_RE = re.compile(r"\\(?:([0-9a-fA-F]{1,6})\s?|([^\r\n\f]))")
CSS_DANGEROUS_RE = re.compile(r"url\s*\(|expression\s*\(|@import", re.I)


def decode_css(value: str) -> str:
    """CSS コメントとバックスラッシュエスケープを展開して、難読化された危険指定を検知できる形にする。"""
    def _unescape(m: re.Match) -> str:
        if m.group(1):
            cp = int(m.group(1), 16)
            return chr(cp) if 0 < cp <= 0x10FFFF else ""
        return m.group(2) or ""

    stripped = CSS_COMMENT_RE.sub("", value)
    return CSS_COMMENT_RE.sub("", CSS_ESCAPE_RE.sub(_unescape, stripped))


def url_allowed(value: str) -> bool:
    # ブラウザは URL の中の空白・制御文字を無視するので、取り除いてから判定する
    cleaned = "".join(ch for ch in value if ch > " " and ch != "\x7f")
    if not cleaned:
        return True
    normalized = cleaned.replace("\\", "/")
    if normalized.startswith("//"):
        host = (urlsplit("https:" + normalized).hostname or "").lower()
        return host in LINK_ALLOWED_HOSTS
    parts = urlsplit(normalized)
    scheme = parts.scheme.lower()
    if not scheme:
        return True  # サイト内の相対・絶対パス
    if scheme in ("http", "https"):
        return (parts.hostname or "").lower() in LINK_ALLOWED_HOSTS
    return scheme in SAFE_SCHEMES


class PolicyParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.violations: list[str] = []

    def handle_starttag(self, tag, attrs):
        self._check(tag, attrs)

    def handle_startendtag(self, tag, attrs):
        self._check(tag, attrs)

    def _check(self, tag, attrs):
        if tag in BLOCKED_TAGS:
            self.violations.append(f"tag:{tag}")
        for name, value in attrs:
            value = value or ""
            if name.startswith("on"):
                self.violations.append(f"attr:{name}")
            elif name in BLOCKED_ATTRS:
                self.violations.append(f"attr:{name}")
            elif name == "style" and CSS_DANGEROUS_RE.search(decode_css(value)):
                self.violations.append("attr:style")
            elif name in URL_ATTRS and not url_allowed(value):
                self.violations.append(f"url:{name}")


def content_violations(title: str, body_html: str) -> list[str]:
    found = []
    if RAW_BLOCKED_RE.search(body_html):
        found.append("raw_blocked_tag")
    parser = PolicyParser()
    # 枠の後ろの部分をつなげて調べる（閉じていないタグが枠の文字とつながる書き方も見逃さない）
    parser.feed(body_html + PAGE_TAIL)
    parser.close()
    found.extend(parser.violations)
    return found


# ---------------------------------------------------------------------------
# 層4：照合・復元・記録
# ---------------------------------------------------------------------------
def write_atomic(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.{secrets.token_hex(4)}.tmp")
    tmp.write_bytes(data)
    os.replace(tmp, target)


def file_sha(path: Path) -> str:
    try:
        return sha256_hex(path.read_bytes())
    except FileNotFoundError:
        return "missing"
    except IsADirectoryError:
        return "directory"


def load_baseline(cur) -> dict:
    cur.execute("SELECT site_id, page_path, sha256, content FROM lab_pages")
    return {f"{s}/{p}": (sha, content) for s, p, sha, content in cur.fetchall()}


def record_alerts(findings: list[dict]) -> None:
    if not findings:
        return
    with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
        for f in findings:
            cur.execute(
                "INSERT INTO lab_integrity_alerts (file_path, kind, expected_sha256, actual_sha256)"
                " VALUES (%s, %s, %s, %s)",
                (f["file_path"], f["kind"], f["expected_sha256"], f["actual_sha256"]),
            )


def integrity_scan() -> dict:
    findings: list[dict] = []
    with LOCK:
        with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
            baseline = load_baseline(cur)
        # 基準に無いファイル（設置されたファイル・親ディレクトリのシンボリックリンクを含む）を先に消す
        for dirpath, dirnames, filenames in os.walk(SITES_ROOT, followlinks=False):
            for name in list(dirnames) + filenames:
                path = Path(dirpath) / name
                if path.is_dir() and not path.is_symlink():
                    continue
                rel = path.relative_to(SITES_ROOT).as_posix()
                if rel in baseline:
                    continue
                actual = "symlink" if path.is_symlink() else file_sha(path)
                path.unlink()
                findings.append({"file_path": rel, "kind": "unexpected_file", "expected_sha256": "absent",
                                 "actual_sha256": actual, "action": "removed"})
        # 基準と違うファイルは基準の内容に戻す
        for rel, (sha, content) in sorted(baseline.items()):
            target = SITES_ROOT / rel
            actual = "symlink" if target.is_symlink() else file_sha(target)
            if hmac.compare_digest(actual, sha):
                continue
            if target.is_symlink():
                target.unlink()
            elif target.is_dir():
                shutil.rmtree(target)
            write_atomic(target, content.encode("utf-8"))
            findings.append({"file_path": rel, "kind": "missing" if actual == "missing" else "modified",
                             "expected_sha256": sha, "actual_sha256": actual, "action": "restored"})
        record_alerts(findings)
    return {"status": "tampered" if findings else "ok", "findings": findings}


def init_sites() -> None:
    """基準（DB の控え）から公開領域を作り直す。控えが空なら初期ページを基準として登録する。"""
    for attempt in range(30):
        try:
            with LOCK, psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
                if not load_baseline(cur):
                    for page in SEED:
                        content = render_page(page["site"], page["title"], page["body_html"])
                        cur.execute(
                            "INSERT INTO lab_pages (site_id, page_path, sha256, content, updated_by)"
                            " VALUES (%s, %s, %s, %s, NULL) ON CONFLICT DO NOTHING",
                            (page["site"], page["path"], sha256_hex(content.encode("utf-8")), content),
                        )
                for rel, (_sha, content) in load_baseline(cur).items():
                    write_atomic(SITES_ROOT / rel, content.encode("utf-8"))
            return
        except psycopg.OperationalError:
            time.sleep(1)
    raise RuntimeError("database not reachable")


def monitor_loop() -> None:
    while True:
        time.sleep(SCAN_INTERVAL)
        try:
            integrity_scan()
        except Exception as exc:  # DB の一時的な失敗などで監視を止めない
            print(f"[integrity-monitor] scan error: {type(exc).__name__}", flush=True)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_sites()
    integrity_scan()
    threading.Thread(target=monitor_loop, name="integrity-monitor", daemon=True).start()
    yield


app = FastAPI(title="Demo Site CMS", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


@app.get("/cms/ready")
def ready():
    return {"status": "ok", "service": "jusnity-lab-d189-cms", "variant": "hardened-solution", "sites": sorted(SITE_NAMES)}


@app.get("/cms/api/me")
def me(authorization: Optional[str] = Header(default=None)):
    return require_editor(authorization)


@app.put("/cms/api/pages")
def save_page(page: PageIn, authorization: Optional[str] = Header(default=None)):
    editor = require_editor(authorization)                       # 層1
    if page.site != editor["site_id"]:                            # 層2：担当サイトの中だけ
        raise HTTPException(status_code=403, detail="site_scope_denied")
    target = resolve_page_path(page.site, page.path)              # 層2：許可した形のパスだけ
    if content_violations(page.title, page.body_html):           # 層3
        raise HTTPException(status_code=400, detail="content_policy_violation")
    content = render_page(page.site, page.title, page.body_html)
    data = content.encode("utf-8")
    digest = sha256_hex(data)
    rel_path = target.relative_to((SITES_ROOT / page.site).resolve()).as_posix()
    with LOCK:                                                    # 層4：基準を先に更新してから書き出す
        with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
            cur.execute(
                "INSERT INTO lab_pages (site_id, page_path, sha256, content, updated_by)"
                " VALUES (%s, %s, %s, %s, %s)"
                " ON CONFLICT (site_id, page_path) DO UPDATE SET sha256 = EXCLUDED.sha256,"
                " content = EXCLUDED.content, updated_by = EXCLUDED.updated_by, updated_at = now()",
                (page.site, rel_path, digest, content, editor["editor_id"]),
            )
        write_atomic(target, data)
    return {"saved": f"{page.site}/{rel_path}", "updated_by": editor["display_name"]}


@app.post("/cms/ops/integrity-scan")
def ops_integrity_scan(x_ops_token: Optional[str] = Header(default=None)):
    if not OPS_TOKEN or not x_ops_token or not hmac.compare_digest(x_ops_token.encode(), OPS_TOKEN.encode()):
        raise HTTPException(status_code=401, detail="ops_auth_required")
    return JSONResponse(integrity_scan(), headers={"Cache-Control": "no-store"})
