"""3つの架空サイトのページを書き出す、教材用の小さな CMS（main：脆弱性のある構成）。

実在の CMS 製品の再現ではありません。公表された構造（Webサイトを更新するシステムの脆弱性を
悪用した不正アクセスで、トップページからリンクされたページが外部サイトへ誘導する内容に
書き換えられた）を、手元で確かめるために自作した最小構成です。
"""
import hashlib
import html
import json
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

DATABASE_URL = os.environ["DATABASE_URL"]
SITES_ROOT = Path(os.environ.get("SITES_ROOT", "/srv/sites"))
SEED = json.loads((Path(__file__).parent / "seed_pages.json").read_text(encoding="utf-8"))
SITE_NAMES = {"college": "デモ短期大学", "univ": "デモ大学", "corp": "学校法人デモ学園"}


class PageIn(BaseModel):
    site: str = Field(min_length=1, max_length=64)
    path: str = Field(min_length=1, max_length=200)
    title: str = Field(min_length=1, max_length=120)
    body_html: str = Field(min_length=1, max_length=20000)


def render_page(site: str, title: str, body_html: str) -> str:
    """ページの共通の枠に、題（エスケープする）と本文（編集者が書いた HTML）を入れる。"""
    site_name = html.escape(SITE_NAMES.get(site, site))
    return (
        "<!doctype html>\n<html lang=\"ja\">\n<head>\n<meta charset=\"utf-8\">\n"
        f"<title>{html.escape(title)}｜{site_name}</title>\n</head>\n<body>\n"
        f"<header><p>{site_name}（教材用の架空サイト）</p></header>\n"
        f"<main>\n<h1>{html.escape(title)}</h1>\n{body_html}\n</main>\n"
        "<footer><p>このページは教材用の架空データです。</p></footer>\n</body>\n</html>\n"
    )


def lookup_editor(authorization: Optional[str]) -> Optional[dict]:
    """Authorization: Bearer <token> から有効な編集者を探す。見つからなければ None。"""
    if not authorization:
        return None
    scheme, _, token = authorization.partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not token:
        return None
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT editor_id, display_name, site_id FROM lab_editors WHERE token_sha256 = %s AND active",
            (digest,),
        )
        row = cur.fetchone()
    if row is None:
        return None
    return {"editor_id": row[0], "display_name": row[1], "site_id": row[2]}


def publish_seed() -> None:
    """初期ページを公開領域に書き出す（まだ無いものだけ）。"""
    for page in SEED:
        target = SITES_ROOT / page["site"] / page["path"]
        if target.exists():
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(render_page(page["site"], page["title"], page["body_html"]), encoding="utf-8")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    publish_seed()
    yield


app = FastAPI(title="Demo Site CMS", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


@app.get("/cms/ready")
def ready():
    return {"status": "ok", "service": "jusnity-lab-d189-cms", "variant": "vulnerable-main", "sites": sorted(SITE_NAMES)}


@app.get("/cms/api/me")
def me(authorization: Optional[str] = Header(default=None)):
    editor = lookup_editor(authorization)
    if editor is None:
        raise HTTPException(status_code=401, detail="editor_auth_required")
    return editor


@app.put("/cms/api/pages")
def save_page(page: PageIn, authorization: Optional[str] = Header(default=None)):
    # 欠陥（層1）：編集者の確認は「更新者の名前を返す」ためだけに使い、無い・不正でも保存を続ける。
    editor = lookup_editor(authorization)
    # 欠陥（層2）：どのサイトの編集者か・保存先がそのサイトの中かを確かめず、そのまま連結する。
    target = SITES_ROOT / page.site / page.path
    # 欠陥（層3）：本文の HTML を検査せずに書き出す（自動で外部へ移る記述もそのまま公開される）。
    # 欠陥（層4）：書き出した内容の控え・照合・記録が無く、CMS を通らない書き換えにも気付けない。
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_page(page.site, page.title, page.body_html), encoding="utf-8")
    return {"saved": f"{page.site}/{page.path}", "updated_by": editor["display_name"] if editor else None}
