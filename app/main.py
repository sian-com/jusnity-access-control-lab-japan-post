"""教材用の法人向けポータル（送り状ラベル注文）デモ API — solution（多層修正済み）。

実在のサービスの実装を推定・再現したものではない。教材として選んだ2つの不備
（注文番号の差し替え・検索の絞り込み漏れ）を、アプリの認可・DB の行レベルセキュリティ・
追記専用のアクセス記録で塞いでいる。
"""
import csv
import hashlib
import io
import logging
import os
import re
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse, Response

DATABASE_URL = os.environ["DATABASE_URL"]
logger = logging.getLogger("lab_portal")
app = FastAPI(title="Lab Business Portal (label orders demo)", docs_url=None, redoc_url=None, openapi_url=None)

ORDER_NO_RE = re.compile(r"^LO-[0-9]{6}$")
MAX_QUERY_LEN = 64
NO_STORE = {"Cache-Control": "no-store"}

SUMMARY_COLUMNS = "order_no, label_kind, quantity, order_status, ordered_at, sender_company, sender_contact"
DETAIL_COLUMNS = (
    "order_no, tenant_id, label_kind, quantity, order_status, ordered_at, "
    "sender_company, sender_department, sender_contact, sender_postal_code, "
    "sender_address, sender_phone, sender_email"
)
CSV_FIELDS = [
    "order_no", "sender_company", "sender_department", "sender_contact",
    "sender_postal_code", "sender_address", "sender_phone", "sender_email",
]


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    logger.error("database error: sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"}, headers=NO_STORE)


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def authenticate_user(conn: psycopg.Connection, authorization: Optional[str]) -> Optional[dict]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    if not token or len(token) > 128:
        return None
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with conn.cursor() as cur:
        cur.execute("SELECT user_id, tenant_id FROM lab_users WHERE api_token_sha256 = %s", (token_hash,))
        return cur.fetchone()


def bind_tenant(conn: psycopg.Connection, tenant_id: int) -> None:
    """このトランザクションの間だけ、DB の行レベルセキュリティにテナントを伝える。"""
    with conn.cursor() as cur:
        cur.execute("SELECT set_config('app.tenant_id', %s, true)", (str(int(tenant_id)),))


def record_audit(conn, user: Optional[dict], action: str, target_ref: str, decision: str, returned_count: int) -> None:
    """発注元情報の中身・検索語・トークンは記録しない。誰が・何を・どの注文に・結果どうなったかだけを残す。"""
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO access_audit_logs (actor_user_id, actor_tenant_id, action, target_ref, decision, returned_count)
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (
                user["user_id"] if user else None,
                user["tenant_id"] if user else None,
                action,
                target_ref[:64],
                decision,
                returned_count,
            ),
        )
    conn.commit()


def deny_unauthenticated(conn, action: str, target_ref: str):
    conn.rollback()
    record_audit(conn, None, action, target_ref, "denied_unauthenticated", 0)
    raise HTTPException(status_code=401, detail="authentication_required", headers=NO_STORE)


def deny_not_found(conn, user: dict, action: str, target_ref: str):
    # 他社の注文と存在しない注文を同じ応答にする（注文番号の存在を推測させない）
    conn.rollback()
    record_audit(conn, user, action, target_ref, "denied_not_found", 0)
    raise HTTPException(status_code=404, detail="order_not_found", headers=NO_STORE)


def csv_safe(value) -> str:
    """表計算ソフトで開いたときに数式として解釈されないよう、先頭の = + - @ タブ 復帰（CR）の前に ' を付ける（CSV インジェクション対策）。"""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def order_ref(order_no: str) -> str:
    return f"order:{order_no}" if ORDER_NO_RE.fullmatch(order_no) else "order:invalid_format"


def fetch_own_order(conn, user: dict, order_no: str, columns: str) -> Optional[dict]:
    if not ORDER_NO_RE.fullmatch(order_no):
        return None
    bind_tenant(conn, user["tenant_id"])
    with conn.cursor() as cur:
        # アプリ側でも持ち主（tenant_id）を条件に入れる（DB の RLS に頼り切らない）
        cur.execute(
            f"SELECT {columns} FROM label_orders WHERE order_no = %s AND tenant_id = %s",
            (order_no, user["tenant_id"]),
        )
        return cur.fetchone()


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT 1 AS ok")
        db_ok = cur.fetchone()["ok"] == 1
    return {"status": "ok", "service": "jusnity-label-order-lab", "variant": "hardened-solution", "db": db_ok}


@app.get("/api/orders")
def list_orders(q: Optional[str] = None, authorization: Optional[str] = Header(default=None)):
    action = "order_search" if q else "order_list"
    target = "search" if q else "tenant_orders"
    with get_conn() as conn:
        user = authenticate_user(conn, authorization)
        if not user:
            deny_unauthenticated(conn, action, target)
        bind_tenant(conn, user["tenant_id"])
        with conn.cursor() as cur:
            if q:
                q = q[:MAX_QUERY_LEN]
                like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
                cur.execute(
                    f"""
                    SELECT {SUMMARY_COLUMNS} FROM label_orders
                    WHERE tenant_id = %s
                      AND (sender_company ILIKE %s OR sender_department ILIKE %s OR sender_contact ILIKE %s)
                    ORDER BY order_no
                    """,
                    (user["tenant_id"], like, like, like),
                )
            else:
                cur.execute(
                    f"SELECT {SUMMARY_COLUMNS} FROM label_orders WHERE tenant_id = %s ORDER BY order_no",
                    (user["tenant_id"],),
                )
            rows = cur.fetchall()
        record_audit(conn, user, action, target, "allowed", len(rows))
    return JSONResponse(content=jsonable_encoder({"count": len(rows), "items": rows}), headers=NO_STORE)


@app.get("/api/orders/{order_no}")
def get_order(order_no: str, authorization: Optional[str] = Header(default=None)):
    ref = order_ref(order_no)
    with get_conn() as conn:
        user = authenticate_user(conn, authorization)
        if not user:
            deny_unauthenticated(conn, "order_view", ref)
        row = fetch_own_order(conn, user, order_no, DETAIL_COLUMNS)
        if not row:
            deny_not_found(conn, user, "order_view", ref)
        record_audit(conn, user, "order_view", ref, "allowed", 1)
    return JSONResponse(content=jsonable_encoder(row), headers=NO_STORE)


@app.get("/api/orders/{order_no}/sender.csv")
def export_sender_csv(order_no: str, authorization: Optional[str] = Header(default=None)):
    ref = order_ref(order_no)
    with get_conn() as conn:
        user = authenticate_user(conn, authorization)
        if not user:
            deny_unauthenticated(conn, "order_export", ref)
        row = fetch_own_order(conn, user, order_no, ", ".join(CSV_FIELDS))
        if not row:
            deny_not_found(conn, user, "order_export", ref)
        record_audit(conn, user, "order_export", ref, "allowed", 1)
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_FIELDS)
    writer.writeheader()
    writer.writerow({k: csv_safe(v) for k, v in row.items()})
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={**NO_STORE, "Content-Disposition": f'attachment; filename="sender_{row["order_no"]}.csv"'},
    )
