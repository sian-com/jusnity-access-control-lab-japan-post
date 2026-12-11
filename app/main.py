"""教材用の法人向けポータル（送り状ラベル注文）デモ API — main（脆弱な構成）。

実在のサービスの実装を推定・再現したものではない。公表された「ある利用企業が登録した発注元情報を、
別の利用企業が閲覧できる状態だった」という結果を、教材として選んだ2つの形
（注文番号の差し替え・検索の絞り込み漏れ）で再現している。
"""
import csv
import io
import os
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException
from fastapi.encoders import jsonable_encoder
from fastapi.responses import Response

DATABASE_URL = os.environ["DATABASE_URL"]
app = FastAPI(title="Lab Business Portal (label orders demo)", docs_url=None, redoc_url=None, openapi_url=None)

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


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def authenticate_user(authorization: Optional[str]) -> dict:
    """認証（ログインしているか）だけを確かめる。"""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="authentication_required")
    token = authorization.removeprefix("Bearer ").strip()
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT user_id, tenant_id, display_name FROM lab_users WHERE api_token = %s", (token,))
        user = cur.fetchone()
    if not user:
        raise HTTPException(status_code=401, detail="authentication_required")
    return user


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM label_orders")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": "jusnity-label-order-lab", "variant": "vulnerable-main", "orders_seeded": cnt}


@app.get("/api/orders")
def list_orders(q: Optional[str] = None, authorization: Optional[str] = Header(default=None)):
    user = authenticate_user(authorization)
    with get_conn() as conn, conn.cursor() as cur:
        if q:
            # 不具合B（検索の絞り込み漏れ）：
            # 一覧（q なし）には自社の条件を付けているが、検索の分岐でだけ tenant_id の条件が抜けており、
            # 他社の注文と発注元（会社名・担当者名）が検索結果に混ざる。
            like = f"%{q}%"
            cur.execute(
                f"""
                SELECT {SUMMARY_COLUMNS} FROM label_orders
                WHERE sender_company ILIKE %s OR sender_department ILIKE %s OR sender_contact ILIKE %s
                ORDER BY order_no
                """,
                (like, like, like),
            )
        else:
            cur.execute(
                f"SELECT {SUMMARY_COLUMNS} FROM label_orders WHERE tenant_id = %s ORDER BY order_no",
                (user["tenant_id"],),
            )
        rows = cur.fetchall()
    return jsonable_encoder({"count": len(rows), "items": rows})


@app.get("/api/orders/{order_no}")
def get_order(order_no: str, authorization: Optional[str] = Header(default=None)):
    # 不具合A（オブジェクト単位の認可の欠落）：
    # ログインしているかどうか（認証）しか確かめず、注文番号の持ち主（tenant_id）が
    # ログイン中の利用企業かどうかを確かめずに、発注元情報をすべて返している。
    _user = authenticate_user(authorization)
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(f"SELECT {DETAIL_COLUMNS} FROM label_orders WHERE order_no = %s", (order_no,))
        row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="order_not_found")
    return jsonable_encoder(row)


@app.get("/api/orders/{order_no}/sender.csv")
def export_sender_csv(order_no: str, authorization: Optional[str] = Header(default=None)):
    # 不具合A（ダウンロード）：発注元情報の CSV 出力でも、持ち主の確認をしていない。アクセス記録も残さない。
    _user = authenticate_user(authorization)
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(f"SELECT {', '.join(CSV_FIELDS)} FROM label_orders WHERE order_no = %s", (order_no,))
        row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="order_not_found")
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_FIELDS)
    writer.writeheader()
    writer.writerow(row)
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="sender_{order_no}.csv"'},
    )
