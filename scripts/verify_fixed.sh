#!/usr/bin/env bash
# solution（多層修正済み）で、4つの層を1層ずつ独立に検査する。
# どの層の修正を1つ戻しても、その層の検査が終了コード 1 で落ちる。正常系（自社の注文の閲覧・ダウンロード・
# 同じ会社の別担当者の閲覧）が壊れていないことも同時に確かめる。
set -euo pipefail
# 想定外のコマンド失敗（curl の HTTP エラー・docker compose exec の失敗など）も、元の終了コードではなく 1 にそろえる
trap 'echo "FAIL: unexpected command failure at line ${LINENO}: ${BASH_COMMAND}" >&2; exit 1' ERR

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-18760}"
DIRECT_PORT="${LAB_DIRECT_PORT:-18761}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-label-order-lab"
# 教材用のデモ値（docker-compose.yml の POSTGRES_PASSWORD と同じ）。層1の単独検査で RLS を迂回する接続にだけ使う
SUPERUSER_URL="postgresql://postgres:demo_pg_root_pass_change_me@db:5432/lab_portal"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")==sys.argv[1] and d.get("variant")=="hardened-solution" and d.get("db") is True else 1)' "$SERVICE_ID" 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} (hardened-solution) did not become ready on ${BASE_URL} (another service on this port, or the stack is not up)" >&2
  exit 1
fi

start_max_id="$(docker compose exec -T db psql -U postgres -d lab_portal -t -A -c "SELECT coalesce(max(log_id), 0) FROM access_audit_logs;")"
if ! [[ "$start_max_id" =~ ^[0-9]+$ ]]; then
  echo "ERROR: could not read access_audit_logs (got '${start_max_id}')" >&2
  exit 1
fi

echo "=== [1] Layer 1 (HTTP): own-tenant access works; other tenants, unknown numbers, and unauthenticated calls are refused ==="
python3 - "$BASE_URL" "$TMP_DIR/expected_audit.json" <<'PY'
import json, pathlib, sys, urllib.error, urllib.parse, urllib.request

base, expected_path = sys.argv[1], sys.argv[2]
TOKENS = {
    "alpha_ship": "tok_lab_alpha_ship",   # user 1 / tenant 1
    "alpha_desk": "tok_lab_alpha_desk",   # user 2 / tenant 1（同じ会社の別担当者）
    "bravo": "tok_lab_bravo_ship",        # user 3 / tenant 2
    "bad": "tok_lab_not_registered",
}
ACTOR = {"alpha_ship": (1, 1), "alpha_desk": (2, 1), "bravo": (3, 2)}
TENANT1_PII = ("山田 太郎", "佐藤 花子", "090-0000-0011", "090-0000-0012", "taro.yamada@example.invalid",
               "hanako.sato@example.invalid", "架空町", "架空教材商事", "物流管理部", "LO-100102")
TENANT3_PII = ("高橋 健一", "090-0000-0031", "試験町", "架空ロジ工房")
expected = []

def get(path, who=None, query=None):
    url = base + path + ("?" + urllib.parse.urlencode(query) if query else "")
    req = urllib.request.Request(url)
    if who:
        req.add_header("Authorization", f"Bearer {TOKENS[who]}")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read().decode("utf-8")

def fail(msg):
    sys.exit(f"FAIL: {msg}")

def expect_json(status, body, want_status):
    if status != want_status:
        fail(f"expected HTTP {want_status}, got {status} body={body[:200]}")
    try:
        return json.loads(body)
    except ValueError:
        fail(f"expected JSON body, got {body[:200]}")

def no_store(headers, label):
    if "no-store" not in headers.get("cache-control", ""):
        fail(f"missing Cache-Control: no-store on {label}")

def audit(who, action, target, decision, count):
    uid, tid = ACTOR.get(who, (None, None))
    expected.append([uid, tid, action, target, decision, count])

# --- 正常系 ---
st, h, b = get("/api/orders", "alpha_ship")
d = expect_json(st, b, 200)
if [x.get("order_no") for x in d.get("items", [])] != ["LO-100101", "LO-100102"] or d.get("count") != 2:
    fail(f"tenant 1 own list expected [LO-100101, LO-100102], got {d}")
no_store(h, "own list")
audit("alpha_ship", "order_list", "tenant_orders", "allowed", 2)

st, h, b = get("/api/orders/LO-100101", "alpha_ship")
d = expect_json(st, b, 200)
if d.get("sender_phone") != "090-0000-0011" or d.get("sender_contact") != "山田 太郎" or d.get("tenant_id") != 1:
    fail(f"owner view of LO-100101 broken: {d}")
no_store(h, "own order view")
audit("alpha_ship", "order_view", "order:LO-100101", "allowed", 1)

st, h, b = get("/api/orders/LO-100101", "alpha_desk")
d = expect_json(st, b, 200)
if d.get("sender_email") != "taro.yamada@example.invalid":
    fail(f"same-tenant colleague view of LO-100101 broken: {d}")
audit("alpha_desk", "order_view", "order:LO-100101", "allowed", 1)

st, h, b = get("/api/orders/LO-100101/sender.csv", "alpha_ship")
if st != 200 or not h.get("content-type", "").startswith("text/csv"):
    fail(f"owner CSV download broken: status={st} content-type={h.get('content-type')}")
lines = b.strip().splitlines()
if len(lines) != 2 or "山田 太郎" not in lines[1] or "090-0000-0011" not in lines[1]:
    fail(f"owner CSV content unexpected: {b[:200]}")
no_store(h, "own CSV")
audit("alpha_ship", "order_export", "order:LO-100101", "allowed", 1)

st, h, b = get("/api/orders/LO-100201", "bravo")
d = expect_json(st, b, 200)
if d.get("sender_phone") != "090-0000-0021" or d.get("tenant_id") != 2:
    fail(f"tenant 2 own view broken: {d}")
audit("bravo", "order_view", "order:LO-100201", "allowed", 1)

st, h, b = get("/api/orders", "bravo", {"q": "サンプル物産"})
d = expect_json(st, b, 200)
if [x.get("order_no") for x in d.get("items", [])] != ["LO-100201"]:
    fail(f"tenant 2 own search expected [LO-100201], got {d}")
audit("bravo", "order_search", "search", "allowed", 1)

# --- 他社の注文・存在しない注文・形の違う番号：すべて同一の 404 ---
for path, action, target in (
    ("/api/orders/LO-100101", "order_view", "order:LO-100101"),
    ("/api/orders/LO-100101/sender.csv", "order_export", "order:LO-100101"),
    ("/api/orders/LO-100301", "order_view", "order:LO-100301"),
    ("/api/orders/LO-999999", "order_view", "order:LO-999999"),
    ("/api/orders/lo-100101", "order_view", "order:invalid_format"),
    ("/api/orders/LO-100101%20", "order_view", "order:invalid_format"),
):
    st, h, b = get(path, "bravo")
    d = expect_json(st, b, 404)
    if d != {"detail": "order_not_found"}:
        fail(f"{path}: expected identical 404 body, got {d}")
    if any(m in b for m in TENANT1_PII + TENANT3_PII):
        fail(f"{path}: other tenant data leaked in refusal")
    no_store(h, path)
    audit("bravo", action, target, "denied_not_found", 0)

# --- 検索：他社の会社名・担当者名・ワイルドカードでも自社分以外は出ない ---
for q in ("架空教材商事", "山田", "%", "_"):
    st, h, b = get("/api/orders", "bravo", {"q": q})
    d = expect_json(st, b, 200)
    if d.get("items") != [] or d.get("count") != 0:
        fail(f"search q={q!r} by tenant 2 expected no items, got {d}")
    audit("bravo", "order_search", "search", "allowed", 0)

# --- 未認証・無効トークン：401 ---
for who, path, query, action, target in (
    (None, "/api/orders/LO-100101", None, "order_view", "order:LO-100101"),
    ("bad", "/api/orders/LO-100101/sender.csv", None, "order_export", "order:LO-100101"),
    (None, "/api/orders", {"q": "架空"}, "order_search", "search"),
):
    st, h, b = get(path, who, query)
    d = expect_json(st, b, 401)
    if d != {"detail": "authentication_required"}:
        fail(f"{path}: unexpected 401 body {d}")
    audit(None, action, target, "denied_unauthenticated", 0)

st, _, _ = get("/openapi.json")
if st != 404:
    fail(f"/openapi.json expected 404, got {st}")

pathlib.Path(expected_path).write_text(json.dumps(expected, ensure_ascii=False), encoding="utf-8")
print("PASS [1]: owner / colleague / own-search work (200); 6 cross-tenant or malformed lookups -> identical 404; "
      "4 cross-tenant searches -> 0 items; 3 unauthenticated -> 401; no-store set.")
PY

echo "=== [2] Layer 2 (DB): non-superuser app role, row level tenant isolation, and column/operation least privilege ==="
docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg

def fail(msg):
    sys.exit(f"FAIL: {msg}")

with psycopg.connect(os.environ["DATABASE_URL"]) as conn:
    me = conn.execute("SELECT current_user").fetchone()[0]
    is_super, bypass = conn.execute("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user").fetchone()
    if is_super is not False or bypass is not False:
        fail(f"app role {me} must be NOSUPERUSER/NOBYPASSRLS (super={is_super}, bypassrls={bypass})")
    owner, rls, force = conn.execute(
        "SELECT pg_get_userbyid(relowner), relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = 'label_orders'"
    ).fetchone()
    if owner == me or rls is not True:
        fail(f"label_orders must not be owned by the app role and must have RLS enabled (owner={owner}, rls={rls})")
    conn.rollback()

    # テナントの文脈がない接続からは1行も見えない（既定で拒否）
    n = conn.execute("SELECT count(*) FROM label_orders").fetchone()[0]
    if n != 0:
        fail(f"without tenant context the app role sees {n} orders (expected 0)")
    conn.rollback()
    conn.execute("SELECT set_config('app.tenant_id', '', true)")
    n = conn.execute("SELECT count(*) FROM label_orders").fetchone()[0]
    if n != 0:
        fail(f"with empty tenant context the app role sees {n} orders (expected 0)")
    conn.rollback()
    # 文脈がテナント2なら、WHERE に tenant 条件が無い問い合わせでも自社の1件だけ
    conn.execute("SELECT set_config('app.tenant_id', '2', true)")
    codes = [r[0] for r in conn.execute("SELECT order_no FROM label_orders ORDER BY order_no").fetchall()]
    other = conn.execute("SELECT count(*) FROM label_orders WHERE order_no = 'LO-100101'").fetchone()[0]
    conn.rollback()
    if codes != ["LO-100201"] or other != 0:
        fail(f"tenant 2 context must see only LO-100201 (saw {codes}, LO-100101 rows={other})")

    # 正の対照：記録の追記（INSERT）はできる（ロールバックする）
    conn.execute("INSERT INTO access_audit_logs (action, target_ref, decision) VALUES ('order_list', 'probe', 'allowed')")
    conn.rollback()

    denied_ops = [
        ("delete_order", "DELETE FROM label_orders WHERE order_no = 'LO-100101'"),
        ("update_order", "UPDATE label_orders SET sender_phone = 'x'"),
        ("insert_order", "INSERT INTO label_orders (order_no, tenant_id, label_kind, quantity, order_status, ordered_at, sender_company, sender_department, sender_contact, sender_postal_code, sender_address, sender_phone, sender_email) VALUES ('LO-900001', 2, 'x', 1, 'x', now(), 'x', 'x', 'x', 'x', 'x', 'x', 'x')"),
        ("truncate_order", "TRUNCATE label_orders"),
        ("audit_select", "SELECT * FROM access_audit_logs LIMIT 1"),
        ("audit_update", "UPDATE access_audit_logs SET decision = 'allowed'"),
        ("audit_delete", "DELETE FROM access_audit_logs"),
        ("audit_truncate", "TRUNCATE access_audit_logs"),
        # 自社の行でも削除・更新はできない（テナント2の文脈で自社の LO-100201 を対象にする）
        ("delete_own_order", "DELETE FROM label_orders WHERE order_no = 'LO-100201'", "2"),
        ("update_own_order", "UPDATE label_orders SET sender_phone = 'x' WHERE order_no = 'LO-100201'", "2"),
        ("user_display_name", "SELECT display_name FROM lab_users LIMIT 1"),
        ("tenants_select", "SELECT tenant_name FROM lab_tenants LIMIT 1"),
        ("create_table", "CREATE TABLE public.lab_probe_table (x int)"),
    ]
    for label, sql, *ctx in denied_ops:
        try:
            if ctx:
                conn.execute("SELECT set_config('app.tenant_id', %s, true)", (ctx[0],))
            conn.execute(sql)
            conn.rollback()
            fail(f"{label} unexpectedly succeeded")
        except psycopg.Error as exc:
            conn.rollback()
            if exc.sqlstate != "42501":
                fail(f"{label} failed with unexpected sqlstate={exc.sqlstate}")
print(f"PASS [2]: role {me} is NOSUPERUSER/NOBYPASSRLS, RLS hides all rows without tenant context and other tenants' rows "
      f"with it (force={force}), and {len(denied_ops)} unneeded operations are denied with 42501 while audit INSERT works.")
PY

echo "=== [3] Layer 3 (config/network): only the gateway is published on 127.0.0.1, api/db sit on internal networks ==="
# 旧直通ポートでこのラボのアプリが応答しないこと（別のプロセスがそのポートを使っていても誤判定しないよう、識別子で見る）
if python3 - "$DIRECT_PORT" "$SERVICE_ID" <<'PY'
import sys, urllib.request
try:
    body = urllib.request.urlopen(f"http://127.0.0.1:{sys.argv[1]}/ready", timeout=3).read().decode("utf-8", "replace")
except Exception:
    sys.exit(1)
sys.exit(0 if sys.argv[2] in body else 1)
PY
then
  echo "FAIL: the lab API (${SERVICE_ID}) still answers on former direct port ${DIRECT_PORT}" >&2
  exit 1
fi
api_cid="$(docker compose ps -q api)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
if [[ -z "$api_cid" || -z "$db_cid" || -z "$gw_cid" ]]; then
  echo "FAIL: expected api, db, and gateway containers to be running" >&2
  exit 1
fi
python3 - "$api_cid" "$db_cid" "$gw_cid" "$PORT" <<'PY'
import json, subprocess, sys

api, db, gw, port = sys.argv[1:5]

def fail(msg):
    sys.exit(f"FAIL: {msg}")

def inspect(cid, fmt):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", fmt, cid], text=True))

def internal(net):
    return subprocess.check_output(["docker", "network", "inspect", "-f", "{{.Internal}}", net], text=True).strip() == "true"

for name, cid in (("api", api), ("db", db)):
    ports = inspect(cid, "{{json .NetworkSettings.Ports}}") or {}
    if any(v for v in ports.values()):
        fail(f"{name} publishes host ports: {ports}")
    nets = list((inspect(cid, "{{json .NetworkSettings.Networks}}") or {}).keys())
    if not nets or not all(internal(n) for n in nets):
        fail(f"{name} must be attached only to internal networks, got {[(n, internal(n)) for n in nets]}")

gw_ports = inspect(gw, "{{json .NetworkSettings.Ports}}") or {}
published = {k: v for k, v in gw_ports.items() if v}
if list(published) != ["8080/tcp"] or len(published["8080/tcp"]) != 1 \
        or published["8080/tcp"][0].get("HostIp") != "127.0.0.1" or published["8080/tcp"][0].get("HostPort") != port:
    fail(f"gateway must publish exactly 127.0.0.1:{port}->8080, got {gw_ports}")
host_cfg = inspect(api, "{{json .HostConfig}}") or {}
if "ALL" not in [c.upper() for c in (host_cfg.get("CapDrop") or [])] \
        or not any(o.replace("=", ":").startswith("no-new-privileges:true") for o in (host_cfg.get("SecurityOpt") or [])) \
        or host_cfg.get("ReadonlyRootfs") is not True:
    fail(f"api must drop all capabilities, set no-new-privileges, and use a read-only root filesystem, got "
         f"CapDrop={host_cfg.get('CapDrop')} SecurityOpt={host_cfg.get('SecurityOpt')} ReadonlyRootfs={host_cfg.get('ReadonlyRootfs')}")
gw_nets = set((inspect(gw, "{{json .NetworkSettings.Networks}}") or {}).keys())
db_nets = set((inspect(db, "{{json .NetworkSettings.Networks}}") or {}).keys())
if gw_nets & db_nets:
    fail(f"gateway shares a network with db: {gw_nets & db_nets}")
print("PASS [3]: lab API does not answer on the former direct port, api/db publish nothing and use internal networks only, "
      f"api drops all capabilities with no-new-privileges and a read-only root filesystem, gateway is the single "
      f"127.0.0.1:{port} entry and shares no network with db.")
PY
pid1_uid="$(docker compose exec -T api python3 -c 'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])')"
if [[ -z "$pid1_uid" || "$pid1_uid" == "0" ]]; then
  echo "FAIL: api PID 1 runs as root (uid=${pid1_uid})" >&2
  exit 1
fi
echo "PASS [3b]: api PID 1 runs as non-root uid=${pid1_uid}."

echo "=== [4] Layer 4 (audit): every request sent in [1] has exactly one matching access record, with no PII or tokens ==="
docker compose exec -T db psql -U postgres -d lab_portal -t -A \
  -c "SELECT coalesce(json_agg(t ORDER BY t.log_id)::text, '[]') FROM (SELECT log_id, actor_user_id, actor_tenant_id, action, target_ref, decision, returned_count FROM access_audit_logs WHERE log_id > ${start_max_id}) t;" \
  > "$TMP_DIR/new_audits.json"
python3 - "$TMP_DIR/new_audits.json" "$TMP_DIR/expected_audit.json" <<'PY'
import json, pathlib, sys

raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").strip()
rows = json.loads(raw)
expected = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
actual = [[r["actor_user_id"], r["actor_tenant_id"], r["action"], r["target_ref"], r["decision"], r["returned_count"]] for r in rows]
if actual != expected:
    sys.exit(f"FAIL: audit rows mismatch\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
for secret in ("山田 太郎", "鈴木 一郎", "090-0000-00", "@example.invalid", "架空町", "サンプル物産", "架空教材商事", "tok_lab_"):
    if secret in raw:
        sys.exit(f"FAIL: sensitive value '{secret}' leaked into access_audit_logs")
views = {r[3] for r in actual if r[2] == "order_view" and r[4] == "allowed"}
exports = {r[3] for r in actual if r[2] == "order_export" and r[4] == "allowed"}
if "order:LO-100101" not in views or "order:LO-100101" not in exports:
    sys.exit("FAIL: view and export of the same order must be recorded as distinct actions")
print(f"PASS [4]: all {len(actual)} requests matched 1-to-1 (view/export distinguished, cross-tenant refusals attributed "
      "to user 3 / tenant 2) with zero PII, search terms, or tokens in the log.")
PY

echo "=== [1b] Layer 1 (app only): with DB row level security bypassed (superuser connection), the app itself still refuses other tenants ==="
docker compose exec -T -e "DATABASE_URL=${SUPERUSER_URL}" api python3 - <<'PY'
import asyncio, json, sys, urllib.parse

sys.path.insert(0, "/app")
from main import app  # noqa: E402

async def call(path, token=None, query=None):
    headers = [(b"host", b"lab-internal")]
    if token:
        headers.append((b"authorization", f"Bearer {token}".encode()))
    qs = urllib.parse.urlencode(query or {}).encode()
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "GET", "scheme": "http",
             "path": path, "raw_path": path.encode(), "query_string": qs, "headers": headers,
             "client": ("127.0.0.1", 50000), "server": ("127.0.0.1", 8000), "root_path": ""}
    out = {"status": None, "body": b""}
    sent = False
    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": b"", "more_body": False}
        await asyncio.sleep(3600)
    async def send(msg):
        if msg["type"] == "http.response.start":
            out["status"] = msg["status"]
        elif msg["type"] == "http.response.body":
            out["body"] += msg.get("body", b"")
    await app(scope, receive, send)
    return out["status"], out["body"].decode("utf-8")

def fail(msg):
    sys.exit(f"FAIL: {msg}")

async def main():
    with __import__("psycopg").connect(__import__("os").environ["DATABASE_URL"]) as c:
        if c.execute("SELECT rolsuper FROM pg_roles WHERE rolname = current_user").fetchone()[0] is not True:
            fail("[1b] probe connection is not superuser; RLS would not be bypassed")
    st, b = await call("/api/orders/LO-100101", "tok_lab_alpha_ship")
    if st != 200 or "090-0000-0011" not in b:
        fail(f"[1b] positive control: owner view expected 200 with data, got {st}")
    for path in ("/api/orders/LO-100101", "/api/orders/LO-100101/sender.csv", "/api/orders/LO-100301"):
        st, b = await call(path, "tok_lab_bravo_ship")
        if st not in (403, 404) or "090-0000-00" in b:
            fail(f"[1b] app returned other tenant data for {path} when RLS is bypassed: status={st}")
    st, b = await call("/api/orders", "tok_lab_bravo_ship", {"q": "架空"})
    d = json.loads(b)
    if st != 200 or any(x.get("order_no") != "LO-100201" for x in d.get("items", [])):
        fail(f"[1b] search leaked other tenants when RLS is bypassed: {d}")
    print("PASS [1b]: even with RLS bypassed, the app scopes view / CSV / search to the caller's tenant (owner still 200).")

asyncio.run(main())
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
