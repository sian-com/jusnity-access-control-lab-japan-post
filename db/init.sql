-- 教材用の架空データベース初期化スクリプト（solution：最小権限・行レベルのテナント分離・トークンハッシュ保管・追記専用の記録）
-- 実在の企業・人物・住所・連絡先・認証情報は一切含まない。

-- アプリ接続ロールはテーブルの所有者にしない（所有者は postgres）。所有者でもスーパーユーザーでもないため RLS が必ず効く
CREATE ROLE lab_app WITH
    LOGIN
    PASSWORD 'lab_app_demo_pass'
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    NOINHERIT
    NOREPLICATION
    NOBYPASSRLS;

REVOKE ALL ON DATABASE lab_portal FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE lab_portal TO lab_app;
GRANT USAGE ON SCHEMA public TO lab_app;

-- 利用企業（テナント）
CREATE TABLE lab_tenants (
    tenant_id INTEGER PRIMARY KEY,
    tenant_name TEXT NOT NULL
);

INSERT INTO lab_tenants (tenant_id, tenant_name) VALUES
    (1, '架空教材商事株式会社'),
    (2, 'サンプル物産株式会社'),
    (3, '架空ロジ工房合同会社');

-- ポータル利用者（教材用の固定トークンは SHA-256 のハッシュだけを保管）
CREATE TABLE lab_users (
    user_id INTEGER PRIMARY KEY,
    tenant_id INTEGER NOT NULL REFERENCES lab_tenants(tenant_id),
    api_token_sha256 TEXT NOT NULL UNIQUE CHECK (char_length(api_token_sha256) = 64),
    display_name TEXT NOT NULL
);

INSERT INTO lab_users (user_id, tenant_id, api_token_sha256, display_name) VALUES
    (1, 1, encode(sha256('tok_lab_alpha_ship'::bytea), 'hex'), '山田 太郎'),
    (2, 1, encode(sha256('tok_lab_alpha_desk'::bytea), 'hex'), '佐藤 花子'),
    (3, 2, encode(sha256('tok_lab_bravo_ship'::bytea), 'hex'), '鈴木 一郎'),
    (4, 3, encode(sha256('tok_lab_charlie_ship'::bytea), 'hex'), '高橋 健一');

-- 送り状ラベル（未印字）の注文と、注文に登録された発注元情報（架空データ）
CREATE TABLE label_orders (
    order_no TEXT PRIMARY KEY,
    tenant_id INTEGER NOT NULL REFERENCES lab_tenants(tenant_id),
    label_kind TEXT NOT NULL,
    quantity INTEGER NOT NULL,
    order_status TEXT NOT NULL,
    ordered_at TIMESTAMPTZ NOT NULL,
    sender_company TEXT NOT NULL,
    sender_department TEXT NOT NULL,
    sender_contact TEXT NOT NULL,
    sender_postal_code TEXT NOT NULL,
    sender_address TEXT NOT NULL,
    sender_phone TEXT NOT NULL,
    sender_email TEXT NOT NULL
);

INSERT INTO label_orders (
    order_no, tenant_id, label_kind, quantity, order_status, ordered_at,
    sender_company, sender_department, sender_contact, sender_postal_code,
    sender_address, sender_phone, sender_email
) VALUES
    ('LO-100101', 1, '宅配便用送り状ラベル（未印字）', 500, '発送準備中', '2026-10-01T10:00:00+09:00',
     '架空教材商事株式会社', '物流管理部', '山田 太郎', '000-0011',
     '東京都サンプル区架空町1-2-3', '090-0000-0011', 'taro.yamada@example.invalid'),
    ('LO-100102', 1, '小型荷物用送り状ラベル（未印字）', 200, '受付済み', '2026-10-03T15:30:00+09:00',
     '架空教材商事株式会社', '営業推進部', '佐藤 花子', '000-0012',
     '東京都サンプル区架空町1-2-3 5階', '090-0000-0012', 'hanako.sato@example.invalid'),
    ('LO-100201', 2, '宅配便用送り状ラベル（未印字）', 1000, '発送済み', '2026-10-02T09:15:00+09:00',
     'サンプル物産株式会社', '出荷課', '鈴木 一郎', '000-0021',
     '東京都サンプル区見本町4-5-6', '090-0000-0021', 'ichiro.suzuki@example.invalid'),
    ('LO-100301', 3, '小型荷物用送り状ラベル（未印字）', 300, '受付済み', '2026-10-05T11:45:00+09:00',
     '架空ロジ工房合同会社', '発送窓口', '高橋 健一', '000-0031',
     '東京都サンプル区試験町7-8-9', '090-0000-0031', 'kenichi.takahashi@example.invalid');

-- 行レベルセキュリティ：トランザクションごとに app.tenant_id（認証後にアプリが設定）と一致する行だけが見える。
-- 文脈が無い接続（未設定・空文字）からは1行も見えない（既定で拒否）。
ALTER TABLE label_orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE label_orders FORCE ROW LEVEL SECURITY;
CREATE POLICY label_orders_tenant_isolation ON label_orders
    FOR SELECT
    TO lab_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::integer);

-- アクセス記録（追記専用。アプリロールは INSERT だけ）
CREATE TABLE access_audit_logs (
    log_id SERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor_user_id INTEGER,
    actor_tenant_id INTEGER,
    action TEXT NOT NULL CHECK (action IN ('order_list', 'order_search', 'order_view', 'order_export')),
    target_ref TEXT NOT NULL CHECK (char_length(target_ref) BETWEEN 1 AND 64),
    decision TEXT NOT NULL CHECK (decision IN ('allowed', 'denied_unauthenticated', 'denied_not_found')),
    returned_count INTEGER NOT NULL DEFAULT 0 CHECK (returned_count >= 0)
);

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;

-- 列と操作まで絞った最小権限（UPDATE・DELETE・TRUNCATE は一切与えない）
GRANT SELECT (user_id, tenant_id, api_token_sha256) ON lab_users TO lab_app;
GRANT SELECT (order_no, tenant_id, label_kind, quantity, order_status, ordered_at,
              sender_company, sender_department, sender_contact, sender_postal_code,
              sender_address, sender_phone, sender_email) ON label_orders TO lab_app;
GRANT INSERT (actor_user_id, actor_tenant_id, action, target_ref, decision, returned_count) ON access_audit_logs TO lab_app;
GRANT USAGE ON SEQUENCE access_audit_logs_log_id_seq TO lab_app;
