-- 教材用の架空データのみ。実在の人物・学校・組織とは関係ありません。
-- 公開用の Web 領域（site_content）には個人情報を置かず、編集者の架空の氏名・メールはこの DB にだけ置く。

CREATE ROLE lab_cms_app LOGIN PASSWORD 'lab_cms_demo_pass';
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO lab_cms_app;

-- CMS の編集者。トークンは SHA-256 の値だけを持つ。site_id は担当するサイト。
CREATE TABLE lab_editors (
    editor_id     SERIAL PRIMARY KEY,
    display_name  TEXT NOT NULL,
    email         TEXT NOT NULL,
    site_id       TEXT NOT NULL CHECK (site_id IN ('college', 'univ', 'corp')),
    token_sha256  TEXT NOT NULL UNIQUE,
    active        BOOLEAN NOT NULL DEFAULT TRUE
);

-- 公開ファイルの改ざんを見つけたときの記録（層4 の照合が書く。ページの中身・トークンは入れない）
CREATE TABLE lab_integrity_alerts (
    alert_id         SERIAL PRIMARY KEY,
    detected_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    file_path        TEXT NOT NULL,
    kind             TEXT NOT NULL,
    expected_sha256  TEXT NOT NULL,
    actual_sha256    TEXT NOT NULL,
    UNIQUE (file_path, actual_sha256)
);

-- 修正（層4）：CMS が承認した公開ページの控え（照合と復元の基準）。CMS を通した保存のときだけ更新する。
CREATE TABLE lab_pages (
    site_id     TEXT NOT NULL CHECK (site_id IN ('college', 'univ', 'corp')),
    page_path   TEXT NOT NULL,
    sha256      TEXT NOT NULL,
    content     TEXT NOT NULL,
    updated_by  INTEGER REFERENCES lab_editors(editor_id),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (site_id, page_path)
);

INSERT INTO lab_editors (display_name, email, site_id, token_sha256, active) VALUES
    ('山田 太郎', 'taro.yamada@example.invalid',    'college', encode(sha256(convert_to('editor_college_demo_token', 'UTF8')), 'hex'), TRUE),
    ('佐藤 花子', 'hanako.sato@example.invalid',    'univ',    encode(sha256(convert_to('editor_univ_demo_token', 'UTF8')), 'hex'),    TRUE),
    ('鈴木 一郎', 'ichiro.suzuki@example.invalid',  'corp',    encode(sha256(convert_to('editor_corp_demo_token', 'UTF8')), 'hex'),    TRUE),
    -- 異動で使わなくなった編集者（無効）
    ('伊藤 美咲', 'misaki.ito@example.invalid',     'college', encode(sha256(convert_to('editor_retired_demo_token', 'UTF8')), 'hex'), FALSE);

GRANT SELECT ON lab_editors TO lab_cms_app;
GRANT SELECT, INSERT ON lab_integrity_alerts TO lab_cms_app;
GRANT USAGE ON SEQUENCE lab_integrity_alerts_alert_id_seq TO lab_cms_app;
GRANT SELECT, INSERT, UPDATE ON lab_pages TO lab_cms_app;
