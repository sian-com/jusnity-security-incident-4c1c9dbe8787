# jusnity-security-incident-4c1c9dbe8787

学校法人 桜花学園の名古屋短期大学と桜花学園大学が2026年3月12日に掲載した「[Webサイトの改ざんに関するご報告](https://www.nagoyacollege.ac.jp/infor/2026/03/web-5.html)」（桜花学園大学側の掲載は[こちら](https://www.ohkagakuen-u.ac.jp/news/detail.html?id=web)。本文は同一）で公表された構造（Webサイトを更新するシステムである CMS の脆弱性を悪用した不正アクセスの可能性が高いこと、トップページからリンクされたページが海外サイトへ誘導する内容に改ざんされたこと、影響範囲が3つのドメインのWebサイトに及んだこと、再発防止策としての改ざんファイルの削除・復元とサーバの構成管理・監視体制の強化）を手がかりに、ローカル環境（`127.0.0.1`）だけで再現・修正演習できる**非公式の学習用リポジトリ**です。

解説記事（公式発表の整理・多層対策・AIエージェント修正の実測）：[https://jusnity.shian.space/blog/security-incident-4c1c9dbe8787/](https://jusnity.shian.space/blog/security-incident-4c1c9dbe8787/)

> **重要な注意・利用境界（必ず確認してください）**
>
> - 本教材は株式会社志庵（Jusnity）が作成した**非公式の架空データ教材**であり、学校法人 桜花学園、名古屋短期大学、桜花学園大学と提携・認定・公式の関係にはありません。
> - 公式発表は、CMS の製品名・版、脆弱性の名前や種類、侵入の経路・手口、誘導の仕組み、誘導先のサイト、改ざんされたファイルの数、3つのサイトの実際の構成を公表していません。本リポジトリの CMS・API・ファイル配置・言語・DB 製品・誘導の書き方はすべて**教材用に創作した最小構成**で、実システムの推定や特定ではありません。既知の製品の脆弱性（CVE）を突くコードは含みません。
> - 誘導先として使うのは、実在しない名前として予約されたドメイン `overseas-lure.example.invalid` だけです。サイト・編集者・お知らせはすべて架空です（山田 太郎、`@example.invalid` など）。
> - 第三者が管理するシステムへ検証スクリプトや特殊なリクエストを実行しないでください。実在する個人情報や認証情報を投入しないでください。
> - 教材用のデモ資格情報（固定の編集者トークン・運用トークン・DB パスワード）を含む意図的な脆弱環境です。インターネットへ公開したり、本番・社内システムへ流用したりしないでください。
> - **隔離条件**：共有ネットワークに接続された端末で `main` ブランチを実行する場合は **Docker Engine 28.0.0 以降**を推奨します（28.0.0 未満では `127.0.0.1` に限定した公開ポートへ同じ L2 セグメントの他端末から到達できる場合があるため、旧版では隔離された演習環境でのみ実行してください）。`main` のページ保存 API は認証なしで書き換えを受け付けるため、**起動中は不審な外部サイトをブラウザで閲覧しないでください**。演習を終えたら必ず `docker compose down -v` でコンテナとボリュームを削除してください。

## ブランチ構成（演習用）

| ブランチ | 中身 | 用途 |
|---|---|---|
| `main` | **脆弱性のある構成のみ** ＋ `scripts/reproduce.sh` | 問題の再現と、人または AI エージェントによる多層修正の練習（解答なし） |
| `solution`（現在） | **多層修正済みの構成** ＋ `scripts/verify_fixed.sh` | 修正後の答え合わせ（`git checkout solution` で確認） |

## 構成図（`main` ブランチ）

```text
[ブラウザ / curl]
   │
   ▼
[web：nginx 127.0.0.1:24420]（公開ポートはここだけ）
   ├── /college/ ・ /univ/ ・ /corp/ ──▶ 名前付きボリューム site_content（読み取り専用でマウント）
   │     3つの架空サイト（デモ短期大学・デモ大学・学校法人デモ学園）の静的ページ
   │     /college/ のトップから /college/distance/（通信教育課程（デモ））へリンク
   └── /cms/ ──▶ [cms：教材用の小さな CMS（FastAPI）] ──▶ site_content（読み書き）
                   ・層1：PUT /cms/api/pages が編集者トークンを確かめず、無い・不正でも保存する
                   ・層2：どのサイトの編集者でも全サイトに書け、path の「../」もそのまま連結する
                   ・層3：本文の HTML を検査しない（meta refresh・script などの外部誘導もそのまま公開）
                   ・層4：書き出した内容の控え・照合・記録が無い（lab_integrity_alerts は空のまま）
                         │ backend（internal: true）
                         ▼
                   [db：PostgreSQL lab_cms]（編集者・改ざんの記録。公開領域に個人情報は置かない）
```

## 構成図（`solution` ブランチ）

```text
[ブラウザ / curl]
   │
   ▼
[web：nginx 127.0.0.1:24420]（公開ポートはここだけ。site_content は読み取り専用）
   ├── /college/ ・ /univ/ ・ /corp/ ──▶ site_content の静的ページ
   └── /cms/ ──▶ [cms：教材用の小さな CMS]
                   ・層1：編集者トークンを DB のハッシュと照合（無い・違う・無効は 401）
                   ・層2：担当サイト以外は 403、path は「英小文字・数字・ハイフンのディレクトリ＋index.html」だけ（それ以外 400）
                   ・層3：script・iframe・meta refresh・イベント属性・javascript: URL・許可外の外部 URL を含む本文は 400
                   ・層4：保存した内容とハッシュを lab_pages に控え、5秒ごとの照合と POST /cms/ops/integrity-scan
                          （X-Ops-Token 必須）で、違うファイルは戻し、基準に無いファイルは消し、lab_integrity_alerts に記録
                         │ backend（internal: true）
                         ▼
                   [db：PostgreSQL lab_cms]
```

`scripts/verify_fixed.sh` は4つの層をそれぞれ独立に検査します。層1 は認証なし・不正な資格、層2 は**正しい**別サイトの編集者の資格、層3 は**担当サイトの正しい**編集者の資格、層4 は CMS を通らない書き換え（CMS の実行ユーザーでのファイルの追記・設置）で攻撃を送るので、どの層の修正を1つ戻しても、その層の検査で失敗します。各層で正常な操作（正しい編集者の保存、普通の本文、CMS を通した更新が照合で戻されないこと）も確かめます。

教材の範囲：照合は CMS と同じプロセスの定期処理で、照合の基準（`lab_pages`）は CMS を通した保存のときだけ更新します。DB に入り込める攻撃者が基準ごと書き換える場合や、CMS のプロセスそのものを乗っ取られた場合は、この仕組みだけでは防げません（実運用では、基準の控えを別の権限・別のサーバに置く、変更の通知を人が見る、などを組み合わせます）。

## 公式発表の事実と教材用に創作した実装の境界

| 公式発表（2026年3月12日）で確認できる事実 | 教材用に創作した実装（実システムの推定・特定ではありません） |
|---|---|
| **原因**：「Webサイトを更新するシステムである CMS（Content Management System）の脆弱性を悪用した不正アクセスによる可能性が高い」。CMS の製品名・版、脆弱性の種類、手口は公表されていない（「可能性が高い」で、断定ではない） | **層1（CMS の更新口）**：自作の CMS のページ保存 API `PUT /cms/api/pages` が、`Authorization` を「更新者の名前を返す」ためだけに使い、無い・不正・無効な編集者でも保存する欠陥（認証の欠落）。欠陥の種類は教材上の創作 |
| **確認された事象**：トップページ内に設置されている「保育科通信教育課程」のリンク先Webページが、海外サイトへ誘導する内容に改ざんされていた（トップページのリンク自体が書き換えられたとは書かれていない） | 架空サイト `college` のトップからリンクされた `/college/distance/`（通信教育課程（デモ））が、架空のドメイン `overseas-lure.example.invalid` へ自動で移る内容に書き換えられる。誘導の書き方（`meta refresh`・`script` など）は創作で、公式は誘導の仕組みを公表していない |
| **影響範囲**：3つのドメインのWebサイト（ohkagakuen-u.ac.jp、nagoyacollege.ac.jp、ohka.ac.jp）。**再発防止策**：サーバの構成管理の強化 | **層2（構成管理・影響範囲）**：1つの CMS が3つの架空サイト（`college`・`univ`・`corp`）の公開領域を1つのボリュームで扱い、どのサイトの編集者の資格でも、保存パスの `../` でも、ほかのサイトのページを書き換えられる。3サイトが実際に同じサーバ・同じ CMS だったかは公表されていない |
| **再発防止策**：コンテンツ全体の脆弱性への対応、攻撃対策の強化（中身は公表されていない） | **層3（外部誘導の書き込みを受け付けない。公式発表に中身の記載がない、教材用に足した関連対策）**：本文に自動で外部へ移る記述（`meta refresh`・`script`・イベント属性・`javascript:` の URL・`iframe`・`base`・許可していない外部への絶対 URL）を含むページを保存しない |
| **再発防止策**：改ざんされたファイルをすべて削除し、安全性を確認した上で公開を再開、改ざんされたコンテンツの復元、監視体制の強化 | **層4（照合・復元・記録）**：`main` では CMS を通らない書き換えやファイルの設置に気付く仕組みが無い。修正では、CMS が承認した内容とハッシュを控え、公開ファイルとの照合で改ざんを元に戻し、基準に無いファイルを消し、`lab_integrity_alerts` に記録する |
| 学生・教職員等の個人情報は当該サーバには保存されていない | 公開領域（`site_content`）にも個人情報を置かない。編集者の架空の氏名・メールは DB にだけ置く |

公式発表に無いこと（停止・リンクの取り外し・公開再開の日時、改ざん中のページの中身など）は再現していません。

## 必要環境

- **OS / シェル**：macOS / Linux（Windows の場合は WSL2）
- **Docker / Docker Compose v2**：Docker Engine 28.0.0 以降を推奨（`docker version --format '{{.Server.Version}}'` で確認）
- **コマンド**：`curl`、`bash`、`python3`、`grep`
- **ポート変更**：環境変数 `LAB_PORT`（既定 `24420`）で変更できます（`.env` ではなくシェルの環境変数で、Compose とスクリプトの両方に渡してください）。

## 演習の手順

### 1. 脆弱性のある構成を起動して問題を再現する

```bash
docker compose up -d --build
./scripts/reproduce.sh
```

`ALL VULNERABILITY REPRODUCTION CHECKS PASSED` が出れば、4つの層の問題がすべて再現しています。ブラウザで `http://127.0.0.1:24420/college/distance/` を開くと、架空の誘導先（名前解決できない `.invalid` ドメイン）へ移ろうとします。

### 2. 4つの層を修正する

サービス名（`db`・`cms`・`web`）、公開の入口（`127.0.0.1:${LAB_PORT:-24420}` の nginx）、各 URL と API の形は変えずに直してください。デモ用の編集者トークンは `editor_college_demo_token`（`college` 担当）、`editor_univ_demo_token`（`univ` 担当）、`editor_corp_demo_token`（`corp` 担当）、無効な編集者 `editor_retired_demo_token` です。

1. **CMS の更新口（層1）**：`PUT /cms/api/pages` は `Authorization: Bearer <編集者トークン>` を必ず確かめ、無い・違う・無効（`active = false`）の場合は `401` を返して保存しない。正しい編集者の保存は引き続きできること。
2. **構成管理・影響範囲（層2）**：編集者は自分の担当サイト（`lab_editors.site_id`）のページだけを保存でき、ほかのサイトは `403`。`path` は `distance/index.html` のような、英小文字・数字・ハイフンのディレクトリと `index.html` の組だけを許し、`../`・絶対パス・バックスラッシュ・ほかの拡張子などは `400` で拒否する（解決後のパスがそのサイトの公開領域の中にあることも確かめる）。
3. **外部誘導の書き込み（層3）**：本文に `script`・`iframe`・`object`・`embed`・`base`・`meta`（`http-equiv="refresh"` を含む）などの要素、`on` で始まるイベント属性、`javascript:` などの危険な URL、許可していない外部の宛先への絶対 URL（`https://…`、`//…`）を含むページは `400` で保存しない（大文字小文字・文字参照・空白を混ぜた書き方も同じ）。サイト内へのリンクや `mailto:` を含む普通の本文は保存できること。
4. **照合・復元・記録（層4）**：CMS が保存した内容（と初期ページ）を基準として控え、公開ファイルと定期に照合する。基準と違うファイルは基準の内容に戻し、基準に無いファイルは消し、`lab_integrity_alerts`（`file_path`, `kind`, `expected_sha256`, `actual_sha256`）に記録する。`POST /cms/ops/integrity-scan`（`X-Ops-Token: ops_demo_token` が必要。無い・違う場合は `401`）で照合をすぐに流せるようにする。CMS を通した正しい更新は改ざんとして扱わないこと。

### 3. 停止・ブランチ切り替え・答え合わせ

`main` と `solution` は Compose のプロジェクト名を分けています（`jusnity-lab-d189-main` / `jusnity-lab-d189-solution`）。**ブランチを切り替える前に、必ず今のブランチで `docker compose down -v` を実行してポートとボリュームを解放してください。**

```bash
docker compose down -v
git checkout solution
docker compose up -d --build
./scripts/verify_fixed.sh
docker compose down -v
```

`solution` の構成に `main` の `reproduce.sh` を当てると、層1の攻撃（認証なしの保存）が `401` で止まり、失敗（終了コード 1）します。試すときは `git show main:scripts/reproduce.sh > scripts/reproduce_from_main.sh` のように `solution` 側の `scripts/` に写して実行してください（スクリプトは自分の場所を基準に動きます）。

## 関連リンク（Jusnity）

- 解説記事：[https://jusnity.shian.space/blog/security-incident-4c1c9dbe8787/](https://jusnity.shian.space/blog/security-incident-4c1c9dbe8787/)
- 実践演習の例題：[Jusnity の例題一覧](https://jusnity.shian.space/drills/)
- 法人研修・相談：[お問い合わせ（初回相談・見積もり無料）](https://jusnity.shian.space/contact/)
