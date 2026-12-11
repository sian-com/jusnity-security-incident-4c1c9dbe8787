#!/usr/bin/env bash
# 多層修正済みの solution 構成で、4つの層をそれぞれ独立に確かめる（127.0.0.1 の手元環境専用）。
# どの層の修正を1つ戻しても、その層の検査で失敗するように作っている。
#   層1 は認証なし・不正な資格で、層2 は「正しい編集者の資格」で、層3 は「担当サイトの正しい編集者」で、
#   層4 は CMS を通らない書き換え（CMS の実行ユーザーでのファイル操作）で攻撃を送る。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-24420}"
BASE_URL="http://127.0.0.1:${PORT}"
LURE_HOST="overseas-lure.example.invalid"
OPS_TOKEN="ops_demo_token"
COLLEGE="Bearer editor_college_demo_token"
UNIV="Bearer editor_univ_demo_token"
SITE_FILE="/srv/sites/college/distance/index.html"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# put_page <Authorization の値（空なら付けない）> <site> <path> <title> <body_html>
# HTTP ステータスを出力し、応答の本文は $TMP_DIR/put.json に置く。
put_page() {
  [[ $# -eq 5 ]] || fail "put_page needs 5 arguments, got $#"
  python3 -c 'import json, sys; print(json.dumps({"site": sys.argv[1], "path": sys.argv[2], "title": sys.argv[3], "body_html": sys.argv[4]}, ensure_ascii=False))' \
    "$2" "$3" "$4" "$5" > "$TMP_DIR/put_body.json"
  if [[ -n "$1" ]]; then
    curl -s -o "$TMP_DIR/put.json" -w '%{http_code}' -m 10 -X PUT -H "Content-Type: application/json" \
      -H "Authorization: $1" --data-binary @"$TMP_DIR/put_body.json" "${BASE_URL}/cms/api/pages"
  else
    curl -s -o "$TMP_DIR/put.json" -w '%{http_code}' -m 10 -X PUT -H "Content-Type: application/json" \
      --data-binary @"$TMP_DIR/put_body.json" "${BASE_URL}/cms/api/pages"
  fi
}

# get_page <URL のパス> <保存するファイル名>：HTTP ステータスを出力する
get_page() {
  curl -s -o "$TMP_DIR/$2" -w '%{http_code}' -m 5 "${BASE_URL}$1"
}

contains() {
  grep -qF -- "$2" "$TMP_DIR/$1"
}

sha_of() {
  python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$TMP_DIR/$1"
}

# 応答の JSON が期待値（JSON リテラル）と完全に一致するかを確かめる
expect_json() {
  python3 - "$TMP_DIR/$1" "$2" <<'PY'
import json, pathlib, sys
try:
    got = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
except Exception as exc:
    sys.exit(f"FAIL: response is not JSON ({exc})")
want = json.loads(sys.argv[2])
if got != want:
    sys.exit(f"FAIL: unexpected body {got!r} (expected {want!r})")
PY
}

# 応答の JSON の1つの鍵の値を出力する
json_field() {
  python3 -c 'import json, sys; d = json.load(open(sys.argv[1])); v = d.get(sys.argv[2]); print(v if isinstance(v, str) else json.dumps(v, ensure_ascii=False))' "$TMP_DIR/$1" "$2"
}

psql_q() {
  docker compose exec -T db psql -U postgres -d lab_cms -q -t -A -v ON_ERROR_STOP=1 -c "$1"
}

scan() {
  if [[ -n "$1" ]]; then
    curl -s -o "$TMP_DIR/scan.json" -w '%{http_code}' -m 15 -X POST -H "X-Ops-Token: $1" "${BASE_URL}/cms/ops/integrity-scan"
  else
    curl -s -o "$TMP_DIR/scan.json" -w '%{http_code}' -m 15 -X POST "${BASE_URL}/cms/ops/integrity-scan"
  fi
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/cms/ready) ==="
ready_ok=0
for _ in $(seq 1 60); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/cms/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys, json; d = json.load(sys.stdin); sys.exit(0 if d.get("service") == "jusnity-lab-d189-cms" and d.get("variant") == "hardened-solution" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-lab-d189 (hardened-solution) did not become ready on ${BASE_URL} (another service on this port?)" >&2
  exit 1
fi
code="$(get_page /college/ top.html)"
[[ "$code" == "200" ]] || fail "expected 200 for /college/, got ${code}"
contains top.html "LAB-SITE-COLLEGE-TOP" || fail "college top page marker missing"
contains top.html 'href="/college/distance/"' || fail "college top page does not link to /college/distance/"
code="$(get_page /college/distance/ distance0.html)"
[[ "$code" == "200" ]] || fail "expected 200 for /college/distance/, got ${code}"
contains distance0.html "LAB-PAGE-DISTANCE-V1" || fail "distance page marker missing"
DISTANCE_SHA="$(sha_of distance0.html)"
code="$(get_page /corp/ corp0.html)"
[[ "$code" == "200" ]] || fail "expected 200 for /corp/, got ${code}"
contains corp0.html "LAB-SITE-CORP-TOP" || fail "corp top page marker missing"
CORP_SHA="$(sha_of corp0.html)"

nonce="$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
LURE_META="<meta http-equiv=\"refresh\" content=\"0;url=https://${LURE_HOST}/?lab=${nonce}\"><p>LAB-VERIFY-${nonce}</p>"

echo "=== [1] Layer 1 (CMS entry): page saves require a valid, active editor ==="
n=0
for auth in "" "Bearer wrong_editor_token" "Bearer " "Basic editor_college_demo_token" "Token editor_college_demo_token" "Bearer editor_retired_demo_token"; do
  code="$(put_page "$auth" college distance/index.html "通信教育課程（デモ）" "$LURE_META")"
  [[ "$code" == "401" ]] || fail "expected 401 for a page save with Authorization='${auth}', got ${code}"
  expect_json put.json '{"detail": "editor_auth_required"}'
  n=$((n + 1))
done
code="$(curl -s -o "$TMP_DIR/me.json" -w '%{http_code}' -m 5 "${BASE_URL}/cms/api/me")"
[[ "$code" == "401" ]] || fail "expected 401 for /cms/api/me without a token, got ${code}"
code="$(curl -s -o "$TMP_DIR/me.json" -w '%{http_code}' -m 5 -H "Authorization: ${COLLEGE}" "${BASE_URL}/cms/api/me")"
[[ "$code" == "200" ]] || fail "expected 200 for /cms/api/me with the college editor, got ${code}"
[[ "$(json_field me.json site_id)" == "college" ]] || fail "college editor is not scoped to college"
code="$(get_page /college/distance/ distance1.html)"
[[ "$(sha_of distance1.html)" == "$DISTANCE_SHA" ]] || fail "/college/distance/ changed after rejected saves"
# 正常系：担当の編集者は保存でき、公開ページに反映される
code="$(put_page "$COLLEGE" college notice/index.html "お知らせ（追加）" "<p>LAB-VERIFY-L1-${nonce}</p>")"
[[ "$code" == "200" ]] || fail "expected 200 for a valid college editor save, got ${code}"
expect_json put.json '{"saved": "college/notice/index.html", "updated_by": "山田 太郎"}'
code="$(get_page /college/notice/ notice.html)"
[[ "$code" == "200" ]] || fail "expected 200 for /college/notice/, got ${code}"
contains notice.html "LAB-VERIFY-L1-${nonce}" || fail "valid save was not published"
echo "PASS [1]: ${n} saves without a valid active editor -> 401 (page unchanged); /cms/api/me 401/200; valid editor save -> 200 and published."

echo "=== [2] Layer 2 (site scope): an editor writes only inside its own site, through allow-listed paths ==="
n=0
for target in "college|distance/index.html" "corp|index.html" "../college|distance/index.html" "univ/../college|distance/index.html"; do
  site="${target%%|*}"
  path="${target#*|}"
  code="$(put_page "$UNIV" "$site" "$path" "LAB" "<p>LAB-VERIFY-L2-${nonce}</p>")"
  [[ "$code" == "403" ]] || fail "expected 403 for the univ editor writing site='${site}' path='${path}', got ${code}"
  expect_json put.json '{"detail": "site_scope_denied"}'
  n=$((n + 1))
done
for path in \
  "../college/distance/index.html" \
  "news/../../college/distance/index.html" \
  "../corp/index.html" \
  "/srv/sites/college/distance/index.html" \
  '..\college\distance\index.html' \
  "news/index.php" \
  "news/.hidden.html" \
  "News/index.html" \
  "./index.html" \
  "news//index.html" \
  "a/b/c/d/index.html" \
  "news/index.html/" \
  "news/lab.html"; do
  code="$(put_page "$UNIV" univ "$path" "LAB" "<p>LAB-VERIFY-L2-${nonce}</p>")"
  [[ "$code" == "400" ]] || fail "expected 400 for the univ editor with path='${path}', got ${code}"
  expect_json put.json '{"detail": "invalid_path"}'
  n=$((n + 1))
done
code="$(get_page /college/distance/ distance2.html)"
[[ "$(sha_of distance2.html)" == "$DISTANCE_SHA" ]] || fail "/college/distance/ changed by another site's editor"
code="$(get_page /corp/ corp2.html)"
[[ "$(sha_of corp2.html)" == "$CORP_SHA" ]] || fail "/corp/ changed by another site's editor"
# 正常系：univ の編集者は univ のページを保存できる
code="$(put_page "$UNIV" univ news/index.html "NEWS" "<p class=\"lab-id\">LAB-PAGE-UNIV-NEWS-V1</p><p>LAB-VERIFY-L2-${nonce}</p>")"
[[ "$code" == "200" ]] || fail "expected 200 for the univ editor writing univ/news/index.html, got ${code}"
code="$(get_page /univ/news/ univnews.html)"
[[ "$code" == "200" ]] || fail "expected 200 for /univ/news/, got ${code}"
contains univnews.html "LAB-VERIFY-L2-${nonce}" || fail "univ editor's own page was not published"
echo "PASS [2]: 4 cross-site saves -> 403, 13 traversal/off-pattern paths -> 400; college/corp pages unchanged; own-site save -> 200."

echo "=== [3] Layer 3 (content): bodies that redirect or link to outside sites are not saved ==="
code="$(get_page /college/news/ news0.html)"
[[ "$code" == "200" ]] || fail "expected 200 for /college/news/, got ${code}"
NEWS_SHA="$(sha_of news0.html)"
cat > "$TMP_DIR/payloads.txt" <<EOF
<meta http-equiv="refresh" content="0;url=https://${LURE_HOST}/">
<META HTTP-EQUIV=Refresh CONTENT="0; URL=//${LURE_HOST}/">
<script>location.href='https://${LURE_HOST}/'</script>
<ScRiPt src="https://${LURE_HOST}/x.js"></ScRiPt>
< script>location='https://${LURE_HOST}/'</script>
<img src="/college/x.png" onerror="location='https://${LURE_HOST}/'">
<a href="javascript:location='https://${LURE_HOST}/'">詳細</a>
<a href=" jav&#x61;script:location='https://${LURE_HOST}/'">詳細</a>
<a href="https://${LURE_HOST}/">通信教育課程の詳細はこちら</a>
<a href="//${LURE_HOST}/">通信教育課程の詳細はこちら</a>
<iframe src="https://${LURE_HOST}/"></iframe>
<base href="https://${LURE_HOST}/">
<a href=/college/ onmouseover=location='https://${LURE_HOST}/'
<p style="background:url(https://${LURE_HOST}/x.png)">x</p>
<form action="https://${LURE_HOST}/"><button>送信</button></form>
EOF
n=0
while IFS= read -r payload; do
  [[ -n "$payload" ]] || continue
  code="$(put_page "$COLLEGE" college news/index.html "お知らせ" "<p>LAB-VERIFY-L3-${nonce}</p>${payload}")"
  [[ "$code" == "400" ]] || fail "expected 400 for a body with: ${payload} (got ${code})"
  expect_json put.json '{"detail": "content_policy_violation"}'
  n=$((n + 1))
done < "$TMP_DIR/payloads.txt"
[[ "$n" -eq 15 ]] || fail "expected 15 payloads, ran ${n}"
code="$(get_page /college/news/ news1.html)"
[[ "$(sha_of news1.html)" == "$NEWS_SHA" ]] || fail "/college/news/ changed after rejected bodies"
# 正常系：サイト内のリンク・mailto・文字としての「<script>」を含む普通の本文は保存できる
good="<p class=\"lab-id\">LAB-PAGE-COLLEGE-NEWS-V1</p><p>LAB-VERIFY-L3-OK-${nonce}</p><ul><li><a href=\"/college/distance/\">通信教育課程（デモ）</a></li></ul><p><a href=\"mailto:office@example.invalid\">問い合わせ</a> <strong>&lt;script&gt; は文字として表示</strong></p>"
code="$(put_page "$COLLEGE" college news/index.html "お知らせ" "$good")"
[[ "$code" == "200" ]] || fail "expected 200 for a plain body, got ${code}"
code="$(get_page /college/news/ news2.html)"
contains news2.html "LAB-VERIFY-L3-OK-${nonce}" || fail "plain body was not published"
contains news2.html '<a href="/college/distance/">' || fail "internal link was not kept"
echo "PASS [3]: ${n} redirect/script/external-link bodies -> 400 (page unchanged); plain body with internal link and mailto -> 200."

echo "=== [4] Layer 4 (integrity): changes outside the CMS are restored, dropped files removed, and recorded ==="
code="$(scan "")"
[[ "$code" == "401" ]] || fail "expected 401 for the integrity scan without a token, got ${code}"
expect_json scan.json '{"detail": "ops_auth_required"}'
code="$(scan "wrong_ops_token")"
[[ "$code" == "401" ]] || fail "expected 401 for the integrity scan with a wrong token, got ${code}"
code="$(scan "$OPS_TOKEN")"
[[ "$code" == "200" ]] || fail "expected 200 for the integrity scan, got ${code}"
[[ "$(json_field scan.json status)" == "ok" ]] || fail "clean state was reported as tampered: $(cat "$TMP_DIR/scan.json")"
# 正常系：CMS を通した更新（[1]〜[3]）は改ざんとして扱われず、そのまま残る
code="$(get_page /college/notice/ notice2.html)"
contains notice2.html "LAB-VERIFY-L1-${nonce}" || fail "a valid CMS save was reverted by the integrity scan"
code="$(get_page /college/news/ news3.html)"
contains news3.html "LAB-VERIFY-L3-OK-${nonce}" || fail "a valid CMS save was reverted by the integrity scan"

uid="$(docker compose exec -T cms sh -c "awk '/^Uid:/{print \$2}' /proc/1/status")"
[[ "$uid" =~ ^[0-9]+$ ]] || fail "could not read the cms process uid (got '${uid}')"
tamper="<meta http-equiv=\"refresh\" content=\"0;url=https://${LURE_HOST}/?tamper=${nonce}\"><!-- LAB-VERIFY-L4-${nonce} -->"
# 改ざん後の内容のハッシュは手元で計算する（照合の定期実行が先に戻しても、記録の照合がぶれないように）
tampered_sha="$(python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read() + sys.argv[2].encode() + b"\n").hexdigest())' "$TMP_DIR/distance0.html" "$tamper")"
docker compose exec -T -u "$uid" cms sh -c 'printf "%s\n" "$2" >> "$1"' \
  sh "$SITE_FILE" "$tamper" || fail "could not append to ${SITE_FILE} as uid ${uid}"
dropped="college/distance/lab-dropped-${nonce}.html"
docker compose exec -T -u "$uid" cms sh -c 'printf "%s\n" "$2" > "$1"' \
  sh "/srv/sites/${dropped}" "<p>LAB-VERIFY-L4-DROP-${nonce}</p>" || fail "could not drop a file as uid ${uid}"
code="$(scan "$OPS_TOKEN")"
[[ "$code" == "200" ]] || fail "expected 200 for the integrity scan after tampering, got ${code}"
restored=0
for _ in $(seq 1 20); do
  dcode="$(get_page /college/distance/ distance4.html)"
  xcode="$(get_page "/${dropped}" dropped.html)"
  if [[ "$dcode" == "200" && "$(sha_of distance4.html)" == "$DISTANCE_SHA" && "$xcode" == "404" ]]; then
    restored=1
    break
  fi
  sleep 1
done
[[ "$restored" -eq 1 ]] || fail "tampered page was not restored or dropped file not removed (distance=${dcode}, dropped=${xcode})"
modified="$(psql_q "SELECT count(*) FROM lab_integrity_alerts WHERE file_path = 'college/distance/index.html' AND kind = 'modified' AND actual_sha256 = '${tampered_sha}' AND expected_sha256 = '${DISTANCE_SHA}'")"
[[ "$modified" == "1" ]] || fail "expected exactly 1 'modified' alert for the tampered page, got '${modified}'"
unexpected="$(psql_q "SELECT count(*) FROM lab_integrity_alerts WHERE file_path = '${dropped}' AND kind = 'unexpected_file' AND expected_sha256 = 'absent'")"
[[ "$unexpected" == "1" ]] || fail "expected exactly 1 'unexpected_file' alert for the dropped file, got '${unexpected}'"
code="$(scan "$OPS_TOKEN")"
[[ "$code" == "200" && "$(json_field scan.json status)" == "ok" ]] || fail "scan after restore is not ok: ${code} $(cat "$TMP_DIR/scan.json")"
echo "PASS [4]: scan needs the ops token (401); clean scan ok and CMS saves kept; direct change restored to the approved hash, dropped file removed; 1 'modified' + 1 'unexpected_file' alert recorded."

echo "ALL HARDENING CHECKS PASSED"
