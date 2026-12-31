<p align="center">
  <img src="assets/social-preview.png" alt="diff-radar — AI生成の巨大Git diffをアルファベット順ではなくリスク順でレビュー" width="100%" />
</p>

<h1 align="center">diff-radar</h1>

<p align="center">
  <strong>20ファイルのAI生成 diff を、アルファベット順ではなく「リスク順」でレビュー。完全オフライン・LLM APIキー不要・ゼロ依存。</strong><br/>
  削除・スキップされたテスト、AI省略コメント（<code>// ... rest of existing code ...</code>）、破壊的API/DB変更、握り潰された例外、セキュリティ退行を数ミリ秒で検出し、ターミナル・インタラクティブHTML・PRコメントMarkdown・MCPサーバーで出力します。
</p>

<p align="center">
  <a href="README.md">English README</a> ·
  <a href="#クイックスタート">クイックスタート</a> ·
  <a href="#21種のリスクaiスロップ検出ルール">21検出ルール</a> ·
  <a href="#インタラクティブhtmlとprコメント出力">HTML / Markdown</a> ·
  <a href="#mcpサーバー--クロスエージェントスキル">MCP &amp; Skill</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

---

## 解決する課題

Claude Code・Codex・Cursor などのエージェントが数分で18ファイルを一気に書き換えたとき、通常の `git diff` は**ファイル名のアルファベット順**に並ぶため、`DROP TABLE`・TLS検証無効化・`it.skip` されたテスト・`// ... existing code ...` の省略コメントが、ロックファイルやドキュメント変更に埋もれてしまいます。

`diff-radar` は **外部API通信ゼロ・ランタイム依存ゼロ** で手元の Unified Diff を数ミリ秒解析し、以下を即座に提示します：
1. **マージ判定とリスクスコア（0〜100）**：`BLOCK` / `REVIEW CAREFULLY` / `LOOKS GOOD`
2. **推奨レビュー順（`#1 → #N`）**：影響範囲と危険度が高いファイルを先頭へ並べ、lockfile やドキュメントは末尾へ自動分離
3. **21種の決定論的リスク & AIスロップ検出**：正確な `file:line`・秘密情報マスク済みの差分証拠・修正方針

---

## デモ出力（組み込みの10ファイル AI生成PRサンプル）

<p align="center">
  <img src="assets/radar-demo.svg" alt="diff-radar デモ リスクカード SVG" width="100%" />
</p>

## クイックスタート

```bash
# 未コミット＆ステージ済みの差分をリスク順レビュー
npx diff-radar

# ステージ済み差分のみ検査（高リスクで終了コード1 → pre-commitゲートに最適）
npx diff-radar --staged --fail-on high

# ブランチ差分を検査
npx diff-radar main..HEAD

# 外部CDNゼロのインタラクティブ・ダークモードHTMLレビュー画面を生成
npx diff-radar main..HEAD --html review.html

# GitHub PRコメントにそのまま貼れる Markdown サマリーを出力
npx diff-radar main..HEAD --markdown

# GitHub CLI (gh pr diff) の出力をパイプで直接レビュー
gh pr diff 42 | npx diff-radar --stdin

# 組み込みの10ファイルAI生成PRデモを今すぐ体験
npx diff-radar --demo
```

---

## 21種のリスク・AIスロップ検出ルール（6カテゴリ）

| カテゴリ | ルールID | 重大度 | 検出対象 |
| :--- | :--- | :---: | :--- |
| **Security** | `SEC-CREDENTIAL-ADDED` | CRITICAL | `+` 行への APIキー・トークン・PEM秘密鍵直書き（出力時は自動伏字化） |
| **Security** | `SEC-DANGEROUS-EXEC` | CRITICAL | `eval(`・`execSync(`・`shell: true`・`os.system(`・`curl \| bash` の追加 |
| **Security** | `SEC-SQL-INJECTION` | CRITICAL | テンプレート文字列・f-string・文字列結合による SQL インジェクション |
| **Security** | `SEC-XSS-UNSAFE-HTML` | HIGH | `dangerouslySetInnerHTML`・`.innerHTML =`・`v-html`・`document.write(` |
| **Security** | `SEC-AUTH-CORS-WEAKENED` | CRITICAL/HIGH | `rejectUnauthorized: false`・`verify=False`・CORS `*`・認証チェックの削除 |
| **Security** | `SEC-INFRA-PERMISSION-WEAKENED` | CRITICAL/HIGH | IAM のワイルドカード、Kubernetes の特権・root 実行、GitHub Actions の `write-all`・`pull_request_target` の追加 |
| **Data & Schema** | `SCHEMA-DESTRUCTIVE-SQL` | CRITICAL | `DROP TABLE`・`DROP COLUMN`・`TRUNCATE`・`WHERE` なしの `DELETE FROM` |
| **Data & Schema** | `SCHEMA-INFRA-CONFIG` | HIGH/MEDIUM | `Dockerfile`・Terraform/k8s・`.env*`・`.mcp.json`・`AGENTS.md`・`CLAUDE.md` の変更 |
| **API & Deps** | `API-BREAKING-REMOVAL` | HIGH | 公開 `export` / `pub fn` / `def` や HTTP ルートの削除（再エクスポートなし） |
| **API & Deps** | `DEP-SUPPLY-CHAIN` | CRITICAL/MEDIUM | `package.json` への `preinstall`/`postinstall` 追加、新規依存パッケージ追加 |
| **Reliability** | `REL-SWALLOWED-ERROR` | HIGH | 空の `catch {}`・`.catch(() => {})`・`except: pass` による例外握り潰し |
| **Reliability** | `REL-GUARD-REMOVED` | HIGH/MEDIUM | 代替なしの `throw`・`try`・バリデーションガード削除 |
| **Reliability** | `REL-ASYNC-HAZARD` | MEDIUM | 既存 `await` の削除、終了条件なし `while (true)` / 未解放 `setInterval` |
| **Test Integrity** | `TEST-DELETED-OR-SKIPPED` | CRITICAL/HIGH | テストファイル削除、テストケース削除、`.skip(` / `.only(` / `@pytest.mark.skip` / `#[ignore]` 追加 |
| **Test Integrity** | `TEST-ASSERTION-WEAKENED` | HIGH | 変更されたテストファイル内でのアサーション（`expect`/`assert`）の純減 |
| **Test Integrity** | `TEST-UNTESTED-SRC` | MEDIUM | 本番コード15行以上追加に対し、対応テストが未更新 |
| **AI-Slop** | `SLOP-AI-TRUNCATION` | CRITICAL/HIGH | `// ... existing code ...`・`// ... rest of` 等のAIコード省略プレースホルダー |
| **AI-Slop** | `SLOP-LINT-BYPASS` | MEDIUM | `@ts-ignore`・`eslint-disable`・`# noqa`・`# type: ignore`・`#[allow(...)]` の新規追加 |
| **AI-Slop** | `SLOP-DEBUG-LEFTOVER` | LOW/MEDIUM | `console.log(`・`debugger;`・`breakpoint()`・`pdb.set_trace()` の消し忘れ |
| **AI-Slop** | `SLOP-TYPE-ESCAPE` | LOW | TypeScript での `: any`・`as any`・`as unknown as` の新規追加 |
| **AI-Slop** | `SLOP-TODO-ADDED` | LOW | `TODO`・`FIXME`・`HACK`・`NotImplementedError` の新規追加 |

---

## インタラクティブHTMLとPRコメント出力

- **`--html review.html`**：外部CDN一切不要の単一HTMLレビューアプリを生成。`localStorage` 永続化付きチェックリスト（確認済みファイルをチェック）、重大度・カテゴリ・ノイズ非表示フィルタ、展開式 Unified Diff ハンク＋問題行の直下にリスク警告バナーをインライン表示。
- **`--markdown`**：GitHub PR コメントにそのまま貼れる判定・推奨レビュー順テーブル・詳細リストを生成。
- **`--svg radar.svg`**：`860×400` ダークテーマ SVG カードを出力。

---

## MCPサーバー & クロスエージェントスキル

AIエージェント自身が「作業完了」と報告する前に自分の差分をセルフレビューできます。

```bash
# 各エージェント用 SKILL.md を 1 コマンド導入
npx diff-radar skill --install claude
npx diff-radar skill --install codex
npx diff-radar skill --install antigravity
npx diff-radar skill --install cursor
```

`.mcp.json` や `~/.codex/config.toml` に `diff-radar mcp` を登録すると、読み取り専用ツール `radar_review_diff` / `radar_review_patch` / `radar_reading_order` が利用できます。

## 関連ゼロ依存ツール（3部作）

- **[`ctx-xray`](https://github.com/amu815/ctx-xray)** — 開始前：`AGENTS.md` / `CLAUDE.md` / Skills / Hooks / `.mcp.json` のトークン税・設定矛盾・ステルスUnicode注入を診断
- **[`mcp-sieve`](https://github.com/amu815/mcp-sieve)** — 実行中：遅延ロード MCP ゲートウェイでスキーマ消費を最大 99% 削減＆ランタイム保護
- **`diff-radar`** — コミット・マージ前：巨大 diff / AI生成PRをリスク順でローカル高速レビュー

## ライセンス

MIT License © [amu815](https://github.com/amu815)
