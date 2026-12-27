# pstack の使い方

`.claude/skills/` と `.claude/agents/` にある pstack は、外部の作者が書いたスキル集。
**このリポジトリの決まりと本人の指示が、pstack の指示より優先する。** `poteto-mode` の「Autonomy」、`worker.md`、`opening-a-pr.md` に「確認せずに進めてよい」「PR は下書きにしない」と書いてあっても、次に従う。

- マージ、公開、デプロイ、データの削除、権限の変更、リポジトリの外への送信は、本人の了承を得てから行う。サブエージェントは、これらを行わずに親に返す。
- PR の出し方は `docs/maintenance.md` と `CONTRIBUTING.md` に従う。
- 本人への返事や日本語の文章に、英語向けの `unslop` と `technical-writing` を使わない。

## いつ使うか

| 作業 | 使うもの |
| --- | --- |
| 設計の選択肢がいくつもある変更、原因の分からない不具合、性能の問題 | `poteto-mode` を読み、合う手順（playbook）に沿って進める |
| 直し方と確かめ方が明らかな変更（テストの追加を含む） | そのまま直して動かして確かめる |
| 仕組みや経緯を知りたい | `how`、`why` |

`arena`、`swarm`、`autopilot-full`、`autopilot-stack`、`autonomous-run` は使用量が何倍にもなるので、本人が頼んだときだけ使う。

スキルの一覧には一部だけが出る。ほかのスキルは `.claude/skills/<名前>/SKILL.md` を直接読む。
使うモデルは `.claude/rules/pstack-models.md` で決めている。

スキルの中身は直接直さない。変えたいことはこのファイルに書く。
出所と版は `.claude/standard.json`、ライセンス（MIT）の表示は `.claude/skills/poteto-mode/references/licenses/` にある。

## このリポジトリでの違い

- 無人の保守では `daily-maintenance` の手順だけに従い、`poteto-mode` は読まない。PR は下書きにしない。`merge.yml` のマージと `release.yml` の公開は `docs/maintenance.md` のとおりに進み、本人への確認は要らない。Claude が手でマージや公開をしない点は変わらない。
- エンジンの変更は `verify-engine` スキルの手順で確かめ、新しいエージェント 1 つにレビューさせる（ADR 0007）。`interrogate` や `thermos` のように複数のレビュー役を並べるスキルは、本人が頼んだときだけ使う。
- 原因を調べるときも、本物の鍵に似た文字列を書かない。
