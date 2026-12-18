# Qurm

**開発中だけ、MacでPostgreSQLとローカルAPIを起動する。作業が終わったら、データは残してプロセスを止める。**

Qurmは、信頼済みのローカル開発環境向けのRust製CLIです。プロジェクトの `qurm.toml` にサービスと依存関係を記述すると、起動前に計画を確認できます。たとえば、PostgreSQLが利用可能だと確認してから、そのDBに依存するAPIを起動します。常駐デーモンやDocker Desktopは不要です。

> **試験版 v0.1:** Apple Silicon搭載のmacOSとPostgreSQL 17が対象です。Docker Compose互換ではなく、本番運用や未信頼コードの隔離には使えません。サービスはネイティブプロセスとして動きます。

## まずDB単体を試す

Rust/CargoとHomebrewが必要です。DBはQurmから起動するので、`brew services start` は不要です。既存プロジェクトや本番のデータではなく、下記のような空の試験用ディレクトリで試してください。

```sh
brew install postgresql@17
export PATH="$(brew --prefix postgresql@17)/bin:$PATH"

git clone https://github.com/otaku46/Qurm.git
cd Qurm
cargo build --locked
export QURM_BIN="$PWD/target/debug/qurm"

export QURM_TRIAL="$(mktemp -d /tmp/qurm-trial.XXXXXX)"
mkdir -p "$QURM_TRIAL/home" "$QURM_TRIAL/project"
cd "$QURM_TRIAL/project"
cat > qurm.toml <<'TOML'
schema = 1

[project]
name = "qurm-db-trial"
trust = "local-trusted"

[services.db]
kind = "postgres"
major = 17
storage = "project-persistent"
port = "auto"
ready_timeout_s = 30
TOML

env HOME="$QURM_TRIAL/home" "$QURM_BIN" plan db --json
env HOME="$QURM_TRIAL/home" "$QURM_BIN" up db
```

`plan` は読み取り専用で、DBの初期化やポートの確保はしません。`up` は**前景で監督を続けます**。別の端末で状態を確認したり停止したりするときは、同じプロジェクトに移動し、同じ試験用 `HOME` と `QURM_BIN` を指定して `status`、`inspect --json`、`down` を実行します。起動した端末では Ctrl+C でも停止を要求できます。

DBのデータは正常停止後も残ります。再利用するときはプロジェクトの場所と試験用 `HOME` を変えないでください。APIをつなぐ例、認証情報の渡し方、再起動後にデータを読み返す方法は [試験利用手順](docs/trial-usage.md) にあります。

## 何を根拠に起動・停止するか

- `plan`: 依存順と必要条件を確認します。以前の計画をそのまま許可にせず、`up` 時に再検査します。
- `status` / `inspect --json` / `explain --json`: 現在の状態、実行履歴、判断の根拠を確認します。
- `down`: 管理対象の停止を要求します。ポートが開いているだけでは自分が起動したDBとはみなしません。帰属や停止を確認できないときは、成功扱いにせず復旧を保留します。

長期的には「何を起動したいか」と「実際に何が起きたか」を分け、要求と観測結果から実行方法を選べる仕組みを目指しています。現在のバックエンドは単一ホストのNative実行のみです。設計の詳細は [要件定義書](docs/spec_qurm.md) と [M0設計](docs/design_qurm.md) を参照してください。
