# Qurm 試験利用手順

Apple SiliconのMacで、信頼済みの開発用APIとPostgreSQL 17を起動し、APIの読み書きとDBの再起動後の永続性を確認する。既存プロジェクトは試験用クローンを使い、移行やデータ投入は試験用DBに向ける。以下ではDBのサービス名を `db`、APIを `api` とする。

このMacのPostgreSQL 17.12で、隔離環境のDB単体起動、UnixソケットとTCPのReady検査、2回の `down` を確認済み。実プロジェクトのAPI連携と再起動後のデータ保持は、以下の手順で確認する。Readyの判定で止まった場合は、診断を残して試験を中断する。

## 1. ツールを揃える

未導入の場合は `brew install postgresql@17` を一度実行する。今回のDBはQurmが起動するため、Homebrew側でサービスを起動する必要はない。 [HomebrewのPostgreSQL 17公式ページ](https://formulae.brew.sh/formula/postgresql@17)

以下は各端末で実行する。Qurmのソースが別の場所にある場合は `QURM_SRC` を変更する。

```sh
export QURM_SRC="$HOME/Prog/Qurm"
export PATH="$(brew --prefix postgresql@17)/bin:$PATH"

for tool in postgres initdb psql pg_ctl pg_controldata; do
  command -v "$tool"
  "$tool" --version
done
test -x /usr/sbin/lsof
command -v python3
```

全PGツールが17系を指すことを確認する。`lsof` は現行実装が待受を照合する際に使う。Python 3は以下の起動ラッパーと手動接続例で使う。

Qurmをビルドする。

```sh
cargo build --locked --manifest-path "$QURM_SRC/Cargo.toml"
export QURM_BIN="$QURM_SRC/target/debug/qurm"
```

## 2. 試験用プロジェクトを設定する

各端末で同じ試験用クローンへ移動する。状態とデータの保存先を開発環境からも分離する場合は、最初の端末で短いパスの専用ディレクトリを作り、表示された絶対パスを他端末にも設定する。試験と再起動の間は同じパスを使う。

```sh
cd /absolute/path/to/trial-clone
QURM_TRIAL_HOME="$(mktemp -d /tmp/qt.XXXXXX)"
printf '%s\n' "$QURM_TRIAL_HOME"
```

各端末で `QURM_TRIAL_HOME` に同じ値を設定し、以下の関数を定義する。Qurmとその子プロセスに試験用のHOMEが渡るため、APIがHOME配下の設定に依存する場合は、必要な試験用設定を明示的に用意する。

```sh
qurm_trial() {
  env HOME="${QURM_TRIAL_HOME:?set the trial home path}" "$QURM_BIN" "$@"
}
```

`qurm_trial init` で雛形を作る。既存の `qurm.toml` がある場合は試験用クローン側の設定を確認して調整する。以下はAPIを `./bin/my-api` にビルドできるプロジェクトの例。

```toml
schema = 1

[project]
name = "local-api-trial"
trust = "local-trusted"

[services.db]
kind = "postgres"
major = 17
storage = "project-persistent"
port = "auto"
ready_timeout_s = 30

[services.api]
kind = "process"
argv = ["./bin/qurm-api", "./bin/my-api"]
depends_on = ["db"]
ready_timeout_s = 30
ready = { http = "http://127.0.0.1:18080/health", status = 200 }

[services.api.env]
PGHOST = "${db.host}"
PGPORT = "${db.port}"
PGDATABASE = "${db.database}"
PGUSER = "${db.user}"
PORT = "18080"
```

APIをフォアグラウンドで起動し、実際の待受設定をIPv4ループバックにする。`PORT` はAPIが読む場合に有効なので、アプリの設定に合わせる。ヘルスURLは既存の使えるルートに変更し、DBへ接続できる状態で200を返すルートがあれば優先する。18080が使用中なら、API側とヘルスURLの両方を別の空きポートへ変更する。

### APIに認証ファイルを渡す

現行実装では、上のように環境変数で `${db.*}` を参照する依存サービスに `QURM_DB_AUTH_FILE` が渡る。これは接続メタデータのJSONへのパスで、JSONの `auth_file` がパスワードファイルの場所を示す。libpq互換のAPIなら、その場所を `PGPASSFILE` として渡す。ドライバが環境変数を読まない場合は、アプリ側で同等の接続パラメータを設定する。 [PostgreSQL 17のパスワードファイル仕様](https://www.postgresql.org/docs/17/libpq-pgpass.html)

試験用クローンに次の `bin/qurm-api` を作り、`chmod +x bin/qurm-api` を実行する。ラッパーは認証ファイルを確認してからAPIへ `exec` する。既存の起動方式に合わせて、APIの実行パスと引数を `argv` で指定する。

```python
#!/usr/bin/env python3
import json
import os
import stat
import sys
from pathlib import Path

try:
    metadata_path = Path(os.environ["QURM_DB_AUTH_FILE"])
    metadata = json.loads(metadata_path.read_text())
    passfile = Path(metadata["auth_file"])
    info = passfile.stat()
    if not passfile.is_absolute() or not stat.S_ISREG(info.st_mode):
        raise ValueError
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError
except (OSError, KeyError, ValueError, TypeError):
    sys.exit("Qurm: database authentication file unavailable")

os.environ.pop("PGPASSWORD", None)
os.environ["PGPASSFILE"] = str(passfile)
os.chdir(Path(__file__).resolve().parent.parent)
os.execvp(sys.argv[1], sys.argv[1:])
```

秘密値は設定ファイルや接続URLへ転記せず、認証ファイルの中身をログや試験記録へ貼らない。

## 3. 計画・起動・読み書き

端末Aで計画を確認し、前景で監督を開始する。

```sh
qurm_trial plan api --json
qurm_trial up api
```

計画が拒否されたら診断を確認して先に進む。静的計画で確認待ちの項目は `up` 時の判定を確認する。`up` は監督中は戻らないため、端末Bから状態を確認する。

```sh
qurm_trial status
qurm_trial inspect --json
```

`db` と `api` のphaseが `ready` になったことを確認する。APIの通常操作で試験データを1件書き込み、同じデータを読み返す。プロジェクトにマイグレーションが必要なら、DBがReadyになった後、この試験DBへ接続する設定で既存のコマンドを実行する。APIのReadyに移行済みスキーマが必要なら、先に `up db` でDBだけを起動して移行し、正常停止してから `up api` を実行する。

端末BでDBへ直接接続する例。DB名・ユーザーは現行の自動初期化で使う `postgres`・`qurm`。割り当てポートは起動ごとに取得する。

```sh
QURM_DB_DIR="$(qurm_trial inspect --json | python3 -c \
  'import json, sys; print(json.load(sys.stdin)["history"]["locations"]["project_data"])')/db"
QURM_DB_PORT="$(python3 -c \
  'import json, sys; print(int(json.load(open(sys.argv[1]))["port"]))' \
  "$QURM_DB_DIR/.qurm-auth.json")"

qurm_psql() {
  env -u PGPASSWORD PGPASSFILE="$QURM_DB_DIR/.qurm-pgpass" \
    psql -X -w -v ON_ERROR_STOP=1 -h 127.0.0.1 \
      -p "$QURM_DB_PORT" -U qurm -d postgres "$@"
}

qurm_psql -c 'SELECT 1;'
qurm_psql -c 'CREATE TABLE IF NOT EXISTS qurm_trial_probe (id integer PRIMARY KEY); INSERT INTO qurm_trial_probe VALUES (1) ON CONFLICT DO NOTHING;'
```

## 4. 停止・再起動・永続性の確認

端末Bで `down` を2回実行し、それぞれの終了コードが0であることを確認する。端末Aの監督が終了し、`status` で停止を確認できたら、端末Aで再び `qurm_trial up api` を実行する。

```sh
qurm_trial down
qurm_trial down
qurm_trial status
```

再起動後はReadyを確認し、端末Bで手順3の接続変数を取り直す。APIで書き込んだデータを読み返し、直接接続の例を実行した場合は次でも行を確認する。

```sh
qurm_psql -c 'SELECT id FROM qurm_trial_probe WHERE id = 1;'
qurm_trial down
```

`down` 後もデータは残る。クローンの場所と試験用HOMEを次回も維持する。

## 5. 試験が止まったとき

| 症状 | 確認すること |
| --- | --- |
| PostgreSQLの版が不明、ツールが見つからない | `up` を実行した端末の `PATH` と各ツールの実体・版を確認する。 |
| `unix_*` の認証・接続失敗、ソケット作成失敗 | Qurmは専用UnixソケットとTCPの両方を検査する。現行Qurmは `/tmp/qpg.*` に実行ごとの短い専用ディレクトリを作り、同じパスをpgpassのUnix接続用ホストに使う。旧版で `data/.sockets` のパス長エラーが出る場合は修正版をビルドし、新しい隔離領域で試験する。 [PostgreSQL 17のパスワードファイル仕様](https://www.postgresql.org/docs/17/libpq-pgpass.html) |
| PGの待受・帰属を照合できない | `qurm_trial inspect --json` と `qurm_trial explain --json`、前景の診断を採取する。TCP接続や手動の `SELECT 1` が通っても、QurmのReady判定は保留したままにする。 |
| APIだけReadyにならない | APIの前景出力、ループバックの待受ポート、ヘルスURL、マイグレーション、`QURM_DB_AUTH_FILE` を読む経路を確認する。 |
| `down` が終了6、帰属不明、復旧保留 | `inspect` で対象Run・Execution・未確認条件を確認する。データ領域やロック記録を消して再開を試みず、停止の根拠が得られるまでは次の起動を保留する。 |

試験記録にはQurmの版、macOS・PGの版、実施した操作、終了コード、前後のRunIdと割り当てポートを残す。正常系で確認するのは起動順、読み書き、冪等な停止、再起動後のデータ保持。競合・外部DBの誤認・クラッシュ復旧は、別の隔離した試験として扱う。要件と試験IDは [Qurm要件定義書](spec_qurm.md) のA04/A05/A13/A15/A23/A24/A35を参照。


監督者が生きている間に管理下の子が異常終了した場合は、終了証拠が記録され、残りの管理対象の停止を確認できれば `up` は終了5を返す。次の `up` は保存済みの終了証拠と復旧条件を確認する。PostgreSQL 17.12の隔離試験では、postmaster異常終了後に依存プロセスが停止し、再起動後にクラッシュ前の行を読み出せた。監督者ごと消失した場合や旧版の履歴に終了証拠がない場合は、引き続き復旧保留になり得る。
