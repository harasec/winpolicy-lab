# Windows Server 2022 日本語版の検証環境

東京に `t3.medium` を 1 台、ドメインを試すときは 2 台か 3 台起動する。公開 IPv4 は外向き通信に使う。インターネットからの受信はゼロ、外への送信は TCP 80・443 のみ。接続には SSM を使う。暗号化した gp3 30 GiB のルートディスクは終了時に削除される。

**費用の目安**は Windows のインスタンス料金が 1 時間 $0.0728、既定の 3 時間で $0.2184。2 台、3 台なら台数分になる（東京、2026-12-23 確認の提示単価）。EBS、公開 IPv4、データ転送などの料金は別途。CPU クレジットは unlimited で、ベースラインを超えて使い続けた分に追加料金がかかる（T3 は起動時のクレジットが無く、standard では初回の起動が極端に遅くなるため）。作業が終わったら期限前でも `down` する。

## 初回

Linux コンテナで Bash、Terraform 1.6 以上、AWS CLI v2、Session Manager プラグイン、jq、zip、GNU coreutils・findutils を使う。以下はリポジトリのルートで実行する。

1. 管理者が [IAM の手順](iam/README.md)でロールとインスタンスプロファイルを作り、コンテナに `winpolicy` を設定する。既存の `ops` と同じアカウントを使う。
2. `terraform -chdir=infra/terraform init` で初期化する。
3. `infra/session.sh network` で Terraform の plan を表示し、対象と変更内容を確認する。この段階では適用しない。
4. `infra/session.sh network --apply` で専用 VPC、パブリックサブネット、IGW、ルート、空の既定 SG、専用 SG 2 つと NIC タグ用の起動テンプレートを作る。どちらも `ops` を使い、対象を絞るため Terraform の `-target` 警告が出る。適用時には計画を再計算し、確認入力を省略する。

Terraform は `aws login` 方式のプロファイルを読めない（AWS プロバイダーが `failed to load assume role` で止まる。2026-12-23 に確認）。スクリプトは `aws configure export-credentials` で得た一時的な認証情報を、Terraform の子プロセスの環境変数にだけ渡す。

**state は 1 つの作業場所だけで使う。** ローカルの `infra/terraform/` に保存され、git worktree を削除すると state も一緒に消える。全撤去まで同じ作業ディレクトリと既定ワークスペースを維持し、state とバックアップは非公開で保管する。別のコピーや端末から並行操作しない。`network` 以外は `winpolicy` を使う。スクリプト内の Terraform 適用は確認入力を省略する。

## 毎回の操作

```bash
infra/session.sh up
infra/session.sh status
infra/session.sh push
infra/session.sh run -- 'Set-Location C:\winpolicy-lab; Get-ChildItem'
infra/session.sh reboot
infra/session.sh status
infra/session.sh down
```

- `up` は同じタグの未終了インスタンスがある場合や事前検索に失敗した場合、何も削除せずに中止する。起動を試みた後の失敗時は `down` と同じ片付けを行い、失敗を返す。
- 起動後は SSM の Online を 10 秒間隔で最大 90 回確認し、終了タスクの期限を最大 6 回、再試行の間隔を 10 秒として読み取る。期限は現在より後で、EC2 の起動時刻（`LaunchTime`）から 8 時間以内である必要がある。`reboot` は Windows の `LastBootUpTime` の変化も確認する。各 API 呼び出しとコマンド実行の時間は待機間隔に含まない。
- `status` は東京の `Project=winpolicy-lab` を検索し、ID・状態・EC2 起動時刻を表示する。稼働中は SSM でタスクの絶対期限を UTC で読む。オフラインの間は期限不明となる。タスクが見つからない場合は初期化後に再確認し、登録失敗ならすぐ `down` する。
- `push` には `policies/`、`src/`、`tools/*.ps1`、`tests/`、`Invoke-WinPolicy.ps1` が必要。単体試験（`tests/Unit/`）は送らない。先に `C:\winpolicy-lab` を作り、作成時に親からの権限継承を切って、Administrators と SYSTEM だけにフルコントロールを付与する。展開先が再解析ポイントの場合や、所有者がこの 2 者以外の場合、権限が想定と異なる場合は中止する。通常ファイルを ZIP にし、base64 を 56,000 文字ずつに分けて、展開先の下の一時フォルダーへ送る。結合した ZIP の SHA256 が一致したときだけ `C:\winpolicy-lab` に上書き展開し、一時フォルダーを消す。送信の途中で失敗すると、一時フォルダーは残る。削除済みのファイルは自動で消えない。未追跡のファイルも含むため、対象に秘密情報を置かない。
- `push` と `run` は、1 回に送る JSON が 60,000 バイトを超えると、送信前に中止する。`run` のスクリプトは分割しない。
- `run --` の後の PowerShell は Bash の単一引用符で囲む。SSM が返す標準出力・標準エラーと終了コードを返す。外部プログラムの終了コードを伝えるには PowerShell 側で `exit $LASTEXITCODE` を使う。出力は SSM の取得上限で切れる場合がある。実行上限は 1200 秒、結果取得は 2 秒間隔で最大 660 回。タイムアウトしてもリモート処理が残る場合がある。実行内容は SSM に残るため秘密を渡さない。

### 期限と AMI

既定では Amazon 所有の `Windows_Server-2022-Japanese-Full-Base-*` の最新を使う。版を固定する場合は `TF_VAR_ami_id` に東京の該当 AMI ID を指定する。`TF_VAR_ttl_minutes=60 infra/session.sh up` のように起動時に期限を変更できる（30〜480 の整数、既定 180）。稼働中の AMI や期限は更新しない。

初回の Windows 起動時刻に TTL を足した日時に、SYSTEM のタスク `WinPolicyLabShutdown` が `shutdown.exe /s /f /t 0` を実行する。登録に失敗した場合は直ちに同じコマンドを実行する。OS のシャットダウンで EC2 は終了する。Windows の起動は EC2 の起動より遅れることがあり、TTL が 480 分に近いと `up` の 8 時間の上限を超えて片付けが始まる場合がある。

再起動で期限は延びない。期限を過ぎてから起動した場合は `StartWhenAvailable` により実行可能になり次第動く。停止中や OS 障害時にはタスクが動かないので、費用の上限としては使えない。

## ドメインを試すとき

```bash
infra/session.sh up --domain
infra/domain.sh
infra/session.sh run dc -- 'Get-ADDomain'
infra/session.sh push member
infra/session.sh run member -- 'gpresult /r /scope computer'
infra/session.sh down
```

- `up --domain` は、ドメインコントローラー（`dc`）とメンバーサーバー（`member`）を起動する。この組の間だけは、専用 SG がすべての通信を許可する。この SG は 1 台のときには付かない。
- `domain.sh` は `lab.test` のフォレストを作り、メンバーサーバーを `OU=Servers` に参加させる。オフライン参加（`djoin`）を使うので、管理者のパスワードは要らない。参加用の情報は画面に出さないが、SSM のコマンド履歴とメンバーサーバーのログには残る。2 台を消せば使えなくなる。
- 2026-12-23 の実績では、2 台の起動に約 2 分、`domain.sh` に約 8 分かかった。
- 途中で失敗したら、原因を直して `domain.sh` をもう一度実行する。済んだ手順は飛ばすので、2 台を作り直さなくてよい。
- 以前の版で `network --apply` を済ませた環境では、`up` の前にもう一度実行する。専用 SG が 1 つ増えている。
- ドメインのときは、`push`、`run`、`reboot`、`rdp` に `dc`、`dc2`、`member` のどれかを付ける。付けないとエラーになる。
- メンバーサーバーの DNS は DC に向く。DC を先に止めると、メンバーサーバーは SSM につながらなくなる。消すのは `down` で一度に行う。
- DC は、起動してから自分の DNS が動き出すまでの約 45 秒間、名前を引けない。その間に接続先を調べた SSM エージェントは休止し、20 分つながらない。`domain.sh` は、休止しているエージェントを入れ直すタスク `WinPolicyLabAgent` を各 DC に登録する。タスクは起動の 90 秒後に始まり、接続先の名前を引けるようになるまで最長 10 分待つ。休止していないエージェントには触らない。
- メンバーサーバーにはこのタスクを入れない。DC と同時に起動すると、同じ理由で休止することがある。再起動すると待ち時間が最初からになるので、そのまま 20 分待つ。

DC を 2 台にするときは、両方のコマンドに `2` を付ける。

```bash
infra/session.sh up --domain 2
infra/domain.sh 2
infra/session.sh run dc2 -- 'repadmin /showrepl'
```

- 1 台ずつ再起動すれば、相手の DNS が答えるので、SSM エージェントは休止しない。2 台を同時に再起動すると、DNS が動き出すまで約 2 分かかり、両方のエージェントが休止する。`WinPolicyLabAgent` が起こすので、約 2 分半でつながる（2026-12-27 に確認）。
- 2 台目（`dc2`）は、いったんドメインに参加させてから昇格させる。昇格にはドメインの管理者が要るので、一時のアカウント `labpromoter` を作り、終わったら消す。途中で失敗しても消す。消せなかったときはその旨を表示するので、`domain.sh 2` をもう一度実行する。
- `labpromoter` のパスワードは画面に出さないが、参加用の情報と同じく SSM のコマンド履歴には残る。アカウントを消せば使えなくなる。
- DNS は、2 台の DC が互いに相手を先に見て、次に自分を見る。メンバーサーバーは `dc`、`dc2` の順に見る。
- 作った直後は、`dc2` の変更が `dc` に届かない。Windows が複製の経路を作り直すのは 15 分おきなので、`domain.sh` がすぐに作らせ、両方向がそろうまで待つ。
- SYSVOL（GPO のファイルの置き場）は、ディレクトリとは別の仕組みで複製される。`dc2` の最初の起動では、複製の設定の読み込みに失敗し、約 5 分後の再試行まで `dc` の変更が届かないことがあった。`domain.sh` は読み直しを頼み、両方向に届くまで待つ。2 台の `NETLOGON` 共有には、そのときの印 `lab-mark-*.txt` が残る。
- 2026-12-27 の実績では、3 台の起動に約 2 分、`domain.sh 2` に約 20 分かかった。このうち SYSVOL の待ち時間は、`dc2` に届くまでの 191 秒。逆向きはすぐに届いた。
- Ctrl+C などで手元だけを止めても、サーバー側の処理は続く。もう一度実行するのは、数分待ってからにする。

## RDP

1. `up` が出力した `ssm_commands` で対話シェルを開く。セッション記録や端末録画で入力が保存されない環境で、利用者本人が `net user Administrator *` を実行し、非表示のプロンプトにだけパスワードを 2 回入力する。値をコマンド、スクリプト、チャット、記録に残さない。`run` は使わない。
2. シェルを終了し、`infra/session.sh rdp` を起動したままにする。SSM で手元の `13389` を Windows の `3389` に転送する。コンテナ内で実行した場合は、開発環境のポート転送機能で手元の localhost にだけ `13389` を転送する。
3. RDP クライアントで `localhost:13389` に `.\Administrator` として接続する。資格情報は保存しない。終了時はサインアウトし、転送元で Ctrl+C を押す。SG の受信ポートは開けない。

## 消し忘れの確認

作業完了時や自動終了後は `infra/session.sh down` を実行する。`session_active=false` で state を同期し、タグ付きの未終了 EC2（停止中を含む）・EBS・NIC がすべてゼロか最大 12 回確認する。`infra/session.sh status` でも「対象インスタンスなし」を確認する。

**`down` の Terraform 適用に失敗すると、東京で `Project=winpolicy-lab` が付いた未終了の EC2 を state 外も含めてすべて終了する。** `up` 失敗時の自動片付けでも同じ動作になる。別用途の資源にこのタグを付けない。終了要求の後に残存を確認し、残存がなくても state の確認を促して失敗を返す。対象アカウント、ID、使用した state を照合し、失敗の原因を解消して同じ作業場所から `down` を再実行する。残った資源は管理者と東京の EC2 コンソールで用途を確認して撤去する。

`session_active` の既定は `false`。`tfvars` や環境変数で `true` を常設しない。初期設定後の変数指定なしの `terraform apply` は EC2 を片付ける。ネットワークと起動テンプレートは再利用する。全撤去時だけ、`down` 後に同じ state で次を実行し、対象を確認してから承認する。最後に IAM を削除する。

```bash
(
  creds=$(aws configure export-credentials --profile ops --format env) && eval "$creds" && unset AWS_PROFILE &&
    terraform -chdir=infra/terraform destroy -var=session_active=false
)
```

## オフライン試験

`infra/tests/run.sh` を実行する。ShellCheck、jq、zip、unzip、GNU の `timeout` などを使用する。AWS CLI・Terraform・sleep は一時ディレクトリの偽物に差し替える。`domain.sh` は、呼び出しの順番、値の検査、2 台目の DC で失敗した後の再実行だけを確かめる。実際の AWS 認可、ドメインの構築、Windows タスクや RDP の動作は試験対象外。
