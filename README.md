# winpolicy-lab

Windows Server 2022 のローカルポリシーを PowerShell で変更し、確認し、元に戻すためのスクリプトと、その検証環境です。

## 決めたこと（2026-12-23）

| 論点 | 決定 |
|---|---|
| 対象 | まずローカルポリシー。ドメイン GPO は後日、別に用意した AD の検証環境で行う |
| 設定の範囲 | 管理用テンプレート・アカウント／セキュリティ・監査の代表 10 項目。定義ファイル（JSON）に足して増やす |
| 適用の道具 | Microsoft の `LGPO.exe` v3.0。リポジトリには入れず、取得してハッシュを照合する |
| 確認の道具 | 適用とは別の道具（レジストリの読み取り、`secedit /export`、`auditpol`）で読み戻す |
| 普段の検証 | GitHub Actions の `windows-2022`（英語版、Windows PowerShell 5.1） |
| 必要時の検証 | 東京の EC2 `t3.medium` 1 台（日本語版）。SSM で接続し、受信ポートは開けない。起動の 3 時間後に自動で削除 |
| AWS の権限 | 個人アカウントに、タグ `Project=winpolicy-lab` の資源だけを操作できる専用ロールを作る |

## LGPO の注意点（v3.0）

- `DELETE` は「未構成」に戻す操作ではない。`registry.pol` に「毎回その値を消す」命令が残る。未構成に戻すには、キーを `CLEAR` してから、元からあった設定を入れ直す
- `/ac` は既存の監査設定を消してから当てる。`gpedit.msc` に表示させるには `/ac` が要るので、今の値に変更分を重ねた CSV を渡す
- `LGPO.exe /parse` は、標準出力で表示できない文字に出会うと、そこで出力が途切れる。2026-12-23 に `windows-2022` で、日本語の値が `SZ:` の直後から欠け、後続のレコードもすべて失われることを確認した。このため復元には `/parse` を使わない。`/t` と `/r /w` は BOM 付き UTF-16 のファイルから日本語を正しく読み取れる

## 実行手順

Windows Server 2022 の管理者として 64 ビットの Windows PowerShell 5.1 を開き、リポジトリのルートで実行します。パスワードとロックアウトの規則も変わるため、最初は隔離した試験機を使ってください。ドメイン参加機ではドメイン GPO が優先され、検証が失敗することがあります。

### 取得と確認

~~~powershell
.\tools\Get-Lgpo.ps1
.\Invoke-WinPolicy.ps1 -Action Test
$LASTEXITCODE
~~~

取得スクリプトは TLS 1.2 で LGPO.zip を取得し、ZIP と展開した LGPO.exe の SHA256 をそれぞれ照合します。配置先は tools\bin\LGPO.exe です。モジュールも実行のたびに EXE を照合します。Test も最初に管理者権限と 64 ビットプロセスを確認します。LGPO.exe を使わず、レジストリ、ローカルの registry.pol、secedit のエクスポート、auditpol のバックアップを読みます。読み取り用の一時ファイルは処理後に削除します。

Test の終了コードは全件一致で 0、差分ありで 2、エラーで 1 です。各行の Id、Type、Desired、Actual、PolicyValue、InDesiredState で結果を確認できます。registry の項目はレジストリの実効値（Actual）と registry.pol の DWORD（PolicyValue）の両方が指定値なら一致です。値の不存在と DWORD の 0 は区別します。

### 適用と復元

~~~powershell
$save = ".\backups\$(Get-Date -Format yyyyMMdd-HHmmss)"
.\Invoke-WinPolicy.ps1 -Action Apply -BackupPath $save -WhatIf
.\Invoke-WinPolicy.ps1 -Action Apply -BackupPath $save
.\Invoke-WinPolicy.ps1 -Action Test
~~~

Apply は差分のある種類だけに LGPO を実行し、`gpupdate /force /target:computer /wait:-1` の完了後に全項目を読み戻します。全件一致なら結果だけを返し、バックアップは作りません。変更するときは未使用のディレクトリ名を指定してください。既存のバックアップは上書きしません。適用途中で失敗したときも自動では巻き戻しません。保存先に state.xml があることを確認し、同じマシンで次を実行します。

~~~powershell
.\Invoke-WinPolicy.ps1 -Action Restore -BackupPath $save -WhatIf
.\Invoke-WinPolicy.ps1 -Action Restore -BackupPath $save
~~~

Apply と Restore の終了コードは成功で 0、エラーで 1 です。`-WhatIf` はポリシーを変更せず、バックアップも作りません。Apply と Restore では `-Confirm` で実行前に一度だけ確認できます。別の定義や実行ファイルには -DefinitionPath、-LgpoPath を使います。Restore は保存時の定義を読みます。

事前記録だけを取りたい場合はモジュールを直接使えます。このバックアップから復元すると定義内の全項目が対象になります。`Backup-LocalPolicy` は LGPO.exe を使わず、保存した `registry.pol` の対象範囲を読み、LGPO text に変換できることまで確認します。失敗時は保存先と対象キーを示して停止します。LGPO.exe での再変換と照合は Restore で行います。

~~~powershell
Import-Module .\src\WinPolicy\WinPolicy.psd1
$definition = '.\policies\baseline.json'
Test-LocalPolicy -DefinitionPath $definition | Where-Object { !$_.InDesiredState }
Backup-LocalPolicy -DefinitionPath $definition -Path .\backups\manual
~~~

## 項目の追加

policies/baseline.json は UTF-8 の配列です。同種の項目を複製し、一意の id、説明を表す description、type と整数の value を指定します。id には英数字とピリオド、ハイフン、アンダースコアが使えます。同じ対象を二重に指定できません。数値を文字列で囲まないでください。

| type | 追加の指定 |
|---|---|
| registry | Computer 側の HKLM 相対パスを key、値名を name、種類を kind に指定。現在は DWORD の 0 から 2147483647 までに対応 |
| security | section が System Access なら name は INF の項目名。非負整数の項目に対応。Registry Values なら registry と同じ key、name、kind を指定し、出力時に MACHINE と型番号 4 を付加 |
| audit | guid は波括弧付きのサブカテゴリ GUID。value は 0 が監査なし、1 が成功、2 が失敗、3 が両方。照合には見出しや表示名を使わない |

キーの区切り文字は JSON 内では二重に書きます。項目固有の許容値は Windows 側の仕様に合わせてください。追加した定義は Test と Apply -WhatIf で確認し、標準の 10 件を変更する場合は試験の期待値も更新します。

## 復元の範囲と制約

バックアップには保存時の定義、対象 ID、レジストリ値の有無・型・展開前の値、security.inf、effective.csv、ローカルの registry.pol、audit.csv、gpt.ini の有無と存在したファイルの写しが入ります。state.xml に保存した MachineGuid とコンピューター名の両方が現在の機械と一致する場合だけ復元できます。名前を変更した機械や、識別情報のない旧形式のバックアップでは復元できません。保存先へのアクセスは管理者に限定し、信頼できるバックアップだけを使ってください。

Apply はバックアップ直後、Restore は復元開始時に、ポリシーを変更する前に復元計画を確認します。管理用テンプレートでは、保存した `registry.pol` から対象キーと下位キーのレコードを直接読み、1 件につき 4 行の LGPO text を BOM 付き UTF-16 で書き出します。`/parse` は表示できない文字で標準出力が途切れ、後続のレコードも失われるため使いません（2026-12-23 に `windows-2022` で確認）。

`CLEAR` を除いた再投入分を LGPO の `/r /w` で一時的な `registry.pol` に変換し、元のレコードと照合します。再投入分が空なら変換を省き、元の対象範囲も空であることを確認します。未対応の型や命令、不正なサイズや文字列の終端、キー名や値名の改行を検出した場合は、キーと値名を示して停止します。照合が一致しない場合も、ポリシーは変更しません。

- Apply からの復元は差分があった項目を対象にします。管理用テンプレートは対象キーを `CLEAR` し、下位キーを含めて全項目を再投入します。元々 `registry.pol` がなかった場合も、LGPO が `CLEAR` のときに作る親キーだけの記録（値名も値もないもの）と、対応する空のレジストリキーが残ります。設定値は含みません。
- 事前確認と復元後の検証では、キーと値名の大文字小文字を区別せず、型・サイズ・データと重複件数を照合します。`**del.<名前>` と `**delvals.` はキーと値名だけで識別します。`**` で始まる命令を含むキーでは、そのキー内の全レコードの順序も照合します。ほかのキーでは順序を問いません。
- 同じキーで対象の値を設定するレコード、対象を削除する `**del.<名前>`、全値を削除する `**delvals.` のうち、最後のレコードが復元後の期待値を決めます。削除なら値が存在しないことを確認します。保存時の生の値と異なる場合、Apply は項目の id と復元後にポリシーの値になる旨を警告して続行します。該当するレコードがなく、gpupdate 後も生の値が異なる場合だけ直接書き戻します。
- System Access は対象値を戻します。ロックアウトのしきい値、リセット時間、期間のいずれかを触る場合は 3 項目をまとめて戻します。エクスポートに時間がない場合は NetUserModalsGet で補い、無期限の期間は `-1` のまま扱います。Registry Values は元の INF にあれば再適用し、なければ元の生の値に戻します。値自体が存在しなかった場合は削除します。セキュリティデータベース全体の履歴や内部状態は復元しません。
- 監査は元の CSV の文字コードを保ち、システムの行にだけ差分を重ねます。BOM がない場合は `[Text.Encoding]::Default` を使います。監査を適用すると、LGPO は `gpt.ini` に監査の拡張を登録します。`gpt.ini` を元に戻して登録が外れると、Windows は次の更新で**すべての監査設定を「監査なし」にします**（2026-12-23 に `windows-2022` で確認）。そのため復元では、`gpt.ini` を戻した直後にもう一度 gpupdate を実行し、その後に auditpol /restore で監査全体の実効値を戻します。

### 適用後のファイル変更と再試行

`gpt.ini` は registry または audit が復元対象の場合、ローカルの `audit.csv` は audit が復元対象の場合に戻します。Apply は検証直後に両ファイルの有無と SHA256 を `applied.xml` に記録します。Restore の開始時に、現在の状態がこの記録か元の写しのどちらかと一致すれば、元の状態に戻します。元々なかったファイルが現在もなければ一致とみなします。手動バックアップや適用途中の失敗で `applied.xml` がなければ、従来どおり元の状態に戻します。

どちらにも一致しない場合は、適用後の変更として扱います。

- `gpt.ini` だけが変わっていれば、警告してそのファイルのコピー・削除・検証を省きます。LGPO や gpupdate による更新は起こり得ます。
- `audit.csv` が変わっていれば、ポリシーを変更する前に復元全体を停止します。実効値だけを戻すと、次の gpupdate で監査設定が再び変わるおそれがあるためです。

現在の変更を破棄してよい場合だけ、次のように `-Force` を指定します。Restore 専用で、復元対象の両ファイルを元の写しで上書きし、元々なかったファイルは削除します。モジュールの `Restore-LocalPolicy` でも指定できます。

~~~powershell
.\Invoke-WinPolicy.ps1 -Action Restore -BackupPath $save -Force
~~~

復元を始めると、対象と省いたファイル名をバックアップ内の `restoring.xml` に記録します。途中で失敗すると記録が残り、再試行では同じ対象を使い、省いたファイルの警告も再度出します。`-Force` なら省いたファイルも対象に戻します。検証で見つかった差分はまとめて報告します。すべての検証に成功すると記録を削除するため、同じバックアップからもう一度復元するときは改めてファイルを照合します。

同時編集は避けてください。対象キー配下や監査全体に後から加えた変更は失われることがあります。復元後の照合に失敗したらバックアップを残して原因を確認してください。一時ディレクトリの削除に失敗した場合は警告に表示されたパスを確認してください。

## 検証の結果（2026-12-23）

| 環境 | 確認したこと | 結果 |
|---|---|---|
| GitHub Actions `windows-2022`（英語版） | lint、単体試験 63 件、実機試験 2 件 | 合格 |
| EC2（日本語版、ロケール ja-JP、コードページ 932） | 単体試験 63 件、実機試験 2 件 | 合格 |
| 同上 | 10 項目の適用、再起動後の維持、復元、復元後の再起動 | 適用前と一致 |

EC2 では、このモジュールを使わずに `secedit /export`、`auditpol /backup`、`reg export`（`HKLM\SOFTWARE\Policies`、`CurrentVersion\Policies`、`Control\Lsa`）とローカルポリシーのファイルのハッシュを比べました。差は、起動のたびに変わる `LsaPid` だけです。適用後の `audit.csv` はコードページ 932 のまま保たれました。

まだ確かめていないことは次の 2 つです。

- `gpedit.msc` の画面での表示
- 元から監査ポリシー（`audit.csv`）が設定されているサーバーでの復元

## 試験

~~~powershell
Install-Module Pester -RequiredVersion 5.9.0 -Scope CurrentUser -Force -SkipPublisherCheck
.\tests\Invoke-Tests.ps1 -Suite Unit
~~~

Unit は Windows のポリシー操作とレジストリをモックします。外部コマンドの出力と終了コードの試験には子プロセスで PowerShell を使います。モジュールのカバレッジが 80% 未満の場合も終了コード 1 になります。結果は out に出力します。

Integration は初期状態に差分がある試験機で実行してください。実際にポリシーを変更し、復元直後、追加の `gpupdate /force` 後、2 回目の復元後に元の状態と比較します。適用途中の失敗でも `apply/state.xml` があれば復元を試みます。試験ごとの `out/integration-<GUID>/` は成功時だけ削除します。失敗時はその下の `apply` が復元用バックアップです。プロセスの強制終了時などには変更が残る可能性があります。Windows 以外、または環境変数が 1 以外の場合はスキップします。

~~~powershell
.\tools\Get-Lgpo.ps1
$env:WINPOLICY_INTEGRATION = '1'
try { .\tests\Invoke-Tests.ps1 -Suite Integration }
finally { Remove-Item Env:\WINPOLICY_INTEGRATION }
~~~
