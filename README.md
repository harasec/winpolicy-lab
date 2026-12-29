# winpolicy-lab

Windows Server 2022 のローカルポリシーを PowerShell で変更し、確認し、元に戻すためのスクリプトと、その検証環境です。

## 決めたこと（2026-12-23）

| 論点 | 決定 |
|---|---|
| 対象 | ローカルポリシーの変更と、ドメイン GPO のバックアップの書き出し。ドメインでの確認は、必要なときに EC2 に作る AD の検証環境で行う |
| 設定の範囲 | 管理用テンプレート・アカウント／セキュリティ・監査の代表 10 項目。定義ファイル（JSON）に足して増やす |
| 適用の道具 | Microsoft の `LGPO.exe` v3.0。リポジトリには入れず、取得してハッシュを照合する |
| 確認の道具 | 適用とは別の道具（レジストリの読み取り、`secedit /export`、`auditpol`）で読み戻す |
| 普段の検証 | GitHub Actions の `windows-2022`（英語版、Windows PowerShell 5.1） |
| 必要時の検証 | 東京の EC2 `t3.medium` 1 台、ドメインを試すときは 2 台（日本語版）。SSM で接続し、受信ポートは開けない。起動の 3 時間後に自動で削除 |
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

Test は Id、Ref、Type、Desired、Actual、PolicyValue、InDesiredState、Status、Reason を返します。通常の Test では registry の実効値（Actual）とローカルの registry.pol（PolicyValue）の両方が型と判定条件を満たせば合格です。値の不存在と DWORD の 0 は区別します。

| Status | 意味 | InDesiredState |
|---|---|---|
| Compliant | 合格 | true |
| NonCompliant | 不合格 | false |
| Exception | 例外ファイルで評価を免除。Reason に理由を表示 | null |
| NotEvaluated | 対象のユーザーハイブがなく評価できない | false |

NonCompliant または NotEvaluated が 1 件でもあれば終了コードは 2、エラーは 1、それ以外は 0 です。例外だけの Test も 0 です。例外以外の Reason は null です。

- `-Effective` は Test 専用です。ドメイン GPO などで配布した registry の実効値だけを調べ、ローカルの registry.pol は読みません。PolicyValue は null です。
- `scope` が `user` の項目は Test の `-Effective` 指定時に評価します。HKEY_USERS に読み込まれた `S-1-5-21-…` と `S-1-12-1-…` のハイブ（`_Classes` を除く）が 1 つ以上あり、全員が合格なら合格です。Actual には重複を除いた値が入ります。該当ハイブがなければ警告し、NotEvaluated とします。
- 通常の Test、Backup、Apply は user の項目を除外し、該当する id をまとめて警告します。

### 対象の選択と例外

Test と Apply、モジュールの `Test-LocalPolicy`、`Backup-LocalPolicy`、`Set-LocalPolicy` で共通の指定が使えます。Restore は保存した対象を使うため、以下の 4 つの引数を指定できません。

1. 定義全体の書式と id の一意性を確認し、`-Profile` で役割を選びます。標準の baseline.json にはプロファイルがないので、この指定を省きます。
2. `-Include` を指定すると、一致する項目だけを残します。
3. `-Exclude` で一時的に外す項目を、`-ExceptionPath` で恒久的な例外の JSON ファイルを指定します。両方の対象を外し、残った設定の重複を検査します。Include と Exclude で外れた項目は結果に出ません。例外ファイルで外した項目は Test の結果に理由付きで残ります。

Apply と Backup は例外を含めず、選んだ項目だけを対象にします。対象が 0 件ならエラーです。Test は例外の行も含めて 0 件のときにエラーになります。

Include、Exclude、例外の `id` は、項目の id または ref と一致するか、ref が「指定文字列 + ピリオド」で始まるときに該当します。例えば `'42.10'` は `'42.10.3'` に一致し、`'42.1'` は `'42.10'` に一致しません。id には完全一致だけを使います。英字の大文字小文字は区別せず、ワイルドカードは使えません。どの指定もプロファイル選択直後の一覧に 1 件以上一致する必要があります。各指定の前後の空白は取り除き、空の要素はエラーにします。

**番号は引用符で囲んでください。** PowerShell が `42.10` を数値の `42.1` として渡すことがあるため、Include、Exclude、Profile の文字列以外の要素は拒否します。

「項目の追加」の例を `lab.json` に保存し、次の UTF-8 の JSON 配列を `exceptions.json` に保存した場合の例です。例外には空でない文字列の `id` と `reason` だけを指定します。同じ id は重複できません。異なる指定が同じ項目に当たる場合は理由をファイル順に改行でつなぎます。

~~~json
[
  {"id": "lab-title", "reason": "試験機ごとに表示名を決めるため"}
]
~~~

~~~powershell
.\Invoke-WinPolicy.ps1 -Action Test -DefinitionPath .\lab.json -Profile 'A','B' -Include '42.10' -ExceptionPath .\exceptions.json -Effective
.\Invoke-WinPolicy.ps1 -Action Apply -DefinitionPath .\lab.json -Profile 'A' -Include '42.10' -Exclude 'lab-title' -BackupPath .\backups\lab -WhatIf
powershell -File .\Invoke-WinPolicy.ps1 -Action Test -DefinitionPath .\lab.json -Profile 'A,B' -Include 'lab-title,lab-limit' -Exclude 'lab-title'
~~~

`powershell -File` から複数指定する場合は、Profile、Include、Exclude のそれぞれにカンマで区切った 1 つの文字列を渡せます。

### 適用と復元

~~~powershell
$save = ".\backups\$(Get-Date -Format yyyyMMdd-HHmmss)"
.\Invoke-WinPolicy.ps1 -Action Apply -BackupPath $save -WhatIf
.\Invoke-WinPolicy.ps1 -Action Apply -BackupPath $save
.\Invoke-WinPolicy.ps1 -Action Test
~~~

Apply は差分のある種類だけに LGPO を実行し、`gpupdate /force /target:computer /wait:-1` の完了後に選択した項目を読み戻します。全件一致なら結果だけを返し、バックアップは作りません。変更するときは未使用のディレクトリ名を指定してください。既存のバックアップは上書きしません。適用途中で失敗したときも自動では巻き戻しません。保存先に state.xml があることを確認し、同じマシンで次を実行します。

~~~powershell
.\Invoke-WinPolicy.ps1 -Action Restore -BackupPath $save -WhatIf
.\Invoke-WinPolicy.ps1 -Action Restore -BackupPath $save
~~~

Apply と Restore の終了コードは成功で 0、エラーで 1 です。`-WhatIf` はポリシーを変更せず、バックアップも作りません。Apply と Restore では `-Confirm` で実行前に一度だけ確認できます。別の定義や実行ファイルには -DefinitionPath、-LgpoPath を使います。Restore は保存時の定義を読みます。何回かに分けて適用した場合は、後に適用したときのバックアップから順に復元してください。

事前記録だけを取りたい場合はモジュールを直接使えます。このバックアップから復元すると、選択して保存した全項目が対象になります。`Backup-LocalPolicy` は LGPO.exe を使わず、保存した `registry.pol` の対象範囲を読み、LGPO text に変換できることまで確認します。失敗時は保存先と対象キーを示して停止します。LGPO.exe での再変換と照合は Restore で行います。

~~~powershell
Import-Module .\src\WinPolicy\WinPolicy.psd1
$definition = '.\policies\baseline.json'
Test-LocalPolicy -DefinitionPath $definition | Where-Object { $_.Status -in 'NonCompliant','NotEvaluated' }
Backup-LocalPolicy -DefinitionPath $definition -Path .\backups\manual
~~~

## 一覧表の書き出し

Report は、設定名・あるべき値・今の値・合否を 1 つの表にまとめます。`gpedit.msc` の「管理用テンプレート」に設定名が出ない項目も分かります。サーバーの設定は変えません。

~~~powershell
.\Invoke-WinPolicy.ps1 -Action Report -ReportPath .\report.html
.\Invoke-WinPolicy.ps1 -Action Report -DefinitionPath .\lab.json -Exclude 'lab-title' -ReportPath .\report.csv -CandidatePath C:\admx\baseline,C:\admx\windows11
~~~

- 拡張子で形式が決まります。`.html` は見るため、`.csv` は Excel などで並べ替えるためのものです。同名のファイルがあればエラーで止まり、上書きしません。
- 合否は Test と同じ判定です。Test と同じ `-Profile`、`-Include`、`-Exclude`、`-ExceptionPath`、`-Effective` が使えます。`-Effective` を付けないと、`scope` が `user` の項目は未判定（NotEvaluated）として表に残ります。
- 終了コードは、書き出せれば不合格の項目があっても 0、エラーは 1 です。
- ユーザー権利のアカウントは `BUILTIN\Administrators (S-1-5-32-544)` のように、名前と SID で出します。名前は書き出したサーバーで引き、分からなければ SID だけになります。SID が分からないアカウントは、名前だけになります。
- 表にはサーバーの名前と設定の弱い箇所が載ります。渡す相手と置き場所に注意してください。
- CSV では、表計算ソフトが式として扱う文字で始まる値の先頭に `'` を付けます。Excel で直接開くと `1.2.3` のような番号が日付に変わることがあります。番号が大事なら、「データ」の「テキストまたは CSV から」で文字列として読み込んでください。

画面での表示（Display）は次の 4 つです。値が入っているかどうかとは関係なく、テンプレートが無くても Apply と Test は同じように働きます。

| Display | HTML の表示 | 意味 |
|---|---|---|
| Template | 管理用テンプレート | `-TemplatePath`（既定は `C:\Windows\PolicyDefinitions`）の ADMX に、同じレジストリの値を扱う設定がある。TemplateFile はそのファイル名 |
| Firewall | 専用の画面（ファイアウォール） | ADMX には無いが、「セキュリティが強化された Windows Defender ファイアウォール」の画面で扱う場所にある |
| Security | セキュリティの設定 | registry 以外の種類。ADMX を使わない。独自の Registry Values が画面に出るかまでは調べない |
| Missing | 出ない | どれにも当たらない。書き込み先（Target）のレジストリで確かめる |

`-CandidatePath` に、足りない ADMX を集めたフォルダー（ADMX が直下にあるもの）を渡すと、Missing の項目がどのファイルで表示できるようになるかを TemplateFile に出します。複数渡すと、先に書いたフォルダーを優先します。`powershell -File` から呼ぶときは 1 つしか渡せません。候補には次のものがあります。どちらも Microsoft のダウンロード センターにあり、このリポジトリには入れていません。

- Security Compliance Toolkit のベースラインの ZIP にある `Templates` フォルダー（`SecGuide.admx`、`MSS-legacy.admx`）
- Administrative Templates (.admx) for Windows 11 の MSI が置く `PolicyDefinitions` フォルダー

設定名は、一致した ADMX の表示名を Windows の表示言語、英語の順に探し、無ければ定義の `description` を使います。Microsoft は、`C:\Windows\PolicyDefinitions` のファイルを新しい版に置き換えることを[サポートしていません](https://learn.microsoft.com/en-us/troubleshoot/windows-client/group-policy/create-and-manage-central-store)。

## 設定のずれの定期点検

Drift は、今の設定を CSV に保存し、前回の CSV と比べます。適用した後に設定が変わっていないかを、毎日調べるためのものです。サーバーの設定は変えません。

~~~powershell
.\Invoke-WinPolicy.ps1 -Action Drift -DefinitionPath .\lab.json -DriftPath C:\WinPolicy\state -WhatIf
~~~

`-WhatIf` を付けると、比べた結果を表示するだけで、CSV を保存しません。**定期点検と同じフォルダーを手で調べるときは、必ず付けてください。** 付けないと、変化がその画面に 1 度出るだけで、次の定期点検には出ません。

表示するのは、次の 2 種類です。

| Change | 意味 |
|---|---|
| Changed | 前回から、値（Actual）か合否（Status）が変わった。合格の範囲で変わったものも含み、次の回には出ない |
| NonCompliant | 前回から変わっていないが、不合格のまま。直すまで毎回出る |

- 判定には実効値だけを使います（Test の `-Effective` と同じ）。GPO で配ったサーバーでも、ローカルで適用したサーバーでも使えます。
- `-Profile`、`-Include`、`-Exclude`、`-ExceptionPath` は Test と同じです。受け入れた不合格は、理由を付けて例外ファイルに書くと出なくなります。例外にした項目は値を読まないので、変化も分かりません。
- `scope` が `user` の項目は、そのときログオンしている人によって変わるので、対象外です。
- `-DriftPath` のフォルダーは先に作っておきます。ファイルの名前は `policy-<サーバー名>-<UTC の日時>.csv` です。自動では消さないので、古いものは手で消してください。最新の 1 つは次の比較に使うので、残します。
- 比べられなかった項目があると、`Not compared` で始まる警告を出します。前回の CSV が無いとき（初回、フォルダーを空にしたとき、サーバーの名前を変えたとき）と、選んだ項目が前回と違うとき（定義、`-Profile`、例外ファイルなどを変えたとき）です。どちらも 1 度だけ出ます。
- 最新の CSV が壊れているとき、サーバーの時計がその CSV より前を指しているときは、エラーで止まります。エラーに出た CSV だけを別の場所へ移すと、1 つ前の CSV と比べ直せます。

`-EventLog` を付けると、結果を Application ログにも書きます。書くのは件数と項目の id（先頭の 20 件）、エラーの内容、CSV の場所で、設定の値は書きません。ソース `WinPolicy` が無ければ登録します。

| 終了コード | イベント ID | レベル | 意味 |
|---|---|---|---|
| 0 | 100 | 情報 | すべての項目を前回と比べ、ずれが無い |
| 2 | 101 | 警告 | 変わった項目、不合格の項目、比べられなかった項目のどれかがある |
| 1 | 102 | エラー | 点検できなかった |

**ずれが無い日も 100 を書きます。** 1 日たっても 100、101、102 のどれも無ければ、点検そのものが動いていません。

毎日 6 時に動かすタスクの登録例です。SYSTEM で動くので、パスワードは保存しません。管理者以外が書き換えられる場所に置くと、SYSTEM の権限を奪われます。置き場所は管理者と SYSTEM だけに絞ってください。`C:\` の直下には一般の利用者もフォルダーを作れるので、`C:\WinPolicy` がもうあるときは使わず、誰が作ったかを確かめます。

~~~powershell
if (Test-Path C:\WinPolicy) { Write-Warning 'C:\WinPolicy がもうあります。ここで止めてください。' } else {
    New-Item -ItemType Directory C:\WinPolicy, C:\WinPolicy\state
    icacls C:\WinPolicy /inheritance:r /grant '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F'
}
~~~

このリポジトリと定義ファイルを `C:\WinPolicy\lab` へコピーしてから、タスクを登録します。

~~~powershell
$arguments = '-NoProfile -ExecutionPolicy Bypass -File C:\WinPolicy\lab\Invoke-WinPolicy.ps1 -Action Drift -DefinitionPath C:\WinPolicy\lab\lab.json -DriftPath C:\WinPolicy\state -EventLog'
Register-ScheduledTask -TaskName 'WinPolicy drift' -User SYSTEM -RunLevel Highest `
    -Action (New-ScheduledTaskAction -Execute powershell.exe -Argument $arguments) `
    -Trigger (New-ScheduledTaskTrigger -Daily -At 6:00) -Settings (New-ScheduledTaskSettingsSet -StartWhenAvailable)
~~~

GPO で配った値を手で変えられたときは、`gpupdate /force` で戻ります。`/force` を付けない `gpupdate` では戻りませんでした（2026-12-27、日本語版のドメインで確認）。戻した次の回にも、値が変わったことを知らせる 101 が 1 度出ます。

CSV にはサーバーの設定の弱い箇所が載ります。渡す相手と置き場所に注意してください。

## GPO のバックアップの書き出し

同じ定義から、ドメインの GPO に取り込めるバックアップを作れます。書き出しはファイルを作るだけで、実行したコンピューターの設定は変えません。管理者権限も LGPO.exe も要りません。

~~~powershell
$gpo = .\Invoke-WinPolicy.ps1 -Action Export -DefinitionPath .\lab.json -Include '42' -GpoPath .\gpo -GpoName 'Lab - Server'
$gpo
~~~

`-GpoPath` の下に新しい GUID のフォルダーを作り、Id、Name、Path、Count を返します。既存のフォルダーは上書きしません。Profile、Include、Exclude、ExceptionPath は Test や Apply と同じように使え、例外にした項目は含めません。`-WhatIf` では何も書きません。

取り込みは、GroupPolicy モジュールのあるドメインのコンピューターで行います。取り込んだだけではどこにも効かず、OU などにリンクして初めて効きます。

~~~powershell
Import-GPO -BackupId $gpo.Id -Path $gpo.Path -TargetName $gpo.Name -CreateIfNeeded
~~~

**GPO は、効く相手ごとに分けてください。** 1 つにまとめると、リンクした場所によって一部の設定が効きません。

| 設定 | リンク先 |
|---|---|
| コンピューターの設定 | 対象のサーバーがある OU |
| パスワードとロックアウト | ドメインの最上位。ドメインのアカウントには、ここにリンクした GPO の値だけが効く |
| `scope` が `user` の設定 | ユーザーのいる OU。サーバーの OU にリンクするなら、ループバック処理が要る |

ローカルポリシーへの適用とは、次の点が違います。

- 今の値が分からないので、`accept` の `include` を指定した項目も `value` だけを書きます。**ユーザー権利では、今の割り当てが `value` で置き換わります。** 残したいアカウントは `value` に加えてください。
- 管理者を締め出す権利の検査は、`value` だけを見て行います。Administrators が必要な権利では、`include` を使う場合も `value` に書いてください。
- ドメインの最上位にリンクしただけでは、`Default Domain Policy` と同じ項目は変わりません。リンクの順序を上げてください。
- GPO を外しても、すべてが元に戻るわけではありません（下の表）。とくに**監査は、配る前に有効だったものも含めて、すべて「監査なし」になります**。配る前に `Backup-LocalPolicy` で控えを取り、GPO を外して gpupdate と再起動を済ませた後に `Restore-LocalPolicy` で戻してください。ドメインコントローラーでは、控えにパスワードの規則を入れないでください（「ドメインコントローラーでの復元」）。

Windows には、専用の処理（クライアント側拡張）を GPO に登録しないと働かない設定があります。ADMX の `<policy>` に `clientExtension` 属性があれば、その GUID を定義の `clientExtension` に書いてください。registry の項目だけに使え、Export だけが読みます。

書き出した GPO は、CI の `windows-2022` で `LGPO.exe /g` に取り込ませ、Test の合格と復元を確かめています。

ドメインでは、2026-12-23 と 24 に EC2 の使い捨ての環境（日本語版、DC とメンバーサーバーの 2 台）で確かめました。使ったのは、4 種類の設定を含む 303 行（コンピューター側 296、ユーザー側 7）の定義です。

| 確かめたこと | 結果 |
|---|---|
| `Import-GPO` | 成功。取り込んだ GPO を `Backup-GPO` で書き出し直すと、303 行が過不足なく一致 |
| メンバーサーバーへの配布 | `Test -Effective` で 296 行すべてが合格（配る前は 77 行）。再起動の後も同じ |
| ユーザー側 | ログオンした利用者のレジストリに 7 行すべてが入る |
| パスワードの規則 | ドメインの最上位にリンクしただけでは変わらない。順序を `Default Domain Policy` より上げると変わる |
| GPO を外して再起動した後 | ユーザー権利とパスワードの規則は、配る前の値に戻る。セキュリティオプションと、`Policies` の外にあるレジストリの計 27 行は、配った値のまま残る。`Policies` の下に前から直接書かれていた 3 つの値は、戻らずに消える。監査は 60 種類すべてが「監査なし」になる |
| 外した後の `auditpol /restore` | 配る前に控えた監査 60 種類が戻り、gpupdate と再起動の後も同じ |
| 外した後の `Restore`（コンピューター側だけ） | 296 行のうち 295 行と監査 60 種類が、配る前の値に戻る。gpupdate と再起動の後も同じ。残る `AllowAdministratorLockout` は元の値を読めないので、比べられない |
| リモートデスクトップでのログオン | ドメインの管理者は入れる。ローカルの管理者は、ログオンの拒否を配ると断られる |
| GPO を使わない Apply | `Default Domain Policy` が値を配っている項目を `-Exclude` で外すと、残りの 284 行すべてが合格し、`Restore` で元に戻る |

監査の GPO を配っている間は、定義に無い種類の監査も止まります。この環境では、既定で記録されていた 17 種類のうち、定義に無い 5 種類が「監査なし」になりました。ローカルの Apply では、この 5 種類は残ります。

ドメイン参加機では、ロックアウトが既定で無効になり、`AllowAdministratorLockout` は `Restore` で戻りません。Apply でも、この項目は変更の前にエラーで停止します。`ForceLogoffWhenHourExpire` のように `Default Domain Policy` が値を配っている項目は、ローカルで書いてもドメインの値に戻されるので、Apply の読み戻しで不一致になります。

## 項目の追加

定義は policies/baseline.json と同じ UTF-8 の JSON 配列です。各項目に一意の `id`、説明の `description`、`type` と目標値 `value` を指定します。`absent: true` のときは value を省きます。GPO への書き出しで使う `clientExtension` は、上の節を参照してください。未知のプロパティや種類に合わない指定はエラーです。

~~~json
[
  {
    "id": "lab-title", "ref": "42.10.1", "description": "表示名", "profiles": ["A", "B"],
    "type": "registry", "key": "Software\\Policies\\Example", "name": "Title",
    "kind": "SZ", "value": "Lab", "accept": {"not": ["Default", ""]}
  },
  {
    "id": "lab-limit", "ref": "42.10.2", "description": "件数", "profiles": ["A"],
    "type": "registry", "key": "Software\\Policies\\Example", "name": "Limit",
    "kind": "DWORD", "value": 3, "accept": {"min": 1, "max": 5}
  }
]
~~~

`id` とプロファイル名には半角英数字、ピリオド、ハイフン、アンダースコアが使えます。任意の `ref` は半角英数字で始め、以降は同じ文字種と半角スペースが使えます。複数の項目で同じ ref を使えます。

`profiles` は省略可で、指定するなら重複のない空でない文字列配列にします。まず全項目の書式と id の一意性を検査します。`-Profile` を指定すると、指定名のどれかを持つ項目だけが対象になり、profiles を省いた項目は含みません。定義にない名前はエラーです。指定を省くと全項目が対象です。選択後に同じ scope の同じ設定が重複するとエラーになるため、役割別に値を変える場合は該当するプロファイルを選んでください。

| type | 指定内容 |
|---|---|
| registry | `scope` は既定の `computer`（HKLM）か `user`（各ユーザーのハイブ）。`key` は相対パスで、波括弧付き GUID、日本語や記号を含むキーも指定可能。空の区間、前後に空白のある区間、`.`、`..`、制御文字、パス先頭のセミコロンと、`HKLM\` などのハイブ名で始まるパスは不可。`name` は値名。GUID や `\\*\NETLOGON` も指定可能。空の名前、改行、NUL、先頭の `**` と `;`、前後の空白、`(Default)` は不可。`absent: true` は値がないことを求め、kind、value、accept は併記不可 |
| security | `section` が `System Access` の場合、`name` は Windows Server 2022 の `secedit /export` が書き出す項目名だけで、綴りの違う名前はエラー。非負整数または NewAdministratorName、NewGuestName などの文字列を指定。文字列に空文字、改行、NUL、二重引用符は不可。`Registry Values` では HKLM 相対の key、name、kind を指定。key と name に `=` や `,` は不可 |
| audit | `guid` は波括弧付きのサブカテゴリ GUID で、Windows Server 2022 の `auditpol` にあるものだけ。value は 0 が監査なし、1 が成功、2 が失敗、3 が両方 |
| right | `name` は SeNetworkLogonRight や SeTcbPrivilege など、`src/WinPolicy/Rights.ps1` にある権利名。value は `["S-1-5-32-546"]` など重複のない SID 文字列の配列。`[]` は誰にも与えない指定。SID の集合で比較 |

`user` は registry 専用です。JSON 内で `\` は `\\` と書きます。registry と Registry Values は次の `kind` を使い、保存型も照合します。

| kind | value と比較方法 |
|---|---|
| DWORD | 定義の value は 0 から 2147483647 の整数。数値を引用符で囲まない。読み取った値は符号なしで比較・表示し、バックアップと書き戻しでは元の表現を維持 |
| SZ、EXPAND_SZ | 改行と NUL を含まない文字列。環境変数を展開せず、大文字小文字を区別。読み取った値の末尾の NUL は取り除いて比較 |
| MULTI_SZ | 文字列の配列。空配列可。空要素、改行、NUL は不可。順序と大文字小文字を無視して集合で比較。読み取り時の `[]` と `[""]` はどちらも空として扱う |

Registry Values の LegalNoticeText のように保存型が SZ で INF の型が 7 の場合だけ、`"kind": "SZ", "templateKind": "MULTI_SZ"` とします。Windows はこの値の末尾に NUL を 1 つ余分に保存し、未設定でも NUL だけの文字列になります。INF では、引用符の外のセミコロンはコメントの始まりになり、前後の空白と末尾の `\` も失われるため、該当する値は全体を引用符で囲んで書き出します。Registry Values の MULTI_SZ は、引用符で囲んでもカンマで分割されるため、カンマを含む要素を指定できません（いずれも 2026-12-23 に `windows-2022` で確認）。

`accept` を省くと value と一致すれば合格です。指定する場合は次の 1 種類だけを使い、value 自身が合格するようにします。適用は差分のある項目に対して行い、include 以外では value を書きます。

- 整数の `{"min": 1, "max": 5}` は両端を含む範囲です。`min` は 0 以上です。片側だけでも指定できますが、System Access で `max` を使うときは `min` も必須です。0 が「無効」、-1 が「無期限」を表す項目があり、上限だけではどちらも合格になるためです。
- `{"oneOf": [1, 3]}` は value と同じ型の候補のどれかに一致すれば合格です。配列型の候補は配列の配列にします。
- `{"include": true}` は audit で指定ビットをすべて含む場合、right で指定 SID をすべて含む場合に合格です。何でも合格になるため、audit の 0 と right の `[]` には使えません。`not` の空の配列も同じ理由でエラーです。適用時には現在のビットや割り当てを残して不足分を加えます。
- 文字列の `{"not": ["Default"]}` は値が存在し、どの候補とも大文字小文字を無視して一致しなければ合格です。

`absent: true` は実効値がなく、通常の Test ではさらに registry.pol の最後に効くレコードが削除命令か、該当レコードがなければ合格です。適用時の `DELETE` はその後の更新でも値を削除します。追加した定義は Test と Apply -WhatIf で確認してください。

管理者がログオンできなくなる権利は、Apply が何も変える前にエラーで停止します（`-WhatIf` でも同じです）。対象は次の 3 つです。Test と Restore は停止しません。

- `SeInteractiveLogonRight`、`SeNetworkLogonRight`、`SeRemoteInteractiveLogonRight` の割り当てに Administrators（`S-1-5-32-544`）がない。Everyone など、管理者を含むグループだけの指定も停止します。
- `SeDenyInteractiveLogonRight`、`SeDenyNetworkLogonRight`、`SeDenyRemoteInteractiveLogonRight` の割り当てに Administrators、Everyone、Authenticated Users、Users のどれかがある。
- `SeDenyInteractiveLogonRight` の割り当てにローカルアカウント（`S-1-5-113`、`S-1-5-114`）がある。ネットワークとリモートデスクトップの拒否では、停止せずに警告します。

この検査は代表的な誤りを防ぐもので、すべての締め出しは検出できません。たとえば、個別の管理者アカウントやその所属グループの拒否は対象外です。

## 復元の範囲と制約

バックアップには項目選択と例外・user 除外後の定義、対象 ID、レジストリ値の有無・型・展開前の値、security.inf、effective.csv、ローカルの registry.pol、audit.csv、gpt.ini の有無と存在したファイルの写しが入ります。state.xml に保存した MachineGuid とコンピューター名の両方が現在の機械と一致する場合だけ復元できます。名前を変更した機械や、識別情報のない旧形式のバックアップでは復元できません。保存先へのアクセスは管理者に限定し、信頼できるバックアップだけを使ってください。

Apply はバックアップ直後、Restore は復元開始時に、ポリシーを変更する前に復元計画を確認します。管理用テンプレートでは、保存した `registry.pol` から対象キーと下位キーのレコードを直接読み、1 件につき 4 行の LGPO text を BOM 付き UTF-16 で書き出します。`/parse` は表示できない文字で標準出力が途切れ、後続のレコードも失われるため使いません（2026-12-23 に `windows-2022` で確認）。

`CLEAR` を除いた再投入分を LGPO の `/r /w` で一時的な `registry.pol` に変換し、元のレコードと照合します。再投入分が空なら変換を省き、元の対象範囲も空であることを確認します。未対応の型や命令、不正なサイズや文字列の終端、キー名や値名の改行を検出した場合は、キーと値名を示して停止します。照合が一致しない場合も、ポリシーは変更しません。

- Apply からの復元は差分があった項目を対象にします。管理用テンプレートは対象キーを `CLEAR` し、下位キーを含めて全項目を再投入します。元々 `registry.pol` がなかった場合も、LGPO が `CLEAR` のときに作る親キーだけの記録（値名も値もないもの）と、対応する空のレジストリキーが残ります。設定値は含みません。この形の記録は、適用、復元、照合のどれでも無視します。Microsoft のセキュリティ基準の GPO にも含まれています。復元の対象キーや下位のキーに元からあった場合、この記録は書き戻さないので、空のキーを作る指示だけが失われます。
- 事前確認と復元後の検証では、キーと値名の大文字小文字を区別せず、型・サイズ・データと重複件数を照合します。`**del.<名前>` と `**delvals.` はキーと値名だけで識別します。`**` で始まる命令を含むキーでは、そのキー内の全レコードの順序も照合します。ほかのキーでは順序を問いません。
- 同じキーで対象の値を設定するレコード、対象を削除する `**del.<名前>`、全値を削除する `**delvals.` のうち、最後のレコードが復元後の期待値を決めます。削除なら値が存在しないことを確認します。保存時の生の値と異なる場合、Apply は項目の id と復元後にポリシーの値になる旨を警告して続行します。該当するレコードがなく、gpupdate 後も生の値が異なる場合だけ直接書き戻します。
- System Access は引用符付きの文字列も含めて対象値を戻し、再エクスポートして照合します。ロックアウトのしきい値、リセット時間、期間のいずれかを触る場合は 3 項目をまとめて戻します。エクスポートに時間がない場合は NetUserModalsGet で補い、無期限の期間は `-1` のまま扱います。しきい値が 0 の間は `secedit` が 2 つの時間を無視するため、元のしきい値が 0 なら NetUserModalsSet で書き戻します。Registry Values は元の INF にあれば再適用し、最後に生の値が保存時と違えば直接書き戻します。値自体が存在しなかった場合は削除します。セキュリティデータベース全体の履歴や内部状態は復元しません。
- `AllowAdministratorLockout` は、ロックアウトのしきい値が 0 の間は読み取れません。この状態で控えを取ると警告し、**復元ではこの項目だけを元に戻しません**。適用しても確かめられず、元にも戻せない変更を避けるため、Apply は次の場合に、何も変える前にエラーで停止します。0 より大きい `LockoutBadCount` と一緒に適用しない場合と、ドメインに参加している場合です。ドメインでは、既定のドメインポリシーがしきい値を 0 に戻すためです。この項目を `-Exclude` で除くか、ドメインの GPO で設定してください。
- `security.inf` には USER_RIGHTS も保存します。アカウントは名前で出力されることがあるため、変更する権利の割り当ては保存時に SID へ変換して state.xml に記録し、復元と照合にはこの記録だけを使います。保存後にアカウントの名前が変わっても、元のアカウントに戻ります。SID に変換できない名前が残っている権利は、何も変える前にエラーで停止します。新しいエクスポートに `[Privilege Rights]` がない場合や、既知の権利に割り当てが 1 件もない場合はエラーで停止します。正常なエクスポートにない個別の権利は割り当てなしとして扱い、復元時には対象の権利だけを保存時の集合に戻して照合します。以前のバックアップには right の項目がないため、USER_RIGHTS がなくてもそのまま復元できます。
- 監査は元の CSV の文字コードを保ち、システムの行にだけ差分を重ねます。BOM がない場合は `[Text.Encoding]::Default` を使います。監査を適用すると、LGPO は `gpt.ini` に監査の拡張を登録します。`gpt.ini` を元に戻して登録が外れると、Windows は次の更新で**すべての監査設定を「監査なし」にします**（2026-12-23 に `windows-2022` で確認）。そのため復元では、`gpt.ini` を戻した直後にもう一度 gpupdate を実行し、その後に auditpol /restore で監査全体の実効値を戻します。

### ドメインコントローラーでの復元

**ドメインコントローラー（DC）を控えから戻すと、`Default Domain Policy` が書き換わることがあります。** パスワードとロックアウトの規則は、サーバーごとではなくドメインに 1 つです。控えの値が今の規則と違うと、復元はドメイン全体の規則を変え、`Default Domain Policy` のファイルも同じ値になります。その後は `gpupdate /force` でも元に戻りません。

起きやすいのは、パスワードの規則を GPO で配った後に、DC の控えを取ったときです。控えには、元の値ではなく配った後の値が入ります。

防ぐには、DC の控えから、パスワードとロックアウトの項目を外します。GPO で配った規則は、GPO を外して PDC エミュレーターで `gpupdate /force` を行うと、`Default Domain Policy` の値に戻ります。

~~~powershell
Get-ADDefaultDomainPasswordPolicy | Out-File .\password-policy.txt    # 配る前の値を残す
Backup-LocalPolicy -DefinitionPath .\policies\baseline.json -Path .\backups\dc -Exclude 'password-length','lockout-threshold'
~~~

書き換わってしまったときは、配る前の値を AD のコマンドで入れると、`Default Domain Policy` も一緒に戻ります。次の値は例です。

~~~powershell
Set-ADDefaultDomainPasswordPolicy -Identity (Get-ADDomain).DistinguishedName -MinPasswordLength 7 -MaxPasswordAge 42.00:00:00 -LockoutThreshold 0
~~~

2026-12-29 に、EC2 の日本語版の環境（DC 2 台とメンバーサーバー 1 台）で確かめました。PDC エミュレーターの DC を戻した時点で書き換わり、項目を外した控えでは書き換わりませんでした。控えの値が今の規則と同じなら、書き換えは起きません。DC での Apply は試していません。

### 適用後のファイル変更と再試行

`gpt.ini` は registry または audit が復元対象の場合、ローカルの `audit.csv` は audit が復元対象の場合に戻します。Apply は検証直後に両ファイルの有無と SHA256 を `applied.xml` に記録します。Restore の開始時に、現在の状態がこの記録か元の写しのどちらかと一致すれば、元の状態に戻します。元々なかったファイルが現在もなければ一致とみなします。手動バックアップや適用途中の失敗で `applied.xml` がなければ、従来どおり元の状態に戻します。

Apply は、後から照合できるように、適用後の状態もバックアップに残します。registry を変更した場合は、検証後の `registry.pol` を `applied.pol` にコピーします。security と right は、Restore で書き戻す値を `applied.xml` に記録します。Restore は、対象キーと下位キーのレコードをまとめて照合し、security と right は値ごとに照合します。ロックアウトのしきい値、期間、リセット時間は、1 つだけを変えた場合も 3 つとも書き戻すため、3 つとも照合します。Registry Values はレジストリの生の値、right は順序を問わず SID の集合で比べます。以前のバックアップに適用後の記録がない場合は、その分の照合を省きます。

現在の状態が適用直後と元の状態のどちらにも一致しない場合は、適用後の変更として扱います。

- `gpt.ini` だけが変わっていれば、警告してそのファイルのコピー・削除・検証を省きます。LGPO や gpupdate による更新は起こり得ます。
- `audit.csv` が変わっていれば、ポリシーを変更する前に復元全体を停止します。実効値だけを戻すと、次の gpupdate で監査設定が再び変わるおそれがあるためです。
- `registry.pol` の対象範囲、security、right に変更があれば、キー、設定名、id のいずれかを示し、ポリシーを変更する前に復元全体を停止します。後に適用したバックアップがあれば、先にそちらを復元してください。なければ、手での変更やドメインの GPO など、別の原因で変わっています。内容を確かめ、破棄してよい場合だけ `-Force` を付けます。

何回かに分けて適用した場合の順序には、次の注意もあります。

- 同じキーの別の値、親のキーと下位のキー、ロックアウトの 3 つの値は、別々に適用しても互いに影響します。
- 下位のキー、親のキーの順に適用し、下位のキーから先に復元すると、1 つ目は停止しません。2 つ目で停止します。`-Force` で 2 つ目を復元した後に、1 つ目をもう一度復元すると、元に戻ります。
- 後の適用で値がちょうど元の値に戻っていた場合は、順序の誤りを検出できません。

現在の変更を破棄してよい場合だけ、次のように `-Force` を指定します。Restore 専用で、適用後の変更の確認を省きます。復元対象の `gpt.ini` と `audit.csv` は元の写しで上書きし、元々なかったファイルは削除します。モジュールの `Restore-LocalPolicy` でも指定できます。

~~~powershell
.\Invoke-WinPolicy.ps1 -Action Restore -BackupPath $save -Force
~~~

復元を始めると、対象と省いたファイル名をバックアップ内の `restoring.xml` に記録します。途中で失敗すると記録が残り、再試行では適用後の変更を再確認せずに同じ対象を使い、省いたファイルの警告も再度出します。`-Force` なら省いたファイルも対象に戻します。検証で見つかった差分はまとめて報告します。すべての検証に成功すると記録を削除するため、同じバックアップからもう一度復元するときは改めてファイルと各項目を照合します。

同時編集は避けてください。対象キー配下や監査全体に後から加えた変更は失われることがあります。復元後の照合に失敗したらバックアップを残して原因を確認してください。一時ディレクトリの削除に失敗した場合は警告に表示されたパスを確認してください。

## 検証の結果（2026-12-23）

| 環境 | 確認したこと | 結果 |
|---|---|---|
| GitHub Actions `windows-2022`（英語版） | lint、単体試験 63 件、実機試験 2 件 | 合格 |
| EC2（日本語版、ロケール ja-JP、コードページ 932） | 単体試験 63 件、実機試験 2 件 | 合格 |
| 同上 | 10 項目の適用、再起動後の維持、復元、復元後の再起動 | 適用前と一致 |

EC2 では、このモジュールを使わずに `secedit /export`、`auditpol /backup`、`reg export`（`HKLM\SOFTWARE\Policies`、`CurrentVersion\Policies`、`Control\Lsa`）とローカルポリシーのファイルのハッシュを比べました。差は、起動のたびに変わる `LsaPid` だけです。適用後の `audit.csv` はコードページ 932 のまま保たれました。

`gpedit.msc` の画面での表示は、2026-12-24 に日本語版のドメイン参加機で確かめました。管理用テンプレート、ユーザー権利、セキュリティ オプション、監査ポリシーの詳細な構成のどれにも、Apply した値が出ます。

元から監査ポリシー（`audit.csv`）が設定されているサーバーでの復元は、2026-12-24 に `windows-2022` の実機試験で確かめました。監査を含む適用でも、監査以外だけの適用でも、復元すると `audit.csv` は 1 バイトも違わず、監査全体の実効値も元に戻ります。

`auditpol /set` で直接変えたなどの理由で、実効値が `audit.csv` とずれているサーバーでは、次のようになります。

- 監査の項目を変えた適用は、復元するとずれた値まで戻る。ただし、次の `gpupdate /force` で `audit.csv` の値になる
- 監査の項目を変えない適用でも、途中の `gpupdate /force` で `audit.csv` の値になり、復元してもずれた値には戻らない

どちらも、`gpupdate /force` が `audit.csv` を当て直すためです。ずれた値を残したい場合は、先に `audit.csv` へ反映してください。

## 試験

~~~powershell
Install-Module Pester -RequiredVersion 5.9.0 -Scope CurrentUser -Force -SkipPublisherCheck
.\tests\Invoke-Tests.ps1 -Suite Unit
~~~

Unit は Windows のポリシー操作とレジストリをモックします。外部コマンドの出力と終了コードの試験には子プロセスで PowerShell を使います。モジュールのカバレッジが 80% 未満の場合も終了コード 1 になります。結果は out に出力します。

Drift の Integration は、点検を SYSTEM のタスクとして動かし、設定を 1 つ変えて見つかることを確かめ、元に戻します。イベント ログのソース `WinPolicy` は残ります。

Integration は初期状態に差分がある試験機で実行してください。実際にポリシーを変更し、復元直後、追加の `gpupdate /force` 後、2 回目の復元後に元の状態と比較します。適用途中の失敗でも `apply/state.xml` があれば復元を試みます。試験ごとの `out/integration-<GUID>/` は成功時だけ削除します。失敗時はその下の `apply` が復元用バックアップです。プロセスの強制終了時などには変更が残る可能性があります。Windows 以外、または環境変数が 1 以外の場合はスキップします。

~~~powershell
.\tools\Get-Lgpo.ps1
$env:WINPOLICY_INTEGRATION = '1'
try { .\tests\Invoke-Tests.ps1 -Suite Integration }
finally { Remove-Item Env:\WINPOLICY_INTEGRATION }
~~~
