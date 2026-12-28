# 検証用 IAM の設定

管理者が東京リージョンの CloudShell で行う。既存の操作用の IAM ユーザーと `ops` プロファイルを使う。Terraform は IAM を作成しない。

| 名前 | 用途 |
|---|---|
| `WinPolicyLab` | 操作用の IAM ユーザーだけが引き受けるロール。インラインポリシーは `winpolicy-lab` |
| `winpolicy-lab-ec2` | EC2 だけが引き受けるロールと、これを入れる同名のインスタンスプロファイル。AWS 管理の `AmazonSSMManagedInstanceCore` とインラインポリシー `deny-parameters` を使う |

## 作成・更新の準備

このディレクトリの JSON 4 ファイルを CloudShell の同じディレクトリにアップロードし、そこに移動する。対象アカウントを確認し、操作用の IAM ユーザーの名前をプロンプトで入力する。以下は IAM パスが `/` の場合の手順。`${ACCOUNT_ID}` と `${OPERATOR_USER}` を一時コピーで置換し、IAM の変数 `${aws:userid}` は残す。

```bash
set -euo pipefail
export AWS_REGION=ap-northeast-1 AWS_PAGER=""
umask 077
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
[[ $ACCOUNT_ID =~ ^[0-9]{12}$ ]]
read -r -p '操作用の IAM ユーザー名を入力してください > ' OPERATOR_USER
[[ $OPERATOR_USER =~ ^[A-Za-z0-9_+=,.@-]{1,64}$ ]]
for f in winpolicy-lab-{trust,policy,ec2-trust,ec2-deny}.json; do
  sed -e "s/\${ACCOUNT_ID}/$ACCOUNT_ID/g" -e "s/\${OPERATOR_USER}/$OPERATOR_USER/g" "$f" > "$dir/$f"
  jq -e '.Version == "2012-10-17" and (.Statement | length > 0) and
    (tostring | (contains("${ACCOUNT_ID}") or contains("${OPERATOR_USER}")) | not)' "$dir/$f" >/dev/null
done
grep -Fq '${aws:userid}' "$dir/winpolicy-lab-policy.json"
```

## 初回のみ

同じターミナルで実行する。同名の既存ロールがある場合は用途と付与済みの権限を管理者が確認する。

```bash
aws iam create-role --role-name winpolicy-lab-ec2 \
  --assume-role-policy-document "file://$dir/winpolicy-lab-ec2-trust.json" \
  --tags Key=Project,Value=winpolicy-lab
aws iam put-role-policy --role-name winpolicy-lab-ec2 --policy-name deny-parameters \
  --policy-document "file://$dir/winpolicy-lab-ec2-deny.json"
aws iam attach-role-policy --role-name winpolicy-lab-ec2 \
  --policy-arn arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore
aws iam create-instance-profile --instance-profile-name winpolicy-lab-ec2 \
  --tags Key=Project,Value=winpolicy-lab
aws iam add-role-to-instance-profile --instance-profile-name winpolicy-lab-ec2 \
  --role-name winpolicy-lab-ec2
aws iam create-role --role-name WinPolicyLab \
  --assume-role-policy-document "file://$dir/winpolicy-lab-trust.json" \
  --tags Key=Project,Value=winpolicy-lab
aws iam put-role-policy --role-name WinPolicyLab --policy-name winpolicy-lab \
  --policy-document "file://$dir/winpolicy-lab-policy.json"
```

## 更新

最新の JSON で「作成・更新の準備」を再実行し、次で信頼ポリシーとインラインポリシーを置き換える。インスタンスプロファイルはそのまま使う。

```bash
aws iam update-assume-role-policy --role-name winpolicy-lab-ec2 \
  --policy-document "file://$dir/winpolicy-lab-ec2-trust.json"
aws iam put-role-policy --role-name winpolicy-lab-ec2 --policy-name deny-parameters \
  --policy-document "file://$dir/winpolicy-lab-ec2-deny.json"
aws iam update-assume-role-policy --role-name WinPolicyLab \
  --policy-document "file://$dir/winpolicy-lab-trust.json"
aws iam put-role-policy --role-name WinPolicyLab --policy-name winpolicy-lab \
  --policy-document "file://$dir/winpolicy-lab-policy.json"
```

## コンテナの設定

`~/.aws/config` に追記する。`${ACCOUNT_ID}` は手元で対象アカウント番号に置き換える。`login` は操作用の IAM ユーザーとして認証する既存プロファイル名に合わせる。認証情報や実際の設定ファイルはコミットしない。

```ini
[profile winpolicy]
role_arn = arn:aws:iam::${ACCOUNT_ID}:role/WinPolicyLab
source_profile = login
role_session_name = winpolicy-lab
region = ap-northeast-1
output = json
```

反映後に `aws --profile winpolicy --region ap-northeast-1 sts get-caller-identity` で引き受けたロールを確認し、[初回のネットワーク作成](../README.md)に進む。

## 権限の範囲

- 東京限定。作成時は `Project=winpolicy-lab` を EC2・EBS・NIC に要求し、同じタグのサブネット・SG・起動テンプレートを利用する。起動後にタグを追加・変更・削除する権限は付けない。
- `RunInstances` は Amazon 所有の AMI、`t3.medium`、IMDSv2 必須、ホップ上限 1、暗号化 gp3 で各 50 GiB 以下。IOPS とスループットの条件キーがある場合は、それぞれ 3000 IOPS、125 MiB/s を上限とする。日本語版の選択、1 台、30 GiB、自動終了は Terraform とスクリプトの設定。IAM だけで台数や費用総額は制限できない。
- タグ付き EC2 の停止・起動・再起動・終了・コンソール出力取得を許可する。Terraform が変更できる属性はシャットダウン動作だけ。暗号化に必要な KMS 操作は東京の EC2 経由に限定する。
- `iam:PassRole` は `winpolicy-lab-ec2` を EC2 に渡す場合だけ。VPC・SG・起動テンプレート・IAM の変更、AMI の作成、鍵ペアの作成は許可しない。ネットワーク関連の作成は `ops` が担当する。
- SSM はタグ付き EC2 上で `AWS-RunPowerShellScript` によるコマンド実行、`SSM-SessionManagerRunShell` によるシェル、`AWS-StartPortForwardingSession` によるポート転送、自分のセッションの接続と終了を許可する。転送先ポートの選択はスクリプトで行う。OS 上では管理権限を持つため、EC2 ロールに追加の権限を付けない。
- `ssm:TerminateSession` と `ssmmessages:OpenDataChannel` はセッションの `aws:ssmmessages:session-id` タグが `${aws:userid}` と一致する場合に限る。ロール利用時のセッション ID は `${aws:userid}` で始まるとは限らないため、ARN の前方一致は使わない。
- `ssmmessages:OpenDataChannel` は、`ssm:StartSession` が返したトークンでセッションを開く 2 段目の呼び出し。2027-05-28 以降は SigV4 の署名と IAM の許可が必須になり、許可がないとセッションを開けない。AWS CLI から開くときは Session Manager プラグイン 1.2.764.0 以降を使う。
- EC2 ロールの `deny-parameters` は Parameter Store の値、パス配下の値、履歴の取得を明示的に拒否する。`ssm:GetDocument` は拒否しない。
- Terraform の状態取得と動作確認に使う EC2 の照会、SSM のノード情報や実行結果の取得には `Resource: "*"` がある。`Project=winpolicy-lab` がないインスタンスへの `ec2:DescribeInstanceAttribute` は明示的に拒否するが、他の照会では東京の別の資源の情報も読み得る。別用途の資源に同じプロジェクトタグを付けない。

## 削除

先に `infra/session.sh down` で残存がないことを確認し、不要ならネットワークも撤去する。管理者が対象アカウントの CloudShell で以下を実行し、最後にコンテナの `[profile winpolicy]` を取り除く。

```bash
set -euo pipefail
aws iam delete-role-policy --role-name WinPolicyLab --policy-name winpolicy-lab
aws iam delete-role --role-name WinPolicyLab
aws iam remove-role-from-instance-profile --instance-profile-name winpolicy-lab-ec2 \
  --role-name winpolicy-lab-ec2
aws iam delete-instance-profile --instance-profile-name winpolicy-lab-ec2
aws iam detach-role-policy --role-name winpolicy-lab-ec2 \
  --policy-arn arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore
aws iam delete-role-policy --role-name winpolicy-lab-ec2 --policy-name deny-parameters
aws iam delete-role --role-name winpolicy-lab-ec2
```
