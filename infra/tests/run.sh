#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
shellcheck ../session.sh run.sh aws terraform
jq -e -f iam.jq ../iam/winpolicy-lab-policy.json >/dev/null
jq -e '.Statement == [{Effect:"Allow",Action:"sts:AssumeRole",
  Principal:{AWS:"arn:aws:iam::${ACCOUNT_ID}:user/${OPERATOR_USER}"}}]' ../iam/winpolicy-lab-trust.json >/dev/null
jq -e '.Statement == [{Effect:"Allow",Action:"sts:AssumeRole",
  Principal:{Service:"ec2.amazonaws.com"}}]' ../iam/winpolicy-lab-ec2-trust.json >/dev/null
jq -e '.Statement | length == 1 and (.[0] | .Effect == "Deny" and .Resource == "*" and
  (.Action | sort) == ["ssm:GetParameter","ssm:GetParameterHistory","ssm:GetParameters","ssm:GetParametersByPath"]
  and (has("Condition") | not))' ../iam/winpolicy-lab-ec2-deny.json >/dev/null
grep -Eq 'instance_initiated_shutdown_behavior *= "terminate"' ../terraform/main.tf
awk '/^try *\{/ {inside=1}
     /Register-ScheduledTask/ && inside {registered=1}
     /catch *\{/ && registered {caught=1}
     /shutdown.exe.* \/s \/f \/t 0/ && caught {shutdown=1}
     END {exit !shutdown}' ../terraform/user-data.ps1.tftpl
echo 'ShellCheck・IAM・ユーザーデータ OK'

work=$(mktemp -d)
export work AWS_PROFILE=unexpected
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/bin" "$work/repo"/{infra/terraform,src,tools,tests,policies}
cp ../session.sh "$work/repo/infra/"
cp aws terraform "$work/bin/"
printf '#!/usr/bin/env bash\nexit 0\n' > "$work/bin/sleep"
chmod +x "$work/bin/"*
export PATH="$work/bin:$PATH" TMPDIR="$work"
[[ $(command -v aws) == "$work/bin/aws" && $(command -v terraform) == "$work/bin/terraform" ]]
cd "$work/repo"

check() {
    local expected=$1 actual=0
    export scenario=$2
    shift 2
    rm -f "$work"/{request,ping,first,old,reboot,active,terminated}
    : > "$work/aws.log"
    : > "$work/tf.log"
    timeout 20 bash infra/session.sh "$@" > "$work/out" 2> "$work/err" || actual=$?
    if [[ $expected != "$actual" ]]; then
        cat "$work/out" "$work/err" >&2
        printf 'NG %s / %s (expected %s, got %s)\n' "$scenario" "$1" "$expected" "$actual" >&2
        exit 1
    fi
    if grep -q 'fake-' "$work/out" "$work/err"; then
        printf 'NG %s / %s (credentials printed)\n' "$scenario" "$1" >&2
        exit 1
    fi
    printf 'OK %s / %s\n' "$1" "$scenario"
}

assert_cleanup() {
    [[ $(grep -c '^winpolicy apply .*-var=session_active=false' "$work/tf.log") == 1 ]]
    grep -q 'ec2 describe-volumes' "$work/aws.log"
    grep -q 'ec2 describe-network-interfaces' "$work/aws.log"
}

check 0 preview network
grep -q '^ops plan .*target=aws_default_security_group.locked' "$work/tf.log"
[[ $(wc -l < "$work/tf.log") == 1 ]]
check 0 setup network --apply
grep -q '^ops apply .*target=aws_default_security_group.locked' "$work/tf.log"
check 1 invalid network --apply extra
[[ ! -s $work/tf.log ]]
check 1 invalid network --other
[[ ! -s $work/tf.log ]]

start=$(( $(date +%s) - 600 ))
MOCK_LAUNCH=$(date -u -d "@$start" +%FT%T.000+00:00)
MOCK_DEADLINE=$(date -u -d "@$((start + 10800))" +%FT%T.0000000Z)
export MOCK_LAUNCH MOCK_DEADLINE
check 0 launch up
grep -q '^winpolicy apply .*-var=session_active=true' "$work/tf.log"
[[ $(grep -c describe-instance-information "$work/aws.log") == 2 ]]
[[ $(grep -c send-command "$work/aws.log") == 2 && -f $work/active ]]
MOCK_DEADLINE=$(date -u -d "@$((start + 28800))" +%FT%TZ)
check 0 boundary up
[[ -f $work/active ]]
MOCK_DEADLINE=$(date -u -d "@$((start + 28801))" +%FT%TZ)
check 1 too_late up
assert_cleanup
MOCK_DEADLINE=$(date -u -d "@$((start + 60))" +%FT%TZ)
check 1 expired up
assert_cleanup
[[ $(cat "$work/err") != *"片付けに失敗"* ]]
MOCK_DEADLINE=tomorrow
check 1 malformed up
assert_cleanup
check 1 missing up
assert_cleanup
[[ $(grep -c send-command "$work/aws.log") == 6 ]]
check 1 cleanup_failure up
assert_cleanup
grep -q 'ec2 terminate-instances --instance-ids i-aaaaaaaa' "$work/aws.log"
grep -q 'state を確認' "$work/err"
check 1 existing up
[[ ! -s $work/tf.log && $(wc -l < "$work/aws.log") == 1 ]]
check 23 denied up
[[ ! -s $work/tf.log && $(wc -l < "$work/aws.log") == 1 ]]
check 1 creds_failure up
[[ ! -s $work/tf.log ]]
check 42 tf_failure up
assert_cleanup
check 1 output_failure up
assert_cleanup
check 1 offline up
[[ $(grep -c describe-instance-information "$work/aws.log") == 90 ]]
assert_cleanup
MOCK_LAUNCH=invalid
check 1 bad_launch up
assert_cleanup
grep -q '起動時刻が不正' "$work/err"
check 0 status status
grep -q '2026-01-01T00:00:00Z' "$work/out"
grep -q '2026-01-01T03:00:00Z' "$work/out"
check 1 ping_failure status
grep -q AccessDenied "$work/err"
check 0 forwarding rdp
check 0 reboot reboot
[[ $(grep -c send-command "$work/aws.log") == 3 && -e $work/old ]]

check 1 unchanged reboot
[[ $(grep -c reboot-instances "$work/aws.log") == 1 ]]
[[ $(grep -c describe-instance-information "$work/aws.log") == 90 ]]

# shellcheck disable=SC2016
ps='Write-Output "日本語"; $(touch sentinel); exit 17'
check 17 failure run -- "$ps"
[[ $(cat "$work/out") == out && $(cat "$work/err") == err && ! -e sentinel ]]
jq -e --arg ps "$ps" '.Parameters.commands == [$ps]' "$work/request" >/dev/null
check 1 syntax run "$ps"
[[ ! -s $work/aws.log ]]
check 0 retry run -- 'hostname'
[[ $(grep -c get-command-invocation "$work/aws.log") == 2 ]]
check 1 unavailable run -- 'hostname'
grep -q AccessDenied "$work/err"
check 1 pending run -- 'hostname'
[[ $(grep -c get-command-invocation "$work/aws.log") == 300 ]]

touch policies/test.json src/test.psm1 tools/example.ps1 tools/excluded.exe tests/test.ps1 Invoke-WinPolicy.ps1
check 0 zip push
jq -jr '.Parameters.commands[0]' "$work/request" > "$work/remote"
sed -n "s/^\\\$encoded = '\\(.*\\)'$/\\1/p" "$work/remote" | base64 -d > "$work/files.zip"
digest=$(sha256sum "$work/files.zip")
grep -Fq "\$expected = '${digest%% *}'" "$work/remote"
# shellcheck disable=SC2016
grep -Fq 'Get-FileHash -LiteralPath $zip -Algorithm SHA256' "$work/remote"
sed '/Expand-Archive/,$d' "$work/remote" > "$work/before-expand"
for token in 'C:\winpolicy-lab' 'S-1-5-32-544' 'S-1-5-18' 'FullControl' 'ContainerInherit' 'ObjectInherit' \
    "SetAccessRuleProtection(\$true, \$false)" "CreateDirectory(\$destination, \$acl)" \
    'ReparsePoint' 'GetOwner(' 'GetSecurityDescriptorSddlForm('; do
    grep -Fq "$token" "$work/before-expand"
done
# shellcheck disable=SC2016
grep -Fq 'Expand-Archive -LiteralPath $zip -DestinationPath $destination' "$work/remote"
diff -u <(printf '%s\n' Invoke-WinPolicy.ps1 policies/test.json src/test.psm1 tests/test.ps1 tools/example.ps1 | sort) \
    <(unzip -Z1 "$work/files.zip" | sort)
head -c 50000 /dev/urandom > src/large
check 1 oversized push
grep -q '60000' "$work/err"
[[ ! -s $work/aws.log ]]

check 0 removed down
assert_cleanup
check 1 fallback down
assert_cleanup
grep -q '^ec2 terminate-instances --instance-ids i-aaaaaaaa i-bbbbbbbb$' "$work/aws.log"
[[ $(grep -c describe-instances "$work/aws.log") == 2 ]]
tail -n 1 "$work/err" | grep -q 'state を確認'
check 1 fallback_empty down
assert_cleanup
[[ $(grep -c describe-instances "$work/aws.log") == 2 && ! -e $work/terminated ]]
tail -n 1 "$work/err" | grep -q 'state を確認'
check 1 terminate_failure down
assert_cleanup
grep -q i-bbbbbbbb "$work/err"
tail -n 1 "$work/err" | grep -q 'state を確認'
check 1 lookup_failure down
[[ $(grep -c describe-instances "$work/aws.log") == 2 ]]
tail -n 1 "$work/err" | grep -q 'state を確認'
check 1 leftover down
grep -q i-aaaaaaaa "$work/err"
[[ ! -e $work/terminated ]]
check 1 volume down
grep -q vol-test "$work/err"
check 1 nic down
grep -q eni-test "$work/err"
echo '全試験 OK'
