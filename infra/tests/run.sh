#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
shellcheck ../session.sh ../domain.sh run.sh aws terraform
jq -e -f iam.jq ../iam/winpolicy-lab-policy.json >/dev/null
jq -e '.Statement == [{Effect:"Allow",Action:"sts:AssumeRole",
  Principal:{AWS:"arn:aws:iam::${ACCOUNT_ID}:user/${OPERATOR_USER}"}}]' ../iam/winpolicy-lab-trust.json >/dev/null
jq -e '.Statement == [{Effect:"Allow",Action:"sts:AssumeRole",
  Principal:{Service:"ec2.amazonaws.com"}}]' ../iam/winpolicy-lab-ec2-trust.json >/dev/null
jq -e '.Statement | length == 1 and (.[0] | .Effect == "Deny" and .Resource == "*" and
  (.Action | sort) == ["ssm:GetParameter","ssm:GetParameterHistory","ssm:GetParameters","ssm:GetParametersByPath"]
  and (has("Condition") | not))' ../iam/winpolicy-lab-ec2-deny.json >/dev/null
# The lab accepts traffic only from its own members, never from an address range.
awk '/^resource "aws_(vpc_security_group_ingress_rule|security_group_rule)"/ {bad=1}
     /^resource "aws_security_group"/ {group=1}
     group && /^    (cidr_blocks|ipv6_cidr_blocks|prefix_list_ids|security_groups) / {bad=1}
     group && /^    self +/ {self++}
     /^}/ {group=0}
     END {exit bad || self != 2}' ../terraform/main.tf
grep -Eq 'vpc_security_group_ids += concat\(\[aws_security_group.lab.id\], var.domain \? \[aws_security_group.domain.id\] : \[\]\)' ../terraform/main.tf
# A promoted server must say so before its restart, or a second run promotes it again and fails.
for file in New-LabForest Add-LabController; do
    awk '/Install-ADDS(Forest|DomainController) @options/ {made=1} made && /throw/ {checked=1}
         checked && /^\[void\]\(New-Item -ItemType File C:\\lab-promoted -Force\)/ {ok=1} END {exit !ok}' "../domain/$file.ps1"
done
# Only an agent that sleeps may be restarted: a restart cuts off the command that domain.sh runs.
# It must also find names by then, or it goes to sleep again.
awk '/if \(Resolve-DnsName .*ssm\.ap-northeast-1\.amazonaws\.com/ {names=1}
     names && /hibernate\.log/ {found=1} found && /LastWriteTime -gt .*LastBootUpTime/ {asleep=1}
     asleep && /Restart-Service AmazonSSMAgent/ {restart=1} /-AtStartup/ {start=1}
     END {exit !(restart && start)}' ../domain/Register-LabAgentTask.ps1
grep -Fq "'/machineou',\$unit,'/reuse'" ../domain/New-LabMember.ps1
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
source=$(cd .. && pwd)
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
    rm -f "$work"/{request,ping,first,old,reboot,active,terminated,targets,remote,original.zip}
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
check 0 domain up --domain
grep -q '^winpolicy apply .*-var=session_active=true .*-var=domain=true' "$work/tf.log"
[[ $(sort "$work/targets") == $'i-aaaaaaaa\ni-bbbbbbbb' && -f $work/active ]]
[[ $(cat "$work/tf.log") != *controllers* ]]
check 0 domain_second up --domain 2
grep -q '^winpolicy apply .*-var=session_active=true .*-var=domain=true -var=controllers=2' "$work/tf.log"
[[ $(sort "$work/targets") == $'i-aaaaaaaa\ni-bbbbbbbb\ni-cccccccc' && -f $work/active ]]
check 1 domain_offline up --domain
assert_cleanup
for count in 1 3 two; do
    check 1 invalid up --domain "$count"
    [[ ! -s $work/tf.log ]]
done
check 1 no_output up
assert_cleanup
check 1 invalid up --other
[[ ! -s $work/tf.log ]]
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

check 0 domain_reboot reboot member
[[ $(sort -u "$work/targets") == i-bbbbbbbb ]]
check 0 domain_run run member -- 'hostname'
[[ $(cat "$work/targets") == i-bbbbbbbb ]]
check 0 domain_run run dc -- 'hostname'
[[ $(cat "$work/targets") == i-aaaaaaaa ]]
check 1 domain_run run dc2 -- 'hostname'
grep -q '起動中のホスト: dc、member' "$work/err"
[[ ! -s $work/aws.log ]]
for name in '' other; do
    # shellcheck disable=SC2086
    check 1 domain_run run $name -- 'hostname'
    [[ ! -s $work/aws.log ]]
done
check 1 single run dc -- 'hostname'
grep -q '起動中のホスト: server' "$work/err"
[[ ! -s $work/aws.log ]]

check 1 unchanged reboot
[[ $(grep -c reboot-instances "$work/aws.log") == 1 ]]
[[ $(grep -c describe-instance-information "$work/aws.log") == 90 ]]

# shellcheck disable=SC2016
ps='Write-Output "日本語"; $(touch sentinel); exit 17'
check 17 failure run -- "$ps"
[[ $(cat "$work/out") == out && $(cat "$work/err") == err && ! -e sentinel ]]
jq -e --arg ps "$ps" '.Parameters.commands == [$ps] and .Parameters.executionTimeout == ["1200"]' "$work/request" >/dev/null
check 1 syntax run "$ps"
[[ ! -s $work/aws.log ]]
check 0 retry run -- 'hostname'
[[ $(grep -c get-command-invocation "$work/aws.log") == 2 ]]
check 1 unavailable run -- 'hostname'
grep -q AccessDenied "$work/err"
check 1 pending run -- 'hostname'
[[ $(grep -c get-command-invocation "$work/aws.log") == 660 ]]

check 1 oversized run -- "$(printf '%60000s' x)"
grep -q '60000' "$work/err"
[[ ! -s $work/aws.log ]]

# shellcheck disable=SC2016
assert_push() {
    local count digest
    count=$(grep -c WriteAllText "$work/remote")
    [[ $(grep -c send-command "$work/aws.log") == $((count + 2)) ]]
    [[ $(grep -F '$parts = Join-Path $destination' "$work/remote" | sort -u | wc -l) == 1 ]]
    awk -F"'" '/WriteAllText/ {if ($2 != ++n) exit 1; printf "%s", $4}' "$work/remote" | base64 -d > "$work/files.zip"
    cmp "$work/original.zip" "$work/files.zip"
    digest=$(sha256sum "$work/files.zip")
    grep -Fxq "\$count = $count" "$work/remote"
    grep -Fxq "\$expected = '${digest%% *}'" "$work/remote"
    sed '/WriteAllText/,$d' "$work/remote" > "$work/setup"
    for token in 'C:\winpolicy-lab' 'S-1-5-32-544' 'S-1-5-18' 'FullControl' 'ContainerInherit' 'ObjectInherit' \
        "SetAccessRuleProtection(\$true, \$false)" "CreateDirectory(\$destination, \$acl)" \
        'ReparsePoint' 'GetOwner(' 'GetSecurityDescriptorSddlForm(' 'New-Item -ItemType Directory -Path $parts'; do
        grep -Fq "$token" "$work/setup"
    done
    jq -jr '.Parameters.commands[0]' "$work/request" > "$work/final"
    sed '/Expand-Archive/,$d' "$work/final" > "$work/before-expand"
    for token in '1..$count' 'ReadAllText((Join-Path $parts $index))' 'Get-FileHash -LiteralPath $zip -Algorithm SHA256' \
        "throw 'ZIP SHA256 mismatch'"; do
        grep -Fq "$token" "$work/before-expand"
    done
    grep -Fq 'Expand-Archive -LiteralPath $zip -DestinationPath $destination' "$work/final"
    sed '1,/finally/d' "$work/final" | grep -F 'Remove-Item -LiteralPath $parts -Recurse -Force' >/dev/null
    diff -u <(printf '%s\n' Invoke-WinPolicy.ps1 policies/test.json src/test.psm1 tests/test.ps1 tools/example.ps1 "$@" | sort) \
        <(unzip -Z1 "$work/files.zip" | sort)
}

mkdir -p tests/Unit
touch policies/test.json src/test.psm1 tools/example.ps1 tools/excluded.exe tests/test.ps1 tests/Unit/excluded.ps1 Invoke-WinPolicy.ps1
check 0 zip push
assert_push
head -c 50000 /dev/urandom > src/large
check 0 oversized push
assert_push src/large
[[ $(grep -c WriteAllText "$work/remote") -gt 1 ]]
head -c 90000 /dev/urandom >> src/large
check 19 part_failure push
[[ $(grep -c send-command "$work/aws.log") == 3 && $(grep -c WriteAllText "$work/remote") == 2 ]]
[[ $(grep -c Expand-Archive "$work/remote") == 0 ]]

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

# Build the domain with a session script that only records its calls.
cp -r "$source/domain.sh" "$source/domain" infra/
cat > infra/session.sh <<'SH'
#!/usr/bin/env bash
set -euo pipefail
printf '%s %s\n' "$1" "$2" >> "$work/calls"
if [[ $1 == reboot ]]; then
    [[ $scenario != "reboot_$2" && ( $scenario != restart || ! -f $work/promoted-dc2 ) ]]
    if [[ -f $work/promoted-$2 ]]; then
        # Before its first start, a new controller needs a forwarder and the task that wakes the agent.
        [[ -f $work/agent-$2 && -f $work/forwarder-$2 ]]
        touch "$work/controller-$2"
    fi
    exit
fi
printf '%s' "$4" > "$work/last"
case $4 in
    *Register-ScheduledTask*) [[ $scenario != "agent_$2" ]]; touch "$work/agent-$2" ;;
    # Windows refuses to promote a server twice.
    *Install-ADDSForest*) [[ $scenario != forest && $2 == dc && ! -f $work/promoted-dc ]]; touch "$work/promoted-dc" ;;
    *Install-ADDSDomainController*)
        [[ $scenario != promote && -f $work/account && ! -f $work/promoted-dc2 && $4 == *"-Account 'labpromoter' -Secret 'UGFzc3dvcmQ='" ]]
        touch "$work/promoted-dc2" ;;
    # Without Stop, a failed command still counts as a success, and the server restarts without a forwarder.
    '$ErrorActionPreference = "Stop"; Set-DnsServerForwarder -IPAddress 169.254.169.253') [[ $scenario != "forwarder_$2" ]]; touch "$work/forwarder-$2" ;;
    *Remove-ADUser*' -Remove') [[ $scenario != cleanup ]]; rm -f "$work/account" ;;
    *Remove-ADUser*)
        touch "$work/account"
        if [[ $scenario == secret ]]; then echo "{\"account\":\"labpromoter\",\"secret\":\"x' ; calc\"}"
        else echo '{"account":"labpromoter","secret":"UGFzc3dvcmQ="}'; fi ;;
    *'repadmin.exe /kcc'*) [[ $scenario != replication && $2 == dc ]] ;;
    *PollDsNow*)
        [[ $scenario != sysvol || $2 != dc2 ]]
        [[ $4 =~ -Stamp\ \'([0-9]+)\'(\ -Wait)?$ ]]
        # Every step of one run must look for the same mark.
        printf '%s %s%s\n' "$2" "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" >> "$work/sysvol" ;;
    *'did not become ready'*) if [[ $scenario == waiting ]]; then echo 192.0.2.9; else printf '10.0.0.6\r\n'; fi ;;
    *'-ServerAddresses $Servers.IPAddressToString'*)
        [[ $scenario != dns && $4 == *"-Servers '10.0.0."[56]"','"* ]]
        printf '%s %s\n' "$2" "${4##*\} }" >> "$work/dns" ;;
    # An unclear answer must stop the run before anything is promoted or restarted.
    *lab-promoted) if [[ $scenario == "unclear_$2" ]]; then echo 'WARNING'; elif [[ $scenario == "mute_$2" ]]; then :; elif [[ -f $work/promoted-$2 ]]; then printf 'True\r\n'; else printf 'False\r\n'; fi ;;
    *'djoin.exe @join'*)
        # Joining a promoted server again would break it.
        [[ $4 == *"-Computer 'EC2AMAZ-TEST'" || ( $4 == *"-Computer 'EC2AMAZ-DC2'" && ! -f $work/promoted-dc2 ) ]]
        if [[ $scenario == address ]]; then echo '{"address":"192.0.2.1","blob":"c2VjcmV0"}'
        elif [[ $scenario == blob ]]; then echo "{\"address\":\"10.0.0.5\",\"blob\":\"x' ; calc\"}"
        elif [[ $scenario == noise ]]; then printf 'WARNING: x\r\n{"address":"10.0.0.5","blob":"c2VjcmV0"}\r\n'
        elif [[ $scenario == silent ]]; then echo 'WARNING: x'
        else echo '{"address":"10.0.0.5","blob":"c2VjcmV0"}'; fi ;;
    *DomainRole) if [[ $scenario == nohost && $2 == dc2 ]]; then exit 1; fi
        if [[ ( $2 == dc && $scenario == again* ) || -f $work/controller-$2 ]]; then printf '5\r\n'; else printf '2\r\n'; fi ;;
    *'djoin.exe /requestODJ'*) [[ $scenario != join && $4 == *"-DnsServer '10.0.0.5' -Blob 'c2VjcmV0'" ]] ;;
    '$env:COMPUTERNAME')
        if [[ $scenario == name ]]; then echo "x'; calc"; elif [[ $2 == dc2 ]]; then printf 'EC2AMAZ-DC2\r\n'; else printf 'EC2AMAZ-TEST\r\n'; fi ;;
    *Test-ComputerSecureChannel*) [[ $scenario != trust ]] ;;
esac
SH
grep -Fq "Remove-ADUser" "$source/domain/New-LabPromoter.ps1"
for case in 'ok 0 11' 'noise 0 11' 'again 0 6' 'unclear_dc 1 2' 'mute_dc 1 2' 'forest 1 3' 'agent_dc 1 4' 'forwarder_dc 1 5' 'reboot_dc 1 6' 'name 1 7' \
    'address 1 8' 'blob 1 8' 'silent 1 8' 'join 1 9' 'reboot_member 1 10' 'trust 1 11'; do
    read -r scenario expected calls <<<"$case"
    export scenario
    : > "$work/calls"
    rm -f "$work"/{promoted,controller,agent,forwarder}-*
    actual=0
    bash infra/domain.sh > "$work/out" 2> "$work/err" || actual=$?
    [[ $actual == "$expected" && $(wc -l < "$work/calls") == "$calls" ]]
    if grep -q c2VjcmV0 "$work/out" "$work/err"; then echo 'NG domain (secret printed)' >&2; exit 1; fi
    printf 'OK domain / %s\n' "$scenario"
done
# With a second controller, every failure can be continued, and the temporary administrator never stays.
second() {
    export scenario=$1
    bash infra/domain.sh 2 > "$work/out" 2> "$work/err" || return $?
}
for case in second_ok nohost forest agent_dc forwarder_dc reboot_dc unclear_dc2 mute_dc2 agent_dc2 forwarder_dc2 reboot_dc2 secret promote restart cleanup waiting dns replication sysvol; do
    rm -f "$work"/{account,dns,sysvol} "$work"/{promoted,controller,agent,forwarder}-*
    actual=0
    second "$case" || actual=$?
    [[ $actual == "$([[ $case == second_ok ]] && echo 0 || echo 1)" ]]
    if [[ $case == cleanup ]]; then grep -q '昇格用のアカウントが残っています' "$work/err"; else [[ ! -e $work/account ]]; fi
    if [[ $case == nohost ]]; then [[ $(tail -n 1 "$work/calls") == 'run dc2' ]]; fi
    if [[ $case == second_ok ]]; then
        read -r _ stamp < "$work/sysvol"
        [[ $(< "$work/sysvol") == "dc $stamp"$'\n'"dc2 $stamp -Wait"$'\n'"dc $stamp -Wait" ]]
    fi
    # The run ends with the second controller, although the first one would answer.
    if [[ $case == sysvol ]]; then [[ $(cut -d' ' -f1 "$work/sysvol") == dc ]]; fi
    if grep -qE 'c2VjcmV0|UGFzc3dvcmQ=' "$work/out" "$work/err"; then echo 'NG domain 2 (secret printed)' >&2; exit 1; fi
    : > "$work/calls"
    second second_again
    [[ -f $work/controller-dc && -f $work/controller-dc2 && ! -e $work/account ]]
    printf 'OK domain 2 / %s\n' "$case"
done
actual=0
bash infra/domain.sh 3 > "$work/out" 2> "$work/err" || actual=$?
[[ $actual == 1 ]]
[[ $(sort -u "$work/dns") == "dc -Servers '10.0.0.6','127.0.0.1'
dc2 -Servers '10.0.0.5','127.0.0.1'
member -Servers '10.0.0.5','10.0.0.6'" ]]
echo '全試験 OK'
