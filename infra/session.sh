#!/usr/bin/env bash
set -euo pipefail
umask 077

infra=$(cd -- "$(dirname -- "$0")" && pwd)
root=$(dirname -- "$infra")
action=${1:-}
shift || true
export AWS_PROFILE=winpolicy AWS_PAGER="" AWS_REGION=ap-northeast-1
if [[ $action == network ]]; then AWS_PROFILE=ops; fi
aws_cli=(aws --profile "$AWS_PROFILE" --region "$AWS_REGION" --output json)
tf=(terraform "-chdir=$infra/terraform")
project_filter='Name=tag:Project,Values=winpolicy-lab'
tmp=$(mktemp -d)
cleanup_on_exit=false
finish() {
    local result=$?
    # A second Ctrl+C must not stop the removal of the servers.
    trap '' INT TERM
    if [[ $cleanup_on_exit == true ]]; then
        echo '起動を完了できなかったため、down を実行します。' >&2
        down || echo '片付けに失敗しました。残存資源を確認してください。' >&2
        if ((result == 0)); then result=1; fi
    fi
    rm -rf -- "$tmp"
    exit "$result"
}
trap finish EXIT

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

# Terraform cannot read "aws login" profiles. Pass short-lived credentials to
# that one child process through its environment and never print them.
session_tf() {
    local command=$1 active=$2 creds
    shift 2
    if [[ $command == apply ]]; then set -- -auto-approve "$@"; fi
    creds=$(aws configure export-credentials --profile "$AWS_PROFILE" --format env) || return 1
    (
        eval "$creds" && unset AWS_PROFILE &&
            "${tf[@]}" "$command" -input=false "-var=session_active=$active" "$@"
    )
}

instances() {
    local response
    response=$("${aws_cli[@]}" ec2 describe-instances --filters "$project_filter" \
        'Name=instance-state-name,Values=pending,running,stopping,stopped,shutting-down') || return $?
    jq -ec '[.Reservations[].Instances[] | {id:.InstanceId,state:.State.Name,launch:.LaunchTime}]' <<<"$response"
}

instance_ids() {
    local ids
    ids=$("${tf[@]}" output -json instance_ids) || fail 'state からインスタンス ID を取得できません。'
    jq -ec 'if length > 0 and all(.[]; test("^i-[a-f0-9]{8,17}$")) then . else error("invalid") end' <<<"$ids" ||
        fail '有効なインスタンス ID がありません。'
}

# A lone server needs no name. In a domain session, never guess which host is meant.
host_id() {
    local ids
    ids=$(instance_ids) || return 1
    jq -er --arg host "$host" 'if $host == "" and has("server") then .server else .[$host] // empty end' <<<"$ids" ||
        fail "ホストの指定が合いません。起動中のホスト: $(jq -r 'keys | join("、")' <<<"$ids")"
}

ping_status() {
    local response
    response=$("${aws_cli[@]}" ssm describe-instance-information --filters "Key=InstanceIds,Values=$1") || return $?
    jq -er '.InstanceInformationList[0].PingStatus // "Offline"' <<<"$response"
}

# The agent may not yet have received the command when first polled.
invoke() {
    local target=$1 script=$2 attempts=${3:-660}
    local cmd result state code i
    jq -Racs --arg target "$target" \
        '{DocumentName:"AWS-RunPowerShellScript",InstanceIds:[$target],
          TimeoutSeconds:60,Parameters:{commands:[.],executionTimeout:["1200"]}}' \
        "$script" > "$tmp/request.json" || return 1
    # Leave headroom for CLI serialization within 64 KiB.
    if (( $(wc -c < "$tmp/request.json") > 60000 )); then
        fail 'SendCommand の送信上限（安全のため JSON 60000 バイト）を超えました。'
    fi
    cmd=$("${aws_cli[@]}" ssm send-command --cli-input-json "file://$tmp/request.json" |
        jq -er '.Command.CommandId') || return 1

    for ((i=0; i<attempts; i++)); do
        if result=$("${aws_cli[@]}" ssm get-command-invocation --command-id "$cmd" \
            --instance-id "$target" 2>"$tmp/error"); then
            state=$(jq -er '.Status' <<<"$result") || return 1
            case "$state" in
                Pending|InProgress|Delayed|Cancelling) ;;
                *)
                    jq -jr '.StandardOutputContent // ""' <<<"$result"
                    jq -jr '.StandardErrorContent // ""' <<<"$result" >&2
                    code=$(jq -er '.ResponseCode' <<<"$result") || return 1
                    if [[ $code =~ ^[0-9]+$ ]] && ((code <= 255)) &&
                        [[ $state == Success || $code != 0 ]]; then
                        return "$code"
                    fi
                    printf 'SSM %s (ResponseCode=%s)\n' "$state" "$code" >&2
                    return 1
                    ;;
            esac
        elif ! grep -q 'InvocationDoesNotExist' "$tmp/error"; then
            cat "$tmp/error" >&2
            return 1
        fi
        sleep 2
    done
    printf 'SSM コマンドの待機上限に達しました (%s)。\n' "$cmd" >&2
    return 1
}

boot_time() {
    printf '%s\n' '(Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime.ToUniversalTime().Ticks' > "$tmp/boot.ps1"
    invoke "$1" "$tmp/boot.ps1" 10 | tr -d '\r\n'
}

wait_online() {
    local target=$1 previous=${2:-} current ping i
    for ((i=0; i<90; i++)); do
        ping=$(ping_status "$target")
        if [[ $ping == Online ]]; then
            if [[ -z $previous ]] || { current=$(boot_time "$target") &&
                [[ $current =~ ^[0-9]+$ && $current != "$previous" ]]; }; then
                printf '%s Online\n' "$target"
                return
            fi
        fi
        sleep 10
    done
    fail 'Online または OS 再起動の待機上限に達しました。status と down で確認してください。'
}

read_deadline() {
    cat > "$tmp/deadline.ps1" <<'PS' || return 1
$ErrorActionPreference = 'Stop'
$boundary = (Get-ScheduledTask -TaskName WinPolicyLabShutdown).Triggers[0].StartBoundary
([DateTimeOffset]::Parse($boundary)).UtcDateTime.ToString('o')
PS
    invoke "$1" "$tmp/deadline.ps1" 10
}

# Accept only absolute timestamps from EC2 and PowerShell, never relative dates.
timestamp_ns() {
    [[ $1 =~ ^20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$ ]] || return 1
    date -u -d "$1" +%s%N
}

verify_deadline() {
    local id=$1 list launch start deadline end now i
    local attempts=6 max_age_ns=$((8 * 60 * 60 * 1000000000))
    list=$(instances)
    launch=$(jq -er --arg id "$id" '.[] | select(.id == $id) | .launch' <<<"$list") ||
        fail '対象 EC2 の起動時刻を取得できません。'
    start=$(timestamp_ns "$launch") || fail 'EC2 の起動時刻が不正です。'
    # SSM may come online before user data has registered the shutdown task.
    for ((i=1; i<=attempts; i++)); do
        if deadline=$(read_deadline "$id") && end=$(timestamp_ns "${deadline%$'\r'}"); then
            now=$(date -u +%s%N)
            ((now < end && start < end && end <= start + max_age_ns)) ||
                fail "終了期限が過去、または EC2 起動から 8 時間以内の範囲外です。$deadline"
            printf '%s 終了期限 %s\n' "$id" "${deadline%$'\r'}"
            return
        fi
        if ((i < attempts)); then sleep 10; fi
    done
    fail '終了期限を確認できません。'
}

status() {
    local list id ping
    list=$(instances)
    if [[ $list == '[]' ]]; then
        echo '対象インスタンスなし'
        return
    fi
    jq -r '.[] | "\(.id) \(.state) 起動時刻 \(.launch)"' <<<"$list"
    while read -r id; do
        [[ -n $id ]] || continue
        printf '%s 終了期限 ' "$id"
        ping=$(ping_status "$id")
        if [[ $ping == Online ]]; then
            read_deadline "$id"
        else
            echo '不明（SSM オフライン）'
        fi
    done < <(jq -r '.[] | select(.state=="running") | .id' <<<"$list")
}

push_files() {
    local digest batch part count=0
    (
        cd "$root"
        shopt -s nullglob
        local tools=(tools/*.ps1)
        ((${#tools[@]})) || fail 'tools/*.ps1 がありません。'
        [[ ! -L tools ]] || fail 'tools は実ディレクトリにしてください。'
        # CI runs the unit tests separately.
        find policies src tests "${tools[@]}" Invoke-WinPolicy.ps1 -path tests/Unit -prune -o -type f -print0 > "$tmp/files"
        xargs -0 -r zip -q -X "$tmp/lab.zip" < "$tmp/files"
    )
    digest=$(sha256sum "$tmp/lab.zip")
    batch=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
    # Base64 needs no JSON escaping. Leave room for the script and request metadata.
    base64 -w 56000 "$tmp/lab.zip" > "$tmp/parts"
    cat > "$tmp/paths.ps1" <<'PS'
$ErrorActionPreference = 'Stop'
$destination = 'C:\winpolicy-lab'
PS
    printf "\$parts = Join-Path \$destination '.push-%s'\n" "$batch" >> "$tmp/paths.ps1"
    {
        cat "$tmp/paths.ps1"
        cat <<'PS'
$acl = [Security.AccessControl.DirectorySecurity]::new()
$acl.SetAccessRuleProtection($true, $false)
$allowed = 'S-1-5-32-544', 'S-1-5-18'
foreach ($sid in $allowed) {
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        [Security.Principal.SecurityIdentifier]::new($sid), 'FullControl',
        'ContainerInherit, ObjectInherit', 'None', 'Allow'))
}
# CreateDirectory ignores the supplied ACL if the path already exists.
$dir = [IO.Directory]::CreateDirectory($destination, $acl)
if ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw 'Unexpected reparse point'
}
$actual = $dir.GetAccessControl()
if ($actual.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $allowed -or
    $actual.GetSecurityDescriptorSddlForm('Access') -cne $acl.GetSecurityDescriptorSddlForm('Access')) {
    throw 'Unexpected destination owner or permissions'
}
[void](New-Item -ItemType Directory -Path $parts)
PS
    } > "$tmp/push.ps1"
    invoke "$1" "$tmp/push.ps1" || return $?

    while IFS= read -r part; do
        ((++count))
        {
            cat "$tmp/paths.ps1"
            printf "[IO.File]::WriteAllText((Join-Path \$parts '%d'), '%s')\n" "$count" "$part"
        } > "$tmp/push.ps1"
        invoke "$1" "$tmp/push.ps1" </dev/null || return $?
    done < "$tmp/parts"

    {
        cat "$tmp/paths.ps1"
        printf "\$expected = '%s'\n\$count = %d\n" "${digest%% *}" "$count"
        cat <<'PS'
try {
    $encoded = foreach ($index in 1..$count) {
        [IO.File]::ReadAllText((Join-Path $parts $index))
    }
    $zip = Join-Path $parts 'lab.zip'
    [IO.File]::WriteAllBytes($zip, [Convert]::FromBase64String(($encoded -join '')))
    if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $expected) {
        throw 'ZIP SHA256 mismatch'
    }
    Expand-Archive -LiteralPath $zip -DestinationPath $destination -Force
} finally {
    Remove-Item -LiteralPath $parts -Recurse -Force
}
PS
    } > "$tmp/push.ps1"
    invoke "$1" "$tmp/push.ps1"
}

check_removed() {
    local i list volumes nics
    for ((i=0; i<12; i++)); do
        list=$(instances) || return 1
        volumes=$("${aws_cli[@]}" ec2 describe-volumes --filters "$project_filter" |
            jq -ec '[.Volumes[].VolumeId]') || return 1
        nics=$("${aws_cli[@]}" ec2 describe-network-interfaces --filters "$project_filter" |
            jq -ec '[.NetworkInterfaces[].NetworkInterfaceId]') || return 1
        if [[ $list == '[]' && $volumes == '[]' && $nics == '[]' ]]; then
            echo '対象の EC2・EBS・NIC は残っていません。'
            return 0
        fi
        sleep 5
    done
    printf '残存資源 EC2=%s EBS=%s NIC=%s\n' "$list" "$volumes" "$nics" >&2
    return 1
}

terminate_tagged() {
    local list ids
    local -a targets
    list=$(instances) || return 1
    [[ $list != '[]' ]] || return 0
    ids=$(jq -er '.[] | .id | if test("^i-[a-f0-9]{8,17}$") then . else error("Invalid instance ID") end' <<<"$list") || return 1
    mapfile -t targets <<<"$ids"
    "${aws_cli[@]}" ec2 terminate-instances --instance-ids "${targets[@]}"
}

down() {
    if session_tf apply false; then
        check_removed
    else
        echo 'Terraform の適用に失敗しました。タグで対象を探して終了します。' >&2
        terminate_tagged || echo 'タグによる検索または終了に失敗しました。' >&2
        check_removed || echo '残存資源がないことを確認できませんでした。' >&2
        echo 'Terraform の state を確認してください。' >&2
        return 1
    fi
}

host=''
domain=()
case "$action ${1:-}" in
    'up --domain')
        domain=(-var=domain=true); shift
        if [[ ${1:-} == 2 ]]; then domain+=(-var=controllers=2); shift; fi ;;
    push\ dc|push\ dc2|push\ member|run\ dc|run\ dc2|run\ member|reboot\ dc|reboot\ dc2|reboot\ member|rdp\ dc|rdp\ dc2|rdp\ member)
        host=$1; shift ;;
esac
[[ $action == run || $action == network || $# == 0 ]] || fail '余分な引数があります。'
case "$action" in
    network)
        command=plan
        if (($#)); then
            [[ $# == 1 && $1 == --apply ]] || fail '使い方: session.sh network [--apply]'
            command=apply
        fi
        # A repeat setup must never destroy a session using ops credentials.
        session_tf "$command" false -target=aws_default_security_group.locked \
            -target=aws_route_table_association.public -target=aws_vpc_security_group_egress_rule.web \
            -target=aws_launch_template.nic -target=aws_security_group.domain
        ;;
    up)
        list=$(instances)
        [[ $list == '[]' ]] || fail "既存のインスタンスがあります。$list"
        cleanup_on_exit=true
        session_tf apply true "${domain[@]}"
        ids=$(instance_ids)
        mapfile -t targets < <(jq -r '.[]' <<<"$ids")
        for id in "${targets[@]}"; do
            wait_online "$id"
            verify_deadline "$id"
        done
        cleanup_on_exit=false
        ;;
    status) status ;;
    push)
        id=$(host_id)
        push_files "$id"
        ;;
    run)
        [[ ${1:-} == -- && $# -ge 2 ]] || fail '使い方: session.sh run [dc|dc2|member] -- <PowerShell>'
        shift
        id=$(host_id)
        printf '%s' "$*" > "$tmp/run.ps1"
        invoke "$id" "$tmp/run.ps1"
        ;;
    reboot)
        id=$(host_id)
        before=$(boot_time "$id")
        [[ $before =~ ^[0-9]+$ ]] || fail 'OS の起動時刻を取得できません。'
        "${aws_cli[@]}" ec2 reboot-instances --instance-ids "$id"
        wait_online "$id" "$before"
        ;;
    rdp)
        id=$(host_id)
        params=$(jq -nc '{portNumber:["3389"],localPortNumber:["13389"]}')
        "${aws_cli[@]}" ssm start-session --target "$id" \
            --document-name AWS-StartPortForwardingSession --parameters "$params"
        ;;
    down) down ;;
    *) fail '使い方: session.sh {network [--apply]|up [--domain [2]]|status|push [host]|run [host] -- <PowerShell>|reboot [host]|rdp [host]|down}' ;;
esac
