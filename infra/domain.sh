#!/usr/bin/env bash
# Build a domain on the servers that "session.sh up --domain [2]" has started.
set -euo pipefail
infra=$(cd -- "$(dirname -- "$0")" && pwd)

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

# Run a script file on one host. The arguments are PowerShell source, so check them first.
remote() {
    local host=$1 file=$2
    shift 2
    bash "$infra/session.sh" run "$host" -- "& {
$(cat -- "$infra/domain/$file")
} $*"
}

# Print the domain role of a host. From 4 on it is a domain controller.
role() {
    local role
    # shellcheck disable=SC2016
    role=$(bash "$infra/session.sh" run "$1" -- '(Get-CimInstance Win32_ComputerSystem).DomainRole' | tr -d '\r\n')
    [[ $role =~ ^[0-5]$ ]] || fail "$1 の状態を取得できません。"
    echo "$role"
}

# Print True if a host is promoted already, and only waits for its restart.
promoted() {
    local answer
    answer=$(bash "$infra/session.sh" run "$1" -- 'Test-Path C:\lab-promoted' | tr -d '\r\n')
    [[ $answer == True || $answer == False ]] || fail "$1 の状態を取得できません。"
    echo "$answer"
}

# Restart a promoted host as a domain controller.
start_controller() {
    remote "$1" Register-LabAgentTask.ps1
    # After the restart it asks itself for names. The security groups block the root servers, so without a
    # forwarder it could not find Systems Manager and would stay out of reach.
    # shellcheck disable=SC2016
    bash "$infra/session.sh" run "$1" -- '$ErrorActionPreference = "Stop"; Set-DnsServerForwarder -IPAddress 169.254.169.253'
    bash "$infra/session.sh" reboot "$1"
}

# Read one value from the JSON line of a reply that also holds a secret, so never print the reply.
value() {
    jq -er --arg name "$2" --arg pattern "$3" '.[$name] | select(test($pattern))' <<<"$(grep '^{' <<<"$1" | tail -n 1)"
}

# Join a host to the domain, and keep the address of the first domain controller.
join() {
    local host=$1 computer reply blob
    # shellcheck disable=SC2016
    computer=$(bash "$infra/session.sh" run "$host" -- '$env:COMPUTERNAME' | tr -d '\r\n')
    [[ $computer =~ ^[A-Za-z0-9-]{1,15}$ ]] || fail "$host の名前を取得できません。"
    # The reply holds the secret of the computer account.
    reply=$(remote dc New-LabMember.ps1 "-Computer '$computer'")
    address=$(value "$reply" address "$private") || fail 'DNS サーバーの番地が不正です。'
    blob=$(value "$reply" blob '^[A-Za-z0-9+/]+=*$') || fail '参加用の情報が不正です。'
    remote "$host" Join-LabDomain.ps1 "-DnsServer '$address' -Blob '$blob'"
    bash "$infra/session.sh" reboot "$host"
}

[[ $# == 0 || ( $# == 1 && $1 == 2 ) ]] || fail '使い方: domain.sh [2]'
private='^10\.0\.0\.[0-9]{1,3}$'
address=''
# Learn at once, and not after ten minutes, that the session has no second domain controller.
[[ ${1:-} != 2 ]] || role dc2 > /dev/null
# Each step checks what is already done, so that a failed run can continue.
current=$(role dc)
if ((current < 4)); then
    state=$(promoted dc)
    if [[ $state == False ]]; then
        echo 'ドメインコントローラーを作ります。'
        remote dc New-LabForest.ps1
    fi
    start_controller dc
fi

echo 'メンバーサーバーを参加させます。'
join member

# shellcheck disable=SC2016
bash "$infra/session.sh" run member -- 'for ($i = 0; !(Test-ComputerSecureChannel); $i++) {
    if ($i -ge 12) { throw "The server has no trust with the domain." }
    Start-Sleep -Seconds 10
}
"$env:COMPUTERNAME is a member of $((Get-CimInstance Win32_ComputerSystem).Domain)"'
[[ ${1:-} == 2 ]] || exit 0

# The temporary administrator must not outlive this script, wherever it ends.
trap 'remote dc New-LabPromoter.ps1 -Remove || echo "昇格用のアカウントが残っています。domain.sh 2 をもう一度実行してください。" >&2' EXIT
current=$(role dc2)
if ((current < 4)); then
    state=$(promoted dc2)
    if [[ $state == False ]]; then
        echo '2 台目のドメインコントローラーを作ります。'
        join dc2
        # The reply holds the password of a temporary administrator.
        reply=$(remote dc New-LabPromoter.ps1)
        account=$(value "$reply" account '^[a-z]+$') || fail '昇格用のアカウントが不正です。'
        secret=$(value "$reply" secret '^[A-Za-z0-9+/=]{8,}$') || fail '昇格用の情報が不正です。'
        remote dc2 Add-LabController.ps1 "-Account '$account' -Secret '$secret'"
    fi
    start_controller dc2
fi
remote dc New-LabPromoter.ps1 -Remove
trap - EXIT
second=$(remote dc2 Wait-LabController.ps1 | tr -d '\r\n')
[[ $second =~ $private ]] || fail '2 台目の番地が不正です。'
# Each domain controller asks the other one first, so that it finds the domain while its own service starts.
remote dc Set-LabDns.ps1 "-Servers '$second','127.0.0.1'"
remote dc2 Set-LabDns.ps1 "-Servers '$address','127.0.0.1'"
remote member Set-LabDns.ps1 "-Servers '$address','$second'"
remote dc Wait-LabReplication.ps1
# The files of the group policies travel apart from the directory.
stamp=$(date -u +%s)
remote dc Sync-LabSysvol.ps1 "-Stamp '$stamp'"
remote dc2 Sync-LabSysvol.ps1 "-Stamp '$stamp' -Wait"
remote dc Sync-LabSysvol.ps1 "-Stamp '$stamp' -Wait"
