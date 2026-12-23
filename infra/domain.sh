#!/usr/bin/env bash
# Build a domain on the two servers that "session.sh up --domain" has started.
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

[[ $# == 0 ]] || fail '使い方: domain.sh'
echo 'ドメインコントローラーを作ります。'
remote dc New-LabForest.ps1
bash "$infra/session.sh" reboot dc

echo 'メンバーサーバーを参加させます。'
# shellcheck disable=SC2016
computer=$(bash "$infra/session.sh" run member -- '$env:COMPUTERNAME' | tr -d '\r\n')
[[ $computer =~ ^[A-Za-z0-9-]{1,15}$ ]] || fail 'メンバーサーバーの名前を取得できません。'
# The reply holds the secret of the computer account, so do not print it.
reply=$(remote dc New-LabMember.ps1 "-Computer '$computer'")
address=$(jq -er '.address | select(test("^10\\.0\\.0\\.[0-9]{1,3}$"))' <<<"$reply") || fail 'DNS サーバーの番地が不正です。'
blob=$(jq -er '.blob | select(test("^[A-Za-z0-9+/]+=*$"))' <<<"$reply") || fail '参加用の情報が不正です。'
remote member Join-LabDomain.ps1 "-DnsServer '$address' -Blob '$blob'"
bash "$infra/session.sh" reboot member

# shellcheck disable=SC2016
bash "$infra/session.sh" run member -- 'if (!(Test-ComputerSecureChannel)) { throw "The server has no trust with the domain." }
"$env:COMPUTERNAME is a member of $((Get-CimInstance Win32_ComputerSystem).Domain)"'
