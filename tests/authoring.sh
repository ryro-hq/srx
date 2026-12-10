#!/usr/bin/env bash
# Check, lock and plan the documented projects against a disposable catalog snapshot.
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
catalog=${1:?usage: bash tests/authoring.sh /path/to/srx-pkgs-checkout [--lsp]}
mode=${2:-}
if [[ $# -gt 2 || ( -n $mode && $mode != --lsp ) ]]; then
    echo "usage: bash tests/authoring.sh /path/to/srx-pkgs-checkout [--lsp]" >&2
    exit 2
fi
srx=${SRX:-"$repo/target/debug/srx"}
srx=$(realpath -e -- "$srx")
workspace=$(mktemp -d "${TMPDIR:-/tmp}/srx-authoring.XXXXXXXX")
trap 'rm -rf -- "$workspace"' EXIT

mkdir "$workspace/srx-pkgs"
revision=$(git -C "$catalog" rev-parse --verify HEAD)
printf 'Checking authoring examples against srx-pkgs %s\n' "$revision"
git -C "$catalog" archive "$revision" | tar -xf - -C "$workspace/srx-pkgs"
for project in local hello-shell nginx-service; do
    cp -R -- "$repo/examples/authoring/$project" "$workspace/$project"
done
cd "$workspace"

"$srx" project lock srx-pkgs
shopt -s globstar
for project in local hello-shell nginx-service; do
    for source in "$project"/**/*.srx; do
        "$srx" fmt --check "$source"
    done
    "$srx" project check "$project"
    "$srx" project lock "$project"
done

"$srx" project plan local --output os > local.plan
grep -F 'planned file "settings.yaml"' local.plan
grep -F 'port: 8080' local.plan >/dev/null
"$srx" build './local#greeting' --dry-run > greeting.plan
grep -Fx 'would build greeting' greeting.plan

"$srx" project plan hello-shell --output dev > hello.plan
grep -F 'hello-2.12.1-default-linux-x86_64-musl-' hello.plan >/dev/null
grep -F 'output "out" commands ["hello"]' hello.plan

"$srx" project plan nginx-service --output os > nginx.plan
grep -F 'nginx-1.30.6-minimal-linux-x86_64-musl-' nginx.plan >/dev/null
grep -F 'validator "check-config"' nginx.plan
grep -F 'listen 18080;' nginx.plan >/dev/null

mkdir alternate
sed 's/system = "linux-x86_64";/system = "linux-aarch64";/' nginx-service/main.srx > alternate/main.srx
"$srx" project lock alternate
"$srx" project plan alternate --output os > alternate.plan
grep -Fx 'packages 0 edges 0' alternate.plan

reject_edit() {
    local name=$1 substitution=$2
    shift 2
    mkdir "$name"
    sed "$substitution" nginx-service/main.srx > "$name/main.srx"
    if "$srx" project check "$name" > "$name.log" 2>&1; then
        echo "Unexpected success for $name" >&2
        return 1
    fi
    grep -F "$name/main.srx:" "$name.log" >/dev/null || { cat "$name.log" >&2; return 1; }
    for expected in "$@"; do
        grep -F -- "$expected" "$name.log" >/dev/null || { cat "$name.log" >&2; return 1; }
    done
}

reject_edit field 's/proxyPass =/proxyPas =/' "unknown field \`proxyPas\`" "\`proxyPass\`" 'Check the spelling'
reject_edit version 's/version = "1.30.6"/version = "not-a-release"/' 'requested "not-a-release"' 'Use one of the listed alternatives'
reject_edit port 's/listen = 18080/listen = 65536/' "refinement on \`ListenPort\`" 'Use a value in the range 1 ..= 65535.'

mkdir invalid-config
cp -R local/assets local/config local/recipes local/main.srx invalid-config/
printf 'port = 65536\n' >> invalid-config/assets/settings.toml
if "$srx" project check invalid-config > invalid-config.log 2>&1; then
    echo 'Unexpected success for invalid-config' >&2
    exit 1
fi
grep -F 'assets/settings.toml:2:1: $.port:' invalid-config.log >/dev/null || { cat invalid-config.log >&2; exit 1; }
grep -F 'Use a value in the range 1 ..= 65535.' invalid-config.log >/dev/null || { cat invalid-config.log >&2; exit 1; }

if [[ $mode == --lsp ]]; then
    cd "$repo"
    SRX_AUTHORING_PROJECT="$workspace/nginx-service" SRX_AUTHORING_BINARY="$srx" \
        cargo test --locked -p syrox --no-default-features --test lsp -- --ignored catalog_authoring
fi
