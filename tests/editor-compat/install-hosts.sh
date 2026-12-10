#!/usr/bin/env bash
# Download the Linux x86-64 editor hosts in the compatibility matrix.
set -euo pipefail

output=${1:?usage: bash tests/editor-compat/install-hosts.sh OUTPUT_DIRECTORY}
mkdir -- "$output"
cd "$output"

fetch() {
    local name=$1 url=$2 sha256=$3
    curl --proto '=https' --proto-redir '=https' --fail --silent --show-error \
        --location --retry 3 --max-time 120 --output "$name" "$url"
    printf '%s  %s\n' "$sha256" "$name" | sha256sum --strict --check
}

fetch neovim.tgz \
    https://github.com/neovim/neovim/releases/download/v0.11.5/nvim-linux-x86_64.tar.gz \
    b2f91117be5b5ea39edd7297156dc2a4a8df4add6c95a90809a8df19e7ab6f52
# Microsoft publishes this SHA-256 in update.code.visualstudio.com/api/versions.
fetch vscode.tgz \
    https://vscode.download.prss.microsoft.com/dbazure/download/stable/5437499feb04f7a586f677b155b039bc2b3669eb/code-stable-x64-1718750038.tar.gz \
    bc15c4bf497c569af0726c218328c6ffe85a2189f544897be52157a7a27e0c34
fetch opencode.tgz \
    https://registry.npmjs.org/@opencode/cli-linux-x64/-/cli-linux-x64-2.0.12.tgz \
    2a79beb2e24382cb2bdbb709237dbc22f498cf52a106d029a6a3a3243760c78b

tar -xf neovim.tgz
tar -xf vscode.tgz
mkdir opencode
tar -xf opencode.tgz -C opencode --strip-components=2 package/bin/opencode
