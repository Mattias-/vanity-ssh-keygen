#!/bin/bash
set -euo pipefail

tmp_dir=""
cleanup() {
    if [[ -n "$tmp_dir" ]]; then
        rm -rf -- "$tmp_dir"
    fi
}
trap cleanup EXIT

test_pubkey() {
    local filename="$1"
    local find_me="$2"
    # Only look in the second word of file
    cut -d' ' -f 2 -- "$filename" | grep -i -F -- "$find_me" >/dev/null
}

main() {
    if [[ $# -ne 1 || -z "$1" ]]; then
        echo "Usage: $0 <substring>" >&2
        exit 1
    fi

    local find_me="$1"
    if [[ "$find_me" == "." || "$find_me" == ".." || "$find_me" == */* ]]; then
        echo "Error: invalid pattern/output filename: $find_me" >&2
        exit 1
    fi

    tmp_dir=$(mktemp -d)
    local keyfile="${tmp_dir}/key"
    while true; do
        rm -f -- "$keyfile" "${keyfile}.pub"
        ssh-keygen -q -f "$keyfile" -N '' -C '' -t ed25519 >/dev/null
        if test_pubkey "${keyfile}.pub" "$find_me"; then
            break
        fi
    done

    mv -- "$keyfile" "./${find_me}"
    mv -- "${keyfile}.pub" "./${find_me}.pub"

    echo "Found pubkey:"
    cat -- "./${find_me}.pub"
}

main "$@"
