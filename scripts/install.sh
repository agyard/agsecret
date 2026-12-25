#!/bin/sh
set -eu

REPO="${AGSECRET_REPO:-agyard/agsecret}"
VERSION="${AGSECRET_VERSION:-latest}"
DEFAULT_INSTALL_DIR="${HOME}/.local/bin"
INSTALL_DIR="${AGSECRET_INSTALL_DIR:-$DEFAULT_INSTALL_DIR}"
case "$INSTALL_DIR" in
    "~")   INSTALL_DIR="$HOME" ;;
    "~/"*) INSTALL_DIR="${HOME}/${INSTALL_DIR#~/}" ;;
esac
NO_MODIFY_PATH="${AGSECRET_NO_MODIFY_PATH:-}"

say() {
    printf '%s\n' "$*"
}

err() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

is_truthy() {
    case "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" in
        1|true|yes) return 0 ;;
        *) return 1 ;;
    esac
}

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || err "required command not found: $1"
}

detect_downloader() {
    if command -v curl >/dev/null 2>&1; then
        DOWNLOADER="curl"
    elif command -v wget >/dev/null 2>&1; then
        DOWNLOADER="wget"
    else
        err "either curl or wget is required"
    fi
}

download_file() {
    url="$1"
    dest="$2"
    if [ "$DOWNLOADER" = "curl" ]; then
        curl -fsSL --retry 3 -o "$dest" "$url"
    else
        wget -qO "$dest" "$url"
    fi
}

resolve_latest_tag() {
    latest_url="https://github.com/${REPO}/releases/latest"
    if [ "$DOWNLOADER" = "curl" ]; then
        final_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$latest_url")" || err "failed to resolve latest release from ${latest_url}"
    else
        final_url="$(wget --max-redirect=0 -S "$latest_url" 2>&1 | sed -n 's/^[[:space:]]*[Ll]ocation:[[:space:]]*//p' | tr -d '\r' | head -n 1)"
        if [ -z "$final_url" ]; then
            err "failed to resolve latest release from ${latest_url}"
        fi
    fi

    tag="${final_url##*/tag/}"
    if [ -z "$tag" ] || [ "$tag" = "$final_url" ] || [ "$tag" = "latest" ]; then
        err "could not determine latest release tag from ${final_url}"
    fi
    printf '%s' "$tag"
}

detect_platform() {
    raw_os="$(uname -s)"
    case "$raw_os" in
        Linux)  OS="linux" ;;
        Darwin) OS="darwin" ;;
        *)      err "unsupported operating system: ${raw_os}" ;;
    esac

    raw_arch="$(uname -m)"
    case "$raw_arch" in
        x86_64|amd64)  ARCH="amd64" ;;
        arm64|aarch64) ARCH="arm64" ;;
        *)             err "unsupported architecture: ${raw_arch}" ;;
    esac

    # Prefer native arm64 on Apple Silicon running under Rosetta 2.
    if [ "$OS" = "darwin" ] && [ "$ARCH" = "amd64" ]; then
        if [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || printf '0')" = "1" ]; then
            ARCH="arm64"
        fi
    fi
}

compute_sha256() {
    file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$file" | awk '{print $1}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$file" | awk '{print $NF}'
    else
        err "no sha256 tool found (need sha256sum, shasum, or openssl)"
    fi
}

verify_checksum() {
    archive_file="$1"
    archive_name="$2"
    checksums_file="$3"

    expected="$(awk -v name="$archive_name" '$2 == name { print $1; exit }' "$checksums_file" | tr '[:upper:]' '[:lower:]')"
    if [ -z "$expected" ]; then
        err "checksum entry not found for ${archive_name}"
    fi

    actual="$(compute_sha256 "$archive_file" | tr '[:upper:]' '[:lower:]')"
    if [ "$actual" != "$expected" ]; then
        err "checksum mismatch for ${archive_name}: expected ${expected}, got ${actual}"
    fi
}

path_contains() {
    dir="${1%/}"
    case ":${PATH:-}:" in
        *":${dir}:"*|*":${dir}/:"*) return 0 ;;
        *) return 1 ;;
    esac
}

rc_has_dir() {
    rc_file="$1"
    [ -f "$rc_file" ] || return 1
    if [ "$INSTALL_DIR" = "$DEFAULT_INSTALL_DIR" ]; then
        grep -Eq '(^|[:"'\''[:space:]])(\$HOME|\$\{HOME\}|~)/\.local/bin([:"'\''[:space:]/]|$)' "$rc_file" 2>/dev/null && return 0
    fi
    grep -Fq "$INSTALL_DIR" "$rc_file" 2>/dev/null && return 0
    return 1
}

format_display_path() {
    p="$1"
    case "$p" in
        "${HOME}"/*) printf '~/%s' "${p#"${HOME}/"}" ;;
        *)           printf '%s' "$p" ;;
    esac
}

shell_export_line() {
    sh_name="$1"
    if [ "$INSTALL_DIR" = "$DEFAULT_INSTALL_DIR" ]; then
        dir_expr='$HOME/.local/bin'
    else
        dir_expr="$INSTALL_DIR"
    fi
    if [ "$sh_name" = "fish" ]; then
        printf 'fish_add_path "%s"' "$dir_expr"
    else
        printf 'export PATH="%s:$PATH"' "$dir_expr"
    fi
}

append_to_rc() {
    sh_name="$1"
    rc_file="$2"

    if rc_has_dir "$rc_file"; then
        say "Already configured: $(format_display_path "$rc_file")"
        return 0
    fi

    rc_dir="$(dirname "$rc_file")"
    mkdir -p "$rc_dir"

    if [ -s "$rc_file" ]; then
        last_char="$(tail -c 1 "$rc_file" 2>/dev/null || printf '')"
        if [ -n "$last_char" ]; then
            printf '\n' >> "$rc_file"
        fi
        printf '\n' >> "$rc_file"
    fi

    line="$(shell_export_line "$sh_name")"
    {
        printf '# agsecret\n'
        printf '%s\n' "$line"
    } >> "$rc_file"
    say "Updated: $(format_display_path "$rc_file")"
}

# Build candidate list as newline-separated "name|rc_path|tags" records.
detect_shell_candidates() {
    current_sh="$(basename "${SHELL:-}")"
    zsh_rc="${ZDOTDIR:-$HOME}/.zshrc"
    if [ "$OS" = "darwin" ]; then
        if [ -f "${HOME}/.bash_profile" ] || [ ! -f "${HOME}/.bashrc" ]; then
            bash_rc="${HOME}/.bash_profile"
        else
            bash_rc="${HOME}/.bashrc"
        fi
    else
        bash_rc="${HOME}/.bashrc"
    fi
    fish_rc="${XDG_CONFIG_HOME:-$HOME/.config}/fish/config.fish"
    sh_rc="${HOME}/.profile"

    candidates=""
    add_candidate() {
        c_name="$1"
        c_rc="$2"
        case "$candidates" in
            *"${c_name}|"*) return 0 ;;
        esac
        tags=""
        if [ "$current_sh" = "$c_name" ]; then
            tags="[current]"
        fi
        if rc_has_dir "$c_rc"; then
            if [ -n "$tags" ]; then
                tags="${tags} [already configured]"
            else
                tags="[already configured]"
            fi
        fi
        if [ -n "$candidates" ]; then
            candidates="${candidates}
${c_name}|${c_rc}|${tags}"
        else
            candidates="${c_name}|${c_rc}|${tags}"
        fi
    }

    case "$current_sh" in
        zsh)         add_candidate "zsh" "$zsh_rc" ;;
        bash)        add_candidate "bash" "$bash_rc" ;;
        fish)        add_candidate "fish" "$fish_rc" ;;
        sh|dash|ash) add_candidate "sh" "$sh_rc" ;;
    esac

    if command -v zsh >/dev/null 2>&1 || [ -f "$zsh_rc" ]; then
        add_candidate "zsh" "$zsh_rc"
    fi
    if command -v bash >/dev/null 2>&1 || [ -f "$bash_rc" ]; then
        add_candidate "bash" "$bash_rc"
    fi
    if command -v fish >/dev/null 2>&1 || [ -f "$fish_rc" ]; then
        add_candidate "fish" "$fish_rc"
    fi
    if [ -z "$candidates" ]; then
        add_candidate "sh" "$sh_rc"
    fi

    printf '%s' "$candidates"
}

print_manual_path_hint() {
    disp="$(format_display_path "$INSTALL_DIR")"
    say ""
    say "${disp} is not in your PATH. Add it to your shell profile:"
    say "  export PATH=\"${INSTALL_DIR}:\$PATH\""
}

configure_path() {
    if path_contains "$INSTALL_DIR"; then
        return 0
    fi

    if is_truthy "$NO_MODIFY_PATH"; then
        print_manual_path_hint
        return 0
    fi

    if ! ( : </dev/tty ) 2>/dev/null; then
        print_manual_path_hint
        return 0
    fi

    candidates="$(detect_shell_candidates)"
    if [ -z "$candidates" ]; then
        print_manual_path_hint
        return 0
    fi

    has_unconfigured=0
    old_ifs="$IFS"
    IFS='
'
    for entry in $candidates; do
        case "$entry" in
            *"[already configured]"*) ;;
            *) has_unconfigured=1 ;;
        esac
    done
    IFS="$old_ifs"

    disp="$(format_display_path "$INSTALL_DIR")"
    if [ "$has_unconfigured" -eq 0 ]; then
        say ""
        say "${disp} is configured in your shell profile, but not in the current PATH."
        say "Restart your shell to use agsecret."
        return 0
    fi

    say ""
    say "${disp} is not in your PATH."
    say "Select shell profiles to update:"
    idx=0
    IFS='
'
    for entry in $candidates; do
        idx=$((idx + 1))
        c_name="$(printf '%s' "$entry" | cut -d'|' -f1)"
        c_rc="$(printf '%s' "$entry" | cut -d'|' -f2)"
        c_tags="$(printf '%s' "$entry" | cut -d'|' -f3)"
        c_rc_disp="$(format_display_path "$c_rc")"
        if [ -n "$c_tags" ]; then
            printf '  %d) %-4s (%s) %s\n' "$idx" "$c_name" "$c_rc_disp" "$c_tags"
        else
            printf '  %d) %-4s (%s)\n' "$idx" "$c_name" "$c_rc_disp"
        fi
    done
    IFS="$old_ifs"

    printf 'Enter numbers (e.g. "1 2"), "a" for all, or Enter to skip: '
    if ! IFS= read -r choice </dev/tty; then
        say ""
        print_manual_path_hint
        return 0
    fi

    choice_clean="$(printf '%s' "$choice" | tr ',' ' ' | tr '[:upper:]' '[:lower:]')"
    trimmed=""
    for tok in $choice_clean; do
        if [ -n "$trimmed" ]; then
            trimmed="${trimmed} ${tok}"
        else
            trimmed="$tok"
        fi
    done

    if [ -z "$trimmed" ]; then
        print_manual_path_hint
        return 0
    fi

    select_all=0
    if [ "$trimmed" = "a" ] || [ "$trimmed" = "all" ]; then
        select_all=1
    fi

    updated_any=0
    first_rc=""
    idx=0
    IFS='
'
    for entry in $candidates; do
        idx=$((idx + 1))
        c_name="$(printf '%s' "$entry" | cut -d'|' -f1)"
        c_rc="$(printf '%s' "$entry" | cut -d'|' -f2)"

        selected=0
        if [ "$select_all" -eq 1 ]; then
            selected=1
        else
            case " ${trimmed} " in
                *" ${idx} "*) selected=1 ;;
            esac
        fi

        if [ "$selected" -eq 1 ]; then
            append_to_rc "$c_name" "$c_rc"
            updated_any=1
            if [ -z "$first_rc" ]; then
                first_rc="$c_rc"
            fi
        fi
    done
    IFS="$old_ifs"

    if [ "$updated_any" -eq 1 ]; then
        say "Restart your shell (or run: source $(format_display_path "$first_rc")) to use agsecret."
    else
        say "No valid selection; skipped PATH update."
        print_manual_path_hint
    fi
}

main() {
    need_cmd uname
    need_cmd tar
    need_cmd mktemp
    detect_downloader
    detect_platform

    if [ "$VERSION" = "latest" ]; then
        TAG="$(resolve_latest_tag)"
    else
        case "$VERSION" in
            v*) TAG="$VERSION" ;;
            *)  TAG="v${VERSION}" ;;
        esac
    fi
    VER="${TAG#v}"

    archive="agsecret_${VER}_${OS}_${ARCH}.tar.gz"
    base_url="https://github.com/${REPO}/releases/download/${TAG}"

    tmp_dir="$(mktemp -d)"
    trap 'rm -rf "$tmp_dir"' EXIT INT TERM

    say "Downloading agsecret ${TAG} (${OS}/${ARCH})..."
    download_file "${base_url}/${archive}" "${tmp_dir}/${archive}"
    download_file "${base_url}/checksums.txt" "${tmp_dir}/checksums.txt"

    verify_checksum "${tmp_dir}/${archive}" "$archive" "${tmp_dir}/checksums.txt"

    tar -xzf "${tmp_dir}/${archive}" -C "$tmp_dir" agsecret
    [ -f "${tmp_dir}/agsecret" ] || err "archive did not contain agsecret binary"

    mkdir -p "$INSTALL_DIR"
    tmp_bin="${INSTALL_DIR}/.agsecret.tmp.$$"
    cp "${tmp_dir}/agsecret" "$tmp_bin"
    chmod 755 "$tmp_bin"
    mv -f "$tmp_bin" "${INSTALL_DIR}/agsecret"

    installed_ver="$("${INSTALL_DIR}/agsecret" --version 2>/dev/null || printf 'agsecret %s' "$TAG")"
    say "Installed ${installed_ver} to $(format_display_path "${INSTALL_DIR}/agsecret")"

    configure_path
}

main "$@"
