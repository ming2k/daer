#!/usr/bin/env bash
# Install daer under /usr and back up previously installed files.
#
#   scripts/install.sh             (build from source)
#   scripts/install.sh --release   (download the latest release)
#   scripts/install.sh --rollback [BACKUP]
#   scripts/install.sh --list-backups
#
# Run installs as your normal user. The builds run as you; `sudo` is used only
# for backing up existing files, installing into /usr, and reloading systemd.
set -euo pipefail

install_root="${DAER_INSTALL_ROOT:-}"
install_root="${install_root%/}"
backup_root="${DAER_BACKUP_DIR:-/var/lib/daer/backups}"
backup_root="${backup_root%/}"
backup_keep="${DAER_BACKUP_KEEP:-5}"
no_sudo="${DAER_NO_SUDO:-0}"

active_stage=""
download_dir=""
active_tmp_backup=""
active_tmp_latest=""
created_backup=""

usage() {
    cat <<EOF
Usage:
  scripts/install.sh                     Build, back up existing files, and install to /usr
  scripts/install.sh --release           Install the latest GitHub release
  scripts/install.sh --rollback [BACKUP] Restore files from a backup (default: latest)
  scripts/install.sh --list-backups      List available backups under ${backup_root}
  scripts/install.sh -h, --help          Show this help message

Environment:
  DAER_BACKUP_DIR   Backup root directory (default: /var/lib/daer/backups)
  DAER_BACKUP_KEEP  Number of timestamped backups to retain (default: 5)
EOF
}

validate_env() {
    if [[ -z "$backup_root" || "$backup_root" == "/" ]]; then
        echo "error: DAER_BACKUP_DIR must be a non-root directory path" >&2
        exit 2
    fi
    if ! [[ "$backup_keep" =~ ^[1-9][0-9]*$ ]]; then
        echo "error: DAER_BACKUP_KEEP must be a positive integer (got: '$backup_keep')" >&2
        exit 2
    fi
}

run_root() {
    if [[ "$no_sudo" == "1" || "${EUID:-$(id -u)}" -eq 0 ]]; then
        "$@"
    else
        sudo "$@"
    fi
}

prime_sudo() {
    if [[ "$no_sudo" != "1" && "${EUID:-$(id -u)}" -ne 0 ]]; then
        sudo -v
    fi
}

cleanup_on_exit() {
    if [[ -n "$active_stage" && -d "$active_stage" ]]; then
        rm -rf "$active_stage"
    fi
    if [[ -n "$download_dir" ]]; then
        rm -rf "$download_dir"
    fi
    if [[ -n "$active_tmp_backup" ]]; then
        run_root rm -rf "$active_tmp_backup" 2>/dev/null || true
    fi
    if [[ -n "$active_tmp_latest" ]]; then
        run_root rm -f "$active_tmp_latest" 2>/dev/null || true
    fi
}

stage_release() {
    local arch release_page tag archive base
    if [[ "$(uname -s)" != Linux ]]; then
        echo "error: daer requires Linux" >&2
        return 1
    fi
    arch="$(uname -m)"
    case "$arch" in
        x86_64|aarch64) ;;
        *)
            echo "error: no prebuilt release for $arch" >&2
            return 1
            ;;
    esac

    local releases="https://github.com/ming2k/daer/releases"
    local -a fetch=(curl -fsSL --proto '=https' --connect-timeout 15 --max-time 300)
    release_page="$("${fetch[@]}" -o /dev/null -w '%{url_effective}' "$releases/latest")"
    tag="${release_page#"$releases/tag/"}"
    if [[ ! "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        echo "error: could not resolve the latest stable daer release" >&2
        return 1
    fi

    archive="daer-${tag#v}-$arch-linux-gnu.tar.gz"
    base="$releases/download/$tag"
    download_dir="$(mktemp -d)"
    echo "==> downloading daer $tag ($arch)"
    "${fetch[@]}" -o "$download_dir/$archive" "$base/$archive"
    "${fetch[@]}" -o "$download_dir/SHA256SUMS" "$base/SHA256SUMS"
    (
        cd "$download_dir"
        if ! awk -v archive="$archive" '$2 == archive { print; matches++ } END { exit matches != 1 }' \
            SHA256SUMS > archive.sha256; then
            echo "error: expected one SHA256SUMS entry for $archive" >&2
            exit 1
        fi
        sha256sum --check --strict archive.sha256
        umask 022
        tar --no-same-owner --no-same-permissions -xzf "$archive" -C "$active_stage"
    )
    "$active_stage/usr/bin/daer" version
}

install_release_config() {
    local config="${install_root}/etc/daer/config.toml"
    run_root mkdir -p "${install_root}/var/lib/daer/rules"
    if ! run_root test -e "$config" && ! run_root test -L "$config"; then
        # stage_release extracts with umask 022 and --no-same-permissions, so apply the
        # non-world-readable 0640 mode explicitly instead of inheriting 0644.
        run_root install -Dm0640 "$download_dir/config.toml" "$config"
    fi
}

post_install_hardening() {
    # Remove pre-TCX legacy helper/object so an upgraded host cannot invoke stale artifacts
    # (mirrors packaging/daer.plan.toml and docs/how-to/deployment.md).
    run_root rm -f \
        "${install_root}/usr/bin/daer-cleanup" \
        "${install_root}/usr/lib/daer/datapath.o"
    # Tighten existing runtime/secret directories from older builds; never touch
    # operator-managed rule sets under /var/lib/daer/rules.
    local dir
    for dir in \
        "${install_root}/run/daer" \
        "${install_root}/var/lib/daer/incidents" \
        "${install_root}/etc/daer/persist.d"; do
        if run_root test -d "$dir"; then
            run_root chmod -R go-rwx "$dir"
        fi
    done
}

reload_systemd() {
    if [[ -z "$install_root" ]]; then
        run_root systemctl daemon-reload
    fi
}

list_backups() {
    validate_env
    prime_sudo

    if ! run_root test -d "$backup_root"; then
        echo "no backups found under $backup_root"
        return 0
    fi

    local latest=""
    if run_root test -L "$backup_root/latest"; then
        latest="$(run_root readlink -f "$backup_root/latest" 2>/dev/null || true)"
    fi

    local found=0 entry name tag version
    while IFS= read -r entry; do
        [[ -n "$entry" ]] || continue
        found=1
        name="${entry##*/}"
        tag=""
        if [[ -n "$latest" && "$entry" == "$latest" ]]; then
            tag=" (latest)"
        fi
        version=""
        if run_root test -f "$entry/meta"; then
            # shellcheck disable=SC2016
            version="$(run_root awk -F= '$1=="daer_version"{print substr($0, index($0,$2))}' "$entry/meta" 2>/dev/null || true)"
        fi
        if [[ -n "$version" ]]; then
            echo "${name}${tag}  ${version}"
        else
            echo "${name}${tag}"
        fi
    done < <(run_root find "$backup_root" -mindepth 1 -maxdepth 1 -type d -name '????????T??????*Z*' | sort -Vr)

    if [[ "$found" -eq 0 ]]; then
        echo "no backups found under $backup_root"
    fi
}

prune_backups() {
    local latest_target=""
    if run_root test -L "$backup_root/latest"; then
        latest_target="$(run_root readlink -f "$backup_root/latest" 2>/dev/null || true)"
    fi

    local other_limit="$backup_keep"
    if [[ -n "$latest_target" ]] && run_root test -d "$latest_target"; then
        other_limit=$((backup_keep - 1))
    fi

    local kept_others=0 old
    while IFS= read -r old; do
        [[ -n "$old" ]] || continue
        if [[ -n "$latest_target" && "$old" == "$latest_target" ]]; then
            continue
        fi
        kept_others=$((kept_others + 1))
        if (( kept_others > other_limit )); then
            run_root rm -rf "$old"
        fi
    done < <(run_root find "$backup_root" -mindepth 1 -maxdepth 1 -type d -name '????????T??????*Z*' | sort -Vr)
}

backup_existing() {
    local stage="$1"
    local -a existing=()
    local src rel

    while IFS= read -r -d '' src; do
        rel="${src#"$stage/"}"
        [[ "$rel" == usr/* ]] || continue
        if run_root test -f "${install_root}/${rel}"; then
            existing+=("$rel")
        fi
    done < <(find "$stage" -type f -print0 | sort -z)

    if [[ "${#existing[@]}" -eq 0 ]]; then
        echo "==> no existing installation found under ${install_root}/usr; skipping backup"
        created_backup=""
        return 0
    fi

    local stamp backup_dir tmp_backup_dir tmp_latest mode suffix
    stamp="$(date -u +%Y%m%dT%H%M%S.%6NZ)"

    run_root install -d -m 0755 "$backup_root"

    tmp_backup_dir="$backup_root/.tmp.${stamp}.$$"
    active_tmp_backup="$tmp_backup_dir"
    run_root install -d -m 0755 "$tmp_backup_dir/files"

    for rel in "${existing[@]}"; do
        mode="$(run_root stat -c '%a' "${install_root}/${rel}")"
        run_root install -Dm"$mode" "${install_root}/${rel}" "$tmp_backup_dir/files/$rel"
    done

    # Record SHA-256 checksums for every backed-up file so rollback can verify integrity
    # before touching the live system.
    # shellcheck disable=SC2016
    run_root bash -c '
        set -euo pipefail
        manifest="$1"
        files_dir="$2"
        shift 2
        cd "$files_dir"
        sha256sum -- "$@" > "$manifest"
        chmod 0644 "$manifest"
    ' _ "$tmp_backup_dir/manifest.sha256" "$tmp_backup_dir/files" "${existing[@]}"

    # Capture version metadata without ever executing the binary as root.
    local daer_ver=""
    if [[ -x "${install_root}/usr/bin/daer" ]]; then
        daer_ver="$("${install_root}/usr/bin/daer" --version 2>/dev/null | head -n 1 || true)"
    fi
    local meta_tmp
    meta_tmp="$(mktemp)"
    {
        printf 'created_at=%s\n' "$stamp"
        printf 'file_count=%s\n' "${#existing[@]}"
        if [[ -n "$daer_ver" ]]; then
            printf 'daer_version=%s\n' "$daer_ver"
        fi
    } > "$meta_tmp"
    run_root install -m 0644 "$meta_tmp" "$tmp_backup_dir/meta"
    rm -f "$meta_tmp"

    backup_dir="$backup_root/$stamp"
    suffix=1
    while run_root test -e "$backup_dir"; do
        backup_dir="$backup_root/${stamp}-${suffix}"
        suffix=$((suffix + 1))
    done

    echo "==> backing up existing installation to $backup_dir"
    run_root mv -T "$tmp_backup_dir" "$backup_dir"
    active_tmp_backup=""

    tmp_latest="$backup_root/.latest.tmp.$$"
    active_tmp_latest="$tmp_latest"
    run_root ln -s "${backup_dir##*/}" "$tmp_latest"
    run_root mv -Tf "$tmp_latest" "$backup_root/latest"
    active_tmp_latest=""

    prune_backups
    created_backup="$backup_dir"
}

install_from_stage() {
    local stage="$1"
    echo "==> installing to ${install_root}/usr"
    # Install file by file. A recursive `cp --preserve=mode` of `stage/usr/.` to `/usr/`
    # would also apply the staged directory modes to `/usr`, `/usr/bin` and `/usr/lib`;
    # with a restrictive umask that can chmod `/usr` to 0700. `install -D` copies only
    # the files and creates missing parents. It also replaces a running executable.
    local src rel mode
    while IFS= read -r -d '' src; do
        rel="${src#"$stage/"}"
        mode="$(stat -c '%a' "$src")"
        run_root install -Dm"$mode" "$src" "${install_root}/${rel}"
    done < <(find "$stage" -type f -print0 | sort -z)
}

rollback() {
    validate_env
    prime_sudo

    local selector="${1:-latest}"
    local target

    if [[ "$selector" == */* ]]; then
        target="$selector"
    else
        target="$backup_root/$selector"
    fi

    if ! run_root test -d "$target"; then
        echo "error: backup not found: $target" >&2
        exit 1
    fi

    local backup_dir
    backup_dir="$(run_root readlink -f "$target")"
    if [[ -z "$backup_dir" || "$backup_dir" == "/" ]]; then
        echo "error: refusing to restore from unsafe path: $target" >&2
        exit 1
    fi

    local files_dir="$backup_dir/files"
    local manifest="$backup_dir/manifest.sha256"
    if ! run_root test -f "$manifest" || ! run_root test -d "$files_dir"; then
        echo "error: not a valid daer backup (missing manifest.sha256 or files/): $backup_dir" >&2
        exit 1
    fi

    # Verify checksums before modifying any live file.
    # shellcheck disable=SC2016
    if ! run_root bash -c '
        set -euo pipefail
        cd "$1"
        sha256sum -c --quiet "$2"
    ' _ "$files_dir" "$manifest"; then
        echo "error: backup integrity check failed for $backup_dir; aborting rollback" >&2
        exit 1
    fi

    local -a files=()
    local src rel
    while IFS= read -r -d '' src; do
        rel="${src#"$files_dir/"}"
        if [[ "$rel" != usr/* || "$rel" == *"/../"* || "$rel" == "../"* || "$rel" == *"/.." ]]; then
            echo "error: refusing to restore unexpected path from backup: $rel" >&2
            exit 1
        fi
        files+=("$src")
    done < <(run_root find "$files_dir" -type f -print0 | sort -z)

    if [[ "${#files[@]}" -eq 0 ]]; then
        echo "error: backup directory contains no files: $backup_dir" >&2
        exit 1
    fi

    local manifest_count
    manifest_count="$(run_root wc -l "$manifest" | awk '{print $1}')"
    if [[ "${#files[@]}" -ne "$manifest_count" ]]; then
        echo "error: backup file count (${#files[@]}) does not match manifest ($manifest_count); aborting rollback" >&2
        exit 1
    fi

    echo "==> restoring from $backup_dir"
    local mode
    for src in "${files[@]}"; do
        rel="${src#"$files_dir/"}"
        mode="$(run_root stat -c '%a' "$src")"
        run_root install -Dm"$mode" "$src" "${install_root}/${rel}"
    done

    reload_systemd
    echo "rolled back from $backup_dir; restart with: sudo systemctl restart daer"
}

main() {
    trap cleanup_on_exit EXIT
    local release=0

    case "${1:-}" in
        -h|--help)
            usage
            exit 0
            ;;
        --list-backups)
            if [[ "$#" -gt 1 ]]; then
                echo "error: --list-backups takes no arguments" >&2
                exit 2
            fi
            list_backups
            exit 0
            ;;
        --rollback)
            if [[ "$#" -gt 2 ]]; then
                echo "error: --rollback takes at most one backup name or path" >&2
                exit 2
            fi
            rollback "${2:-latest}"
            exit 0
            ;;
        --release)
            if [[ "$#" -ne 1 ]]; then
                echo "error: --release takes no arguments" >&2
                exit 2
            fi
            release=1
            ;;
        "")
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac

    validate_env

    if [[ "$no_sudo" != "1" && "${EUID:-$(id -u)}" -eq 0 ]]; then
        echo "error: run this as your normal user; it uses sudo for the install step" >&2
        exit 2
    fi

    active_stage="$(mktemp -d)"
    if (( release )); then
        stage_release
        # Host configuration stays outside the rollback snapshot.
        mv "$active_stage/etc/daer/config.toml" "$download_dir/config.toml"
    else
        cd "$(dirname "${BASH_SOURCE[0]}")/.."
        echo "==> building release binaries"
        cargo build --release --locked -p daer-cli -p daer-drb --bins
        echo "==> building the kernel datapath object"
        cargo run --locked --package xtask -- ebpf
        echo "==> staging the install tree"
        target/debug/xtask install --prefix /usr --destdir "$active_stage"
    fi

    prime_sudo
    backup_existing "$active_stage"
    install_from_stage "$active_stage"
    if (( release )); then
        install_release_config
    fi
    post_install_hardening
    reload_systemd

    echo "installed"
    if [[ -n "$created_backup" ]]; then
        echo "previous version backed up at: $created_backup"
        echo "to roll back: run the installer with --rollback"
    fi
}

if [[ -z "${BASH_SOURCE[0]:-}" ]]; then
    if (( $# )); then
        main "$@"
    else
        main --release
    fi
elif [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
