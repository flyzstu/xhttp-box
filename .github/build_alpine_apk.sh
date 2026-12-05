#!/usr/bin/env bash

set -e -o pipefail

prepare_apk_root() {
  # apk mkpkg resolves owner/group names through --root/etc/{passwd,group}.
  APK_ROOT_DIR=$(mktemp -d)
  mkdir -p "$APK_ROOT_DIR/etc"
  cat > "$APK_ROOT_DIR/etc/passwd" <<EOF
root:x:$(id -u):$(id -g):root:/root:/sbin/nologin
EOF
  cat > "$APK_ROOT_DIR/etc/group" <<EOF
root:x:$(id -g):root
EOF
}

ARCHITECTURE="$1"
VERSION="$2"
BINARY_PATH="$3"
OUTPUT_PATH="$4"

if [ -z "$ARCHITECTURE" ] || [ -z "$VERSION" ] || [ -z "$BINARY_PATH" ] || [ -z "$OUTPUT_PATH" ]; then
  echo "Usage: $0 <architecture> <version> <binary_path> <output_path>"
  exit 1
fi

PROJECT=$(cd "$(dirname "$0")/.."; pwd)

# Convert version to APK format:
#   1.13.0-beta.8  -> 1.13.0_beta8-r0
#   1.13.0-rc.3    -> 1.13.0_rc3-r0
#   1.13.0         -> 1.13.0-r0
# A "-slim" suffix is not an apk-tools version suffix, so it selects a distinct
# package name instead: 0.3.0-slim -> xhttp-box-slim 0.3.0-r0.
APK_NAME=xhttp-box
if [[ "$VERSION" == *-slim ]]; then
  APK_NAME=xhttp-box-slim
  VERSION="${VERSION%-slim}"
fi
APK_VERSION=$(echo "$VERSION" | sed -E 's/-([a-z]+)\.([0-9]+)/_\1\2/')
APK_VERSION="${APK_VERSION}-r0"

ROOT_DIR=$(mktemp -d)
prepare_apk_root
trap 'rm -rf "$ROOT_DIR" "$APK_ROOT_DIR"' EXIT

# Binary
install -Dm755 "$BINARY_PATH" "$ROOT_DIR/usr/bin/xhttp-box"

# Config files
install -Dm644 "$PROJECT/release/config/config.json" "$ROOT_DIR/etc/xhttp-box/config.json"
install -Dm755 "$PROJECT/release/config/xhttp-box.initd" "$ROOT_DIR/etc/init.d/xhttp-box"
install -Dm644 "$PROJECT/release/config/xhttp-box.confd" "$ROOT_DIR/etc/conf.d/xhttp-box"

# Service files
install -Dm644 "$PROJECT/release/config/xhttp-box.service" "$ROOT_DIR/usr/lib/systemd/system/xhttp-box.service"
install -Dm644 "$PROJECT/release/config/xhttp-box@.service" "$ROOT_DIR/usr/lib/systemd/system/xhttp-box@.service"

# Completions
install -Dm644 "$PROJECT/release/completions/xhttp-box.bash" "$ROOT_DIR/usr/share/bash-completion/completions/xhttp-box.bash"
install -Dm644 "$PROJECT/release/completions/xhttp-box.fish" "$ROOT_DIR/usr/share/fish/vendor_completions.d/xhttp-box.fish"
install -Dm644 "$PROJECT/release/completions/xhttp-box.zsh" "$ROOT_DIR/usr/share/zsh/site-functions/_xhttp-box"

# License
install -Dm644 "$PROJECT/LICENSE" "$ROOT_DIR/usr/share/licenses/xhttp-box/LICENSE"
install -Dm644 "$PROJECT/NOTICE.md" "$ROOT_DIR/usr/share/doc/xhttp-box/NOTICE.md"

# APK metadata
PACKAGES_DIR="$ROOT_DIR/lib/apk/packages"
mkdir -p "$PACKAGES_DIR"

# .conffiles
cat > "$PACKAGES_DIR/.conffiles" <<'EOF'
/etc/conf.d/xhttp-box
/etc/init.d/xhttp-box
/etc/xhttp-box/config.json
EOF

# .conffiles_static (sha256 checksums)
while IFS= read -r conffile; do
  sha256=$(sha256sum "$ROOT_DIR$conffile" | cut -d' ' -f1)
  echo "$conffile $sha256"
done < "$PACKAGES_DIR/.conffiles" > "$PACKAGES_DIR/.conffiles_static"

# .list (all files, excluding lib/apk/packages/ metadata)
(cd "$ROOT_DIR" && find . -type f -o -type l) \
  | sed 's|^\./|/|' \
  | grep -v '^/lib/apk/packages/' \
  | sort > "$PACKAGES_DIR/.list"

# Build APK
apk --root "$APK_ROOT_DIR" mkpkg \
  --info "name:${APK_NAME}" \
  --info "version:${APK_VERSION}" \
  --info "description:Independent, unofficial XHTTP transport implementation derived from sing-box." \
  --info "arch:${ARCHITECTURE}" \
  --info "license:GPL-3.0-or-later with name use or association addition" \
  --info "origin:${APK_NAME}" \
  --info "url:https://github.com/flyzstu/xhttp-box" \
  --info "maintainer:flyzstu <flyzstu@gmail.com>" \
  --files "$ROOT_DIR" \
  --output "$OUTPUT_PATH"
