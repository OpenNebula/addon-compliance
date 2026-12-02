#!/bin/bash
# =============================================================================
# OneCompliance add-on - Uninstaller
# =============================================================================
# Removes the OneCompliance add-on from OpenNebula.
# Run as root or oneadmin on the OpenNebula Front-End.
#
# https://github.com/OpenNebula/addon-compliance
# =============================================================================

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

ONE_LOCATION="${ONE_LOCATION:-}"
if [ -z "$ONE_LOCATION" ]; then
    HOOKS_DIR="/var/lib/one/remotes/hooks"
    LIB_DIR="/var/lib/one/remotes/hooks/confirmate-evidence"
    ETC_DIR="/etc/one"
else
    HOOKS_DIR="$ONE_LOCATION/var/remotes/hooks"
    LIB_DIR="$ONE_LOCATION/var/remotes/hooks/confirmate-evidence"
    ETC_DIR="$ONE_LOCATION/etc"
fi

echo "========================================"
echo " OneCompliance add-on - Uninstaller"
echo "========================================"
echo ""

# Remove registered hooks
echo "[1/3] Removing registered hooks..."
if command -v onehook &>/dev/null; then
    for tmpl in "$SCRIPT_DIR"/templates/*.tmpl; do
        name=$(awk -F'"' '/^NAME/ {print $2; exit}' "$tmpl")
        # Exact NAME match (column 2), one ID per line; never pass a multi-line
        # blob to `onehook delete`.
        hook_ids=$(onehook list --no-header 2>/dev/null | awk -v n="$name" '$2 == n {print $1}')
        if [ -n "$hook_ids" ]; then
            for hook_id in $hook_ids; do
                echo -n "  Deleting $name (ID: $hook_id)... "
                onehook delete "$hook_id" 2>/dev/null && echo "done" || echo "FAILED"
            done
        else
            echo "  $name not found, skipping"
        fi
    done
else
    echo "  WARNING: onehook command not found, cannot remove hooks automatically"
fi

# Remove hook scripts
echo "[2/3] Removing hook scripts and libraries..."
for script in "$SCRIPT_DIR"/hooks/*.rb; do
    script=$(basename "$script")
    if [ -f "$HOOKS_DIR/$script" ]; then
        rm -f "$HOOKS_DIR/$script"
        echo "  Removed: $HOOKS_DIR/$script"
    fi
done

if [ -d "$LIB_DIR" ]; then
    rm -rf "$LIB_DIR"
    echo "  Removed: $LIB_DIR/"
fi

# Configuration (ask before removing)
echo "[3/3] Configuration..."
# The .conf.new backup left by repeated installs is always safe to remove.
rm -f "$ETC_DIR/confirmate-evidence.conf.new"

if [ -f "$ETC_DIR/confirmate-evidence.conf" ]; then
    if [ -t 0 ]; then
        # `read` returns non-zero on EOF; don't let set -e abort the uninstall.
        read -p "  Remove configuration file? (y/N) " -n 1 -r || REPLY="n"
        echo
    else
        # Non-interactive run: preserve the config (safe default).
        REPLY="n"
        echo "  Non-interactive run: preserving configuration."
    fi
    if [[ $REPLY =~ ^[Yy]$ ]]; then
        rm -f "$ETC_DIR/confirmate-evidence.conf"
        echo "  Removed: $ETC_DIR/confirmate-evidence.conf"
    else
        echo "  Configuration preserved at: $ETC_DIR/confirmate-evidence.conf"
    fi
fi

echo ""
echo "========================================"
echo " Uninstall complete!"
echo "========================================"
echo ""
