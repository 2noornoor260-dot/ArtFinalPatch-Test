#!/system/bin/sh
MODDIR="${0%/*}"
CONFIG_FILE="$MODDIR/config.prop"
TARGETS_FILE="$MODDIR/targets.txt"

[ -f "$CONFIG_FILE" ] || printf 'auto_detect=1\nall_user_apps=0\n' > "$CONFIG_FILE"
[ -f "$TARGETS_FILE" ] || touch "$TARGETS_FILE"

# 1. Launch KsuWebUI or MMRL WebUI if installed
if pm path io.github.a13e300.ksuwebui >/dev/null 2>&1; then
    echo "- Opening KsuWebUI..."
    am start -n io.github.a13e300.ksuwebui/.WebUIActivity -e id "art_final_patch" >/dev/null 2>&1 && exit 0
fi

if pm path com.dergoogler.mmrl >/dev/null 2>&1; then
    echo "- Opening MMRL WebUI..."
    am start -n com.dergoogler.mmrl/.ui.activity.webui.WebUIActivity -e MOD_ID "art_final_patch" >/dev/null 2>&1 && exit 0
fi

# 2. Fallback Volume-Key Menu if no WebUI app is installed
read_key() {
    while true; do
        line=$(getevent -qlc 1 2>/dev/null)
        [ -z "$line" ] && echo "ERR" && return
        case "$line" in
            *KEY_VOLUMEUP*DOWN*) echo "UP"; return ;;
            *KEY_VOLUMEDOWN*DOWN*) echo "DOWN"; return ;;
        esac
    done
}

get_prop() {
    key="$1"
    def="$2"
    val=$(grep -E "^${key}=" "$CONFIG_FILE" | head -n 1 | cut -d'=' -f2 | tr -d ' \r\n')
    [ -z "$val" ] && echo "$def" || echo "$val"
}

save_props() {
    printf 'auto_detect=%s\nall_user_apps=%s\n' "$1" "$2" > "$CONFIG_FILE"
    chmod 0644 "$CONFIG_FILE"
    chcon u:object_r:system_file:s0 "$CONFIG_FILE" 2>/dev/null || true
}

is_targeted() {
    grep -Fxq "$1" "$TARGETS_FILE" 2>/dev/null
}

toggle_target() {
    pkg="$1"
    if is_targeted "$pkg"; then
        grep -Fxv "$pkg" "$TARGETS_FILE" > "$TARGETS_FILE.tmp" 2>/dev/null || true
        mv "$TARGETS_FILE.tmp" "$TARGETS_FILE"
        echo "  -> Removed: $pkg"
    else
        echo "$pkg" >> "$TARGETS_FILE"
        echo "  -> Added: $pkg"
    fi
    chmod 0644 "$TARGETS_FILE"
    chcon u:object_r:system_file:s0 "$TARGETS_FILE" 2>/dev/null || true
}

echo "=========================================="
echo "  ART EnsureModifiable Patch v3.0"
echo "=========================================="
echo "  [Volume +] = Next | [Volume -] = Toggle"
echo "=========================================="

PACKAGES=$(awk '$2 >= 10000 && $2 <= 19999 && $5 ~ /^default/ {print $1}' /data/system/packages.list 2>/dev/null | sort)
[ -z "$PACKAGES" ] && PACKAGES=$(pm list packages -3 2>/dev/null | sed 's/^package://' | sort)

while true; do
    AUTO=$(get_prop auto_detect 1)
    ALLU=$(get_prop all_user_apps 0)
    [ "$AUTO" = "1" ] && AUTO_LABEL="ON (Smart)" || AUTO_LABEL="OFF (Manual only)"
    [ "$ALLU" = "1" ] && ALLU_LABEL="ON (All non-system apps)" || ALLU_LABEL="OFF"

    echo ""
    echo "[1] Smart Auto-Detect: $AUTO_LABEL"
    echo "    (Vol+ = Next | Vol- = Toggle)"
    key=$(read_key)
    [ "$key" = "ERR" ] && exit 0
    if [ "$key" = "DOWN" ]; then
        if [ "$AUTO" = "1" ]; then
            save_props 0 "$ALLU"
            echo "  -> Smart Auto-Detect set to OFF"
        else
            save_props 1 "$ALLU"
            echo "  -> Smart Auto-Detect set to ON"
        fi
        continue
    fi

    echo ""
    echo "[2] All User Apps Mode: $ALLU_LABEL"
    echo "    (Vol+ = Next | Vol- = Toggle)"
    key=$(read_key)
    [ "$key" = "ERR" ] && exit 0
    if [ "$key" = "DOWN" ]; then
        if [ "$ALLU" = "1" ]; then
            save_props "$AUTO" 0
            echo "  -> All User Apps Mode set to OFF"
        else
            save_props "$AUTO" 1
            echo "  -> All User Apps Mode set to ON"
        fi
        continue
    fi

    echo ""
    echo "[3] Select / Deselect Specific Apps"
    echo "    (Vol+ = Skip | Vol- = Browse Apps)"
    key=$(read_key)
    [ "$key" = "ERR" ] && exit 0
    if [ "$key" = "DOWN" ]; then
        for pkg in $PACKAGES; do
            if is_targeted "$pkg"; then
                MARK="[ON]"
            else
                MARK="[OFF]"
            fi
            echo "  $MARK $pkg  (Vol+ Next | Vol- Toggle)"
            k2=$(read_key)
            [ "$k2" = "ERR" ] && exit 0
            [ "$k2" = "DOWN" ] && toggle_target "$pkg"
        done
        echo "  -- End of app list --"
    fi

    echo ""
    echo "[4] Save & Exit"
    echo "    (Vol+ = Loop | Vol- = Exit)"
    key=$(read_key)
    if [ "$key" = "DOWN" ] || [ "$key" = "ERR" ]; then
        echo "Saved! Changes apply immediately without reboot."
        exit 0
    fi
done
