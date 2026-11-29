#!/system/bin/sh
ui_print "- Installing ART EnsureModifiable Patch v2.2..."

# Preserve settings from previous installation if present
PREV_DIR="/data/adb/modules/art_final_patch"
if [ -f "$PREV_DIR/config.prop" ]; then
    cp -f "$PREV_DIR/config.prop" "$MODPATH/config.prop"
fi
if [ -f "$PREV_DIR/targets.txt" ]; then
    cp -f "$PREV_DIR/targets.txt" "$MODPATH/targets.txt"
fi

# Migrate target.txt from old v1.x test module if present
OLD_TARGET="/data/adb/modules/art_final_patch_test/target.txt"
if [ -f "$OLD_TARGET" ]; then
    OLD_PKG=$(tr -d '\r\n ' < "$OLD_TARGET")
    if [ -n "$OLD_PKG" ] && ! grep -Fxq "$OLD_PKG" "$MODPATH/targets.txt" 2>/dev/null; then
        ui_print "- Migrating target app: $OLD_PKG"
        printf "%s\n" "$OLD_PKG" >> "$MODPATH/targets.txt"
    fi
fi

chmod 0755 "$MODPATH/action.sh"
chmod 0644 "$MODPATH/config.prop" "$MODPATH/targets.txt" "$MODPATH/cache.txt"
ui_print "- Done! Open KsuWebUI or tap 'Action' in Magisk to manage apps."
