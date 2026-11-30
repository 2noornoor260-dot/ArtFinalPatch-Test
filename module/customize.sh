#!/system/bin/sh
ui_print "- Installing ART EnsureModifiable Patch v3.0..."

PREV_DIR="/data/adb/modules/art_final_patch"
if [ -f "$PREV_DIR/config.prop" ]; then
    cp -f "$PREV_DIR/config.prop" "$MODPATH/config.prop"
    grep -q '^all_user_apps=' "$MODPATH/config.prop" || echo "all_user_apps=0" >> "$MODPATH/config.prop"
fi
if [ -f "$PREV_DIR/targets.txt" ]; then
    cp -f "$PREV_DIR/targets.txt" "$MODPATH/targets.txt"
fi
if [ -f "$PREV_DIR/detected.txt" ]; then
    cp -f "$PREV_DIR/detected.txt" "$MODPATH/detected.txt"
fi

# Always reset cache.txt on upgrade so v3.0 resolves IsUnmodifiable + IsWriteProtected + EnsureModifiable
: > "$MODPATH/cache.txt"

chmod 0755 "$MODPATH/action.sh"
chmod 0644 "$MODPATH/config.prop" "$MODPATH/targets.txt" "$MODPATH/detected.txt" "$MODPATH/cache.txt"
chcon -R u:object_r:system_file:s0 "$MODPATH" 2>/dev/null || true

ui_print "- Done! Reboot once, then open KsuWebUI or tap 'Action' in Magisk."
