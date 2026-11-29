#!/system/bin/sh
ui_print "- Installing ART EnsureModifiable Patch v2.4..."

PREV_DIR="/data/adb/modules/art_final_patch"
if [ -f "$PREV_DIR/config.prop" ]; then
    cp -f "$PREV_DIR/config.prop" "$MODPATH/config.prop"
fi
if [ -f "$PREV_DIR/targets.txt" ]; then
    cp -f "$PREV_DIR/targets.txt" "$MODPATH/targets.txt"
fi

# Ensure com.smartwidgetlabs.chatgpt is included if migrating
if ! grep -Fxq "com.smartwidgetlabs.chatgpt" "$MODPATH/targets.txt" 2>/dev/null; then
    printf "com.smartwidgetlabs.chatgpt\n" >> "$MODPATH/targets.txt"
fi

chmod 0755 "$MODPATH/action.sh"
chmod 0644 "$MODPATH/config.prop" "$MODPATH/targets.txt" "$MODPATH/cache.txt"
chcon -R u:object_r:system_file:s0 "$MODPATH" 2>/dev/null || true

ui_print "- Mode: Smart Auto-Detect + Manual Selection"
ui_print "- Normal and system apps are never touched."
