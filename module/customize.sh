#!/system/bin/sh
ui_print "- Installing ART EnsureModifiable Patch v2.0..."

# Migrate target.txt from old test module if present
OLD_TARGET="/data/adb/modules/art_final_patch_test/target.txt"
if [ -f "$OLD_TARGET" ]; then
    OLD_PKG=$(tr -d '\r\n ' < "$OLD_TARGET")
    if [ -n "$OLD_PKG" ]; then
        ui_print "- Migrating target app: $OLD_PKG"
        printf "# Migrated from test module\n%s\n" "$OLD_PKG" > "$MODPATH/targets.txt"
    fi
fi

chmod 0755 "$MODPATH/action.sh"
chmod 0644 "$MODPATH/config.prop" "$MODPATH/targets.txt"
ui_print "- Done! Tap 'Action' in Magisk or open WebUI to manage apps."
