# ART EnsureModifiable Patch v3.0 (Android 17 Reflection + JNI + JIT Fix)

## Instructions for AI Agent
1. **Option A (Recommended - Update Existing Repo):** Replace all files in the existing `ArtFinalPatch-Test` GitHub repository with the files in this archive, preserving the exact directory structure:
   - `.github/workflows/build.yml`
   - `jni/Android.mk`
   - `jni/Application.mk`
   - `jni/zygisk.hpp`
   - `jni/main.cpp`
   - `module/module.prop`
   - `module/config.prop`
   - `module/targets.txt`
   - `module/detected.txt`
   - `module/cache.txt`
   - `module/customize.sh`
   - `module/action.sh`
   - `module/webroot/index.html`
   - `README.md`
2. **Option B (New Repo):** If creating a new GitHub repository, push the entire contents of this archive to the repository root (keeping `.github/workflows/build.yml` intact).
3. Commit and push to trigger the GitHub Actions workflow **`Build ART EnsureModifiable Patch v3.0`** (or trigger it manually via `workflow_dispatch`).
4. Wait for the workflow to complete, download the **`ArtFinalPatch-v3.0`** artifact, and deliver **`ArtFinalPatch-v3.0.zip`** to the user to flash in Magisk.

## What Changed in v3.0
- **Fixes Java Reflection `Field.set()` crash (`Cannot set public static final field`):** Patches `ArtField::IsUnmodifiable` (returns `false`), `JNI::IsUnmodifiable` (returns `false`), `ArtField::IsWriteProtected` (returns `false`), `IsUnmodifiableAndInitialized` (returns `false`), and `JNI::EnsureModifiable` (returns `true`) in `/apex/com.android.art/lib64/libart.so`.
- **Always scans `.gnu_debugdata`:** Ensures hidden/internal ART symbols are never skipped even if some symbols appear in `.dynsym`.
- **BTI-safe ARM64 inline patch:** Uses `bti c ; mov w0, #0/#1 ; ret` (12 bytes).
- **Zygisk Companion writer:** Persists `cache.txt` and `detected.txt` cleanly from root daemon context without SELinux denials.
- **Expanded Smart Auto-Detect + Optional All User Apps Mode:** Detects signature-killer / modded APKs (`killPM`, `Tawfiq`, `MT`, `NP`, `SignatureKiller`, `origin.apk`, `libnpdcc*`, etc.) and adds an optional toggle in KsuWebUI / `action.sh`.
