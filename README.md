# ArtFinalPatch-Test (Single-App Zygisk Module)

## Directory Structure
- `module/module.prop`
- `jni/Application.mk`
- `jni/Android.mk`
- `jni/zygisk.hpp`
- `jni/main.cpp`
- `.github/workflows/build.yml`

## Instructions for AI Agent
1. Create a new GitHub repository (e.g., `ArtFinalPatch-Test`) and push all files in this archive preserving the exact directory paths (including the hidden `.github/workflows/build.yml` file).
2. Wait for the `Build Single-App Zygisk Test Module` GitHub Actions workflow to complete (`status: completed`, `conclusion: success`).
3. Download the generated artifact `ArtFinalPatch-Test` (which contains `ArtFinalPatch-Test.zip`, ready to flash in Magisk).

## Usage on Android (Root / Termux)
- Enable for a single app:
  `su -c "echo 'com.openai.chatgpt' > /data/local/tmp/art_patch_target.txt && chmod 644 /data/local/tmp/art_patch_target.txt"`
- Disable immediately:
  `su -c "rm -f /data/local/tmp/art_patch_target.txt"`
