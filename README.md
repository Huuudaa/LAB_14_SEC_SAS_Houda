# LAB 14 - Bypass Root Detection on Android
## Techniques: Frida, Objection, and Native Hooks

---

## Legal Notice

Use these techniques exclusively on devices or applications you own, or for which you hold written authorization (audit mandate, research agreement, academic course).

Rooting or patching a device may void its warranty, erase data, degrade services (e.g., Widevine DRM level), and expose the device to additional security risks. The authors of this lab assume no liability for misuse.

---

## Objectives

By the end of this lab you will be able to:

1. Set up a Frida-based dynamic instrumentation environment on Windows.
2. Connect ADB to a rooted Android device.
3. Deploy and run frida-server on the target device.
4. Write and inject JavaScript hooks to bypass Java-layer root detection.
5. Write and inject native libc hooks to bypass C/C++-layer root detection.
6. Use Objection's built-in root bypass command as a rapid alternative.
7. Understand when Magisk system-level masking is the appropriate tool.
8. Diagnose and resolve common setup and injection failures.

---

## Prerequisites

| Requirement | Minimum version |
|---|---|
| Python | 3.9+ |
| pip | current |
| Frida (PC side) | match frida-server |
| ADB (Platform Tools) | any recent |
| Android device | rooted, USB debugging enabled |
| OS | Windows 10/11 (PowerShell) |

---

## Directory Structure

```
lab14-bypass-root-detection/
  README.md                     <- this file
  hello.js                      <- smoke test (inject first)
  bypass_root_basic.js          <- Java-layer hooks
  bypass_native.js              <- Native libc hooks
  enumerate_root_classes.js     <- class discovery helper
  hide_frida_env.js             <- anti-Frida-detection helper
```

---

## Step 1 - Install PC-Side Tools

### 1.1 Python and Frida

Verify Python and pip:

```powershell
python --version
pip --version
```

Install or upgrade Frida:

```powershell
python -m pip install --upgrade frida frida-tools
```

Verify:

```powershell
frida --version
python -c "import frida; print(frida.__version__)"
```

Note the version number - frida-server must match exactly.

If `frida` is not recognized after install, add the Python Scripts folder to PATH:

```
%USERPROFILE%\AppData\Roaming\Python\Python3xx\Scripts
```

### 1.2 ADB (Android Platform Tools)

Download from: https://developer.android.com/tools/releases/platform-tools

Extract the archive and either add the `platform-tools` folder to PATH or open PowerShell inside it.

Verify:

```powershell
adb version
adb devices
```

Expected: your device listed with status `device` (not `unauthorized`).

### 1.3 Enable USB Debugging on the Device

```
Settings > About phone
  Tap "Build number" 7 times to unlock Developer options.

Settings > System > Developer options
  Enable "USB debugging".
```

Unplug and replug the cable, then accept the "Allow USB debugging" dialog on the device.

If the device does not appear:
- Install the OEM USB driver (Samsung/Google/Xiaomi/OnePlus) or the Google USB Driver from the Android SDK Manager.
- Try a different USB port or cable.
- Switch the USB mode to File Transfer (MTP) or PTP.

---

## Step 2 - Deploy frida-server on the Device

### 2.1 Detect CPU Architecture

```powershell
adb shell getprop ro.product.cpu.abi
```

Common values: `arm64-v8a` (most modern devices), `armeabi-v7a`, `x86_64` (emulators).

### 2.2 Download frida-server

Go to: https://github.com/frida/frida/releases

Download the file matching your Frida version and device architecture:

```
frida-server-<version>-android-<arch>.xz
```

Extract with 7-Zip (right-click > 7-Zip > Extract here) to obtain a plain binary named `frida-server`.

### 2.3 Push and Start frida-server

```powershell
adb push frida-server /data/local/tmp/
adb shell chmod 755 /data/local/tmp/frida-server
```

Foreground (one terminal dedicated to server output):

```powershell
adb shell "/data/local/tmp/frida-server -l 0.0.0.0"
```

Background (non-blocking):

```powershell
adb shell "nohup /data/local/tmp/frida-server -l 0.0.0.0 >/dev/null 2>&1 &"
```

Forward ports if needed:

```powershell
adb forward tcp:27042 tcp:27042
adb forward tcp:27043 tcp:27043
```

Validate from PC:

```powershell
frida-ps -Uai
```

You must see the list of running processes/apps on the device.

---

## Step 3 - Smoke Test (Always Run First)

Inject the minimal test script before loading any bypass:

```powershell
frida -U -f <package> -l hello.js --no-pause
```

Expected output:

```
[+] Frida version: XX.X.X
[+] Script injected: Java.perform OK
[+] Java VM is reachable
```

If this fails, resolve the environment before proceeding.

---

## Step 4 - Java-Layer Bypass

File: [bypass_root_basic.js](bypass_root_basic.js)

### What it hooks

| Hook target | Technique |
|---|---|
| `android.os.Build.TAGS` | Return `"release-keys"` instead of `"test-keys"` |
| `com.scottyab.rootbeer.RootBeer.isRooted()` | Return `false` |
| `java.io.File.exists()` | Return `false` for paths in the suspicious list |
| `java.lang.Runtime.exec()` | Replace su/busybox commands with `echo` |

### Execution

Spawn mode (inject at app start):

```powershell
frida -U -f <package> -l bypass_root_basic.js --no-pause
```

Attach mode (app already running):

```powershell
frida -U -n "ProcessName" -l bypass_root_basic.js
```

Observe the `[+]` logs. Each triggered hook confirms a bypassed check.

---

## Step 5 - Native-Layer Bypass

File: [bypass_native.js](bypass_native.js)

Use this when the app performs root checks in compiled C/C++ code, typically via direct libc calls.

### What it hooks

| libc function | Path argument index |
|---|---|
| `open` | 0 |
| `openat` | 1 |
| `access` | 0 |
| `stat` | 0 |
| `lstat` | 0 |

All calls targeting paths in `SUSPICIOUS_PATHS` or `/proc/mounts` return `-1` (failure).

### Discovery first (recommended)

Before running the bypass, trace actual filesystem access to identify which paths the app checks:

```powershell
frida-trace -U -i open -i access -i stat -i openat -i fopen -i readlink <package>
```

Add any newly discovered paths to the `SUSPICIOUS_PATHS` array in `bypass_native.js`.

### Combined execution (Java + Native)

```powershell
frida -U -f <package> -l bypass_root_basic.js -l bypass_native.js --no-pause
```

---

## Step 6 - Class Enumeration for Obfuscated Apps

File: [enumerate_root_classes.js](enumerate_root_classes.js)

When an app uses obfuscated or proprietary root detection libraries, use this script to identify them:

```powershell
frida -U -n "ProcessName" -l enumerate_root_classes.js
```

Keywords searched: `root`, `jailbreak`, `tamper`, `integrity`, `superuser`, `busybox`, `magisk`, `xposed`.

Use the matched class names to write targeted hooks in a custom bypass script.

---

## Step 7 - Anti-Frida-Detection Helper

File: [hide_frida_env.js](hide_frida_env.js)

Some apps inspect environment variables to detect Frida's presence. Load this script alongside your bypass:

```powershell
frida -U -f <package> -l hide_frida_env.js -l bypass_root_basic.js --no-pause
```

---

## Step 8 - Objection (Rapid Alternative)

### Install

```powershell
pip install --upgrade objection
objection --version
```

Ensure frida-server is running (Step 2), then:

Spawn with automatic root bypass:

```powershell
objection -g <package> explore --startup-command "android root disable"
```

Or attach and run interactively:

```powershell
objection -g <package> explore
# Inside the Objection prompt:
android root disable
```

What `android root disable` covers:
- Forces `Build.TAGS` to a non-suspicious value.
- Makes `File.exists()` return false for su/busybox paths.
- Blocks `Runtime.exec("su")`, `Runtime.exec("which su")`, etc.
- Patches supported third-party libraries (e.g., RootBeer) when detected.

For apps with aggressive native checks, combine Objection with `bypass_native.js`.

---

## Step 9 - Medusa (Optional)

Medusa wraps Frida with a module-based interface. If installed:

```powershell
python medusa.py --usb --spawn <package> --module root-bypass
# or
medusa --usb --attach "ProcessName" --module root-bypass
```

Observe hook logs identically to raw Frida output. If the module is unavailable or fails, fall back to the scripts in this lab.

---

## Step 10 - When to Use Magisk Instead

Use Magisk for system-level masking when:

- The app validates root via Google Play Integrity or SafetyNet (hardware or strong attestation).
- The app checks deep system properties not visible to user-space hooks.
- You need global masking across multiple apps without injecting into each one.

Summary of Magisk setup:

1. Flash Magisk via a patched boot image; activate Zygisk.
2. Configure DenyList: include the target app, Play Services, and Play Store.
3. Add recommended modules: Play Integrity Fix, MagiskHide Props Config, Shamiko.
4. Clear Play Store and Play Services data, reboot, and test.

Limitation: Strong Integrity (hardware attestation) is generally not bypassable without a specific device vulnerability.

---

## Troubleshooting

### `frida: command not found` or `objection: command not found`

```powershell
python -m pip install --upgrade frida frida-tools objection
```

Add the Python Scripts directory to PATH.

### `unable to connect to remote frida-server`

1. Run `adb devices` - device must show `device`, not `unauthorized`.
2. Run `adb shell ps | grep frida` - confirm the server process is alive.
3. Verify that PC frida version matches frida-server version exactly.
4. Set port forwards: `adb forward tcp:27042 tcp:27042`.

### App crashes on injection

- Try `-n` (attach) instead of `-f` (spawn).
- Start with `hello.js` only; add hooks one by one.
- Comment out hooks to isolate the problematic one.

### Obfuscated class names

Use `enumerate_root_classes.js` to discover live class names, then write targeted hooks.

### App detects Frida

- Use `-n` (attach after launch) to avoid early spawn detection.
- Load `hide_frida_env.js` alongside other scripts.
- Reduce console output; verbose logging can be a timing indicator.

### Permission errors on non-rooted devices

User-installed apps can be hooked; many system processes cannot. A rooted device is required for this lab.

---

## Deliverables Checklist

Complete each item and record your observations.

| # | Task | Status | Notes |
|---|---|---|---|
| 1 | Python and pip verified | [ ] | version: |
| 2 | Frida installed; version noted | [ ] | version: |
| 3 | ADB connected (`adb devices` shows `device`) | [ ] | device: |
| 4 | frida-server deployed and running | [ ] | arch: |
| 5 | `frida-ps -Uai` lists device processes | [ ] | |
| 6 | `hello.js` injected successfully | [ ] | package: |
| 7 | `bypass_root_basic.js` neutralizes Java-layer checks | [ ] | hooks triggered: |
| 8 | `frida-trace` used to inspect native filesystem calls | [ ] | paths discovered: |
| 9 | `bypass_native.js` neutralizes native-layer checks | [ ] | hooks triggered: |
| 10 | Objection `android root disable` tested | [ ] | result: |
| 11 | (Optional) Medusa root-bypass module tested | [ ] | result: |
| 12 | (Optional) Magisk DenyList configured | [ ] | modules used: |

---

## Reference Commands

```powershell
# Install tools
python -m pip install --upgrade frida frida-tools objection

# Check device architecture
adb shell getprop ro.product.cpu.abi

# Push frida-server
adb push frida-server /data/local/tmp/
adb shell chmod 755 /data/local/tmp/frida-server
adb shell "nohup /data/local/tmp/frida-server -l 0.0.0.0 >/dev/null 2>&1 &"

# Validate connection
frida-ps -Uai

# Smoke test
frida -U -f <package> -l hello.js --no-pause

# Java bypass
frida -U -f <package> -l bypass_root_basic.js --no-pause

# Java + Native bypass
frida -U -f <package> -l bypass_root_basic.js -l bypass_native.js --no-pause

# Trace native calls (discovery)
frida-trace -U -i open -i access -i stat -i openat -i fopen -i readlink <package>

# Enumerate suspicious classes (attach)
frida -U -n "ProcessName" -l enumerate_root_classes.js

# Objection rapid bypass
objection -g <package> explore --startup-command "android root disable"
```

---

## References

- Frida documentation: https://frida.re/docs/
- Frida releases (frida-server): https://github.com/frida/frida/releases
- Objection documentation: https://github.com/sensepost/objection
- Android Platform Tools: https://developer.android.com/tools/releases/platform-tools
- OWASP Mobile Security Testing Guide (MSTG): https://owasp.org/www-project-mobile-security-testing-guide/
- OWASP MASVS - Resilience requirements: https://mas.owasp.org/MASVS/
