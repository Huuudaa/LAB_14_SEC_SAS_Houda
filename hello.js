/**
 * hello.js
 * Lab 14 - Bypass Root Detection on Android
 *
 * Purpose: Minimal smoke test confirming that Frida is correctly
 *          connected and the Java VM is reachable. Run this first
 *          before loading the actual bypass scripts.
 *
 * Usage:
 *   frida -U -f <package> -l hello.js --no-pause
 *
 * Expected output:
 *   [+] Script injected: Java.perform OK
 *   [+] Frida version: <version>
 *   [+] Device: <device info>
 */

console.log('[+] Frida version:', Frida.version);

Java.perform(function () {
  console.log('[+] Script injected: Java.perform OK');
  console.log('[+] Java VM is reachable');
});
