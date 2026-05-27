/**
 * enumerate_root_classes.js
 * Lab 14 - Bypass Root Detection on Android
 *
 * Purpose: Enumerate all currently loaded Java classes whose name
 *          contains keywords related to root detection. Use this to
 *          identify obfuscated or third-party root check libraries
 *          before writing targeted hooks.
 *
 * Usage:
 *   frida -U -n "<ProcessName>" -l enumerate_root_classes.js
 *
 * Keywords searched (case-insensitive): root, jailbreak, tamper,
 *   integrity, superuser, busybox, magisk, xposed
 */

const KEYWORDS = ['root', 'jailbreak', 'tamper', 'integrity', 'superuser', 'busybox', 'magisk', 'xposed'];

Java.perform(function () {
  console.log('[*] Enumerating loaded Java classes - please wait...');
  let count = 0;

  Java.enumerateLoadedClasses({
    onMatch: function (name) {
      const lower = name.toLowerCase();
      for (const kw of KEYWORDS) {
        if (lower.includes(kw)) {
          console.log('[MATCH]', name);
          count++;
          break;
        }
      }
    },
    onComplete: function () {
      console.log('[*] Done. Total matches:', count);
    }
  });
});
