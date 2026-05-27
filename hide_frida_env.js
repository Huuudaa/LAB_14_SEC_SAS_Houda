/**
 * hide_frida_env.js
 * Lab 14 - Bypass Root Detection on Android
 *
 * Purpose: Prevent the target application from detecting Frida's
 *          presence via environment variable inspection.
 *
 * Technique: Override System.getenv() to return null for any key
 *            whose name contains "frida" or "gadget".
 *
 * Usage (combine with other bypass scripts):
 *   frida -U -f <package> -l hide_frida_env.js -l bypass_root_basic.js --no-pause
 *
 * Legal notice: Use only on devices/applications you own or have written
 * authorization to audit.
 */

Java.perform(function () {
  try {
    const Sys = Java.use('java.lang.System');

    Sys.getenv.overload('java.lang.String').implementation = function (name) {
      if (name && (name.toLowerCase().includes('frida') || name.toLowerCase().includes('gadget'))) {
        console.log('[+] Hide env variable:', name);
        return null;
      }
      return this.getenv(name);
    };

    console.log('[+] System.getenv anti-detection hook installed');
  } catch (e) {
    console.log('[-] System.getenv hook failed:', e);
  }
});
