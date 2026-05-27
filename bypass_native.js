/**
 * bypass_native.js
 * Lab 14 - Bypass Root Detection on Android
 *
 * Purpose: Hook native libc syscall wrappers used for root detection
 *          at the C/C++ layer (open, openat, access, stat, lstat).
 *
 * Usage (standalone or combined):
 *   frida -U -f <package> -l bypass_native.js --no-pause
 *   frida -U -f <package> -l bypass_root_basic.js -l bypass_native.js --no-pause
 *
 * Trace first to discover real paths:
 *   frida-trace -U -i open -i access -i stat -i openat -i fopen -i readlink <package>
 *
 * Legal notice: Use only on devices/applications you own or have written
 * authorization to audit.
 */

const SUSPICIOUS_PATHS = [
  '/system/bin/su',
  '/system/xbin/su',
  '/sbin/su',
  '/system/su',
  '/system/bin/busybox',
  '/system/xbin/busybox'
];

/**
 * Reads the C string at ptrPath and checks whether it is a
 * suspicious root-related path. Also catches /proc/mounts checks.
 *
 * @param {NativePointer} ptrPath
 * @returns {boolean}
 */
function isSuspicious(ptrPath) {
  try {
    const p = ptrPath.readCString();
    if (!p) return false;
    return SUSPICIOUS_PATHS.indexOf(p) !== -1 ||
           p.includes('/proc/mounts') ||
           p.includes('/proc/self/mounts');
  } catch (_) {
    return false;
  }
}

/**
 * Attach an Interceptor to a libc export by name.
 *
 * @param {string} funcName    - Export name (e.g. "open")
 * @param {number} pathArgIdx  - Index of the path argument (0-based)
 */
function hookLibc(funcName, pathArgIdx) {
  const addr = Module.findExportByName('libc.so', funcName)
             || Module.findExportByName(null, funcName);

  if (!addr) {
    console.log('[*] Export not found (skipping):', funcName);
    return;
  }

  Interceptor.attach(addr, {
    onEnter(args) {
      const pArg = (pathArgIdx >= 0) ? args[pathArgIdx] : null;
      if (pArg && isSuspicious(pArg)) {
        this.block = true;
        this.resolvedPath = pArg.readCString();
      }
    },
    onLeave(retval) {
      if (this.block) {
        console.log('[+] Blocked', funcName, 'on path:', this.resolvedPath);
        retval.replace(ptr(-1)); // simulate ENOENT / failure
      }
    }
  });

  console.log('[+] Hooked', funcName, 'at', addr);
}

// ----------------------------------------------------------------------
// Hook syscall wrappers that apps use to probe the filesystem
// ----------------------------------------------------------------------
hookLibc('open',   0);   // open(path, flags, ...)
hookLibc('openat', 1);   // openat(dirfd, path, flags, ...)
hookLibc('access', 0);   // access(path, mode)
hookLibc('stat',   0);   // stat(path, statbuf)
hookLibc('lstat',  0);   // lstat(path, statbuf)

console.log('[+] Native-layer bypass fully installed');
