/* Neon Veil Web delivery. Standard Godot Engine wiring; no save access. */
(function (scope) {
  "use strict";
  const limit = 10000000;
  const validHash = s => typeof s === "string" && /^[a-f0-9]{64}$/.test(s);
  function manifestValid(m) {
    return m && m.format === 1 && m.magic === "GDPC" &&
      Number.isSafeInteger(m.bytes) && m.bytes > 64 && m.bytes <= 64 * 1024 ** 2 &&
      typeof m.header === "string" && /^[a-f0-9]{128}$/.test(m.header) &&
      validHash(m.sha256) && Array.isArray(m.parts) && m.parts.length >= 1 &&
      m.parts.length <= 7 && m.parts.every(p => p && Number.isSafeInteger(p.bytes) &&
        p.bytes > 0 && p.bytes <= limit && validHash(p.sha256)) &&
      m.parts.reduce((t, p) => t + p.bytes, 64) === m.bytes;
  }
  function hex(values) {
    return Array.from(values, x => x.toString(16).padStart(2, "0")).join("");
  }
  async function matches(bytes, expected) {
    return hex(new Uint8Array(await scope.crypto.subtle.digest("SHA-256", bytes))) === expected;
  }
  // Each output buffer is bounded to the manifest length, including error paths.
  async function into(response, dest, chunk) {
    if (!response.ok) throw new Error("pack resource " + response.status);
    if (!response.body || !response.body.getReader) {
      const data = new Uint8Array(await response.arrayBuffer());
      if (data.byteLength !== dest.byteLength) throw new Error("unexpected pack length");
      dest.set(data);
      chunk(data.length);
      return;
    }
    const input = response.body.getReader();
    let next = 0;
    try {
      for (;;) {
        const { done, value } = await input.read();
        if (done) break;
        if (next + value.length > dest.length) throw new Error("oversized pack resource");
        dest.set(value, next);
        next += value.length;
        chunk(next);
      }
    } catch (err) {
      try { await input.cancel(); } catch (_) {}
      throw err;
    } finally {
      input.releaseLock();
    }
    if (next !== dest.length) throw new Error("incomplete pack resource");
  }
  async function loadPack(m, base, progress = () => {}) {
    if (!manifestValid(m) || !scope.crypto || !scope.crypto.subtle) {
      throw new Error("unsupported or invalid pack manifest");
    }
    if (base.origin !== scope.location.origin) throw new Error("pack resources must be same-origin");
    const pack = new Uint8Array(m.bytes);
    for (let i = 0; i < 64; i++) pack[i] = parseInt(m.header.slice(i * 2, i * 2 + 2), 16);
    if (String.fromCharCode(...pack.subarray(0,4)) !== m.magic) throw new Error("bad Godot pack header");
    let offset = 64;
    for (const p of m.parts) {
      const url = new URL(p.sha256 + ".pckpart", base);
      const dest = pack.subarray(offset, offset + p.bytes);
      for (let attempt = 0; ; attempt++) {
        try {
          const controller = new AbortController();
          let timer;
          const refresh = () => {
            clearTimeout(timer);
            timer = setTimeout(() => controller.abort(), 65000);
          };
          refresh();
          try {
            await into(await scope.fetch(url, {
              cache: attempt ? "reload" : "default",
              mode: "same-origin", credentials: "same-origin", signal: controller.signal
            }), dest, count => {
              refresh();
              progress(offset + count, pack.length);
            });
          } finally {
            clearTimeout(timer);
          }
          if (!await matches(dest, p.sha256)) throw new Error("pack part integrity check failed");
          break;
        } catch (err) {
          if (attempt || scope.navigator.onLine === false) throw err;
        }
      }
      offset += dest.length;
      progress(offset, pack.length);
    }
    if (!await matches(pack, m.sha256)) throw new Error("pack integrity check failed");
    return pack.buffer;
  }
  scope.neonLoadPack = loadPack;
})(globalThis);
