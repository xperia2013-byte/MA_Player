// .mav（イラストリーチェの暗号化動画）を読む。秘密鍵はこのiPadの中だけに置く。
window.MAV = (function () {
  var MAGIC = [0x4D, 0x41, 0x53, 0x45, 0x41, 0x4C, 0x00, 0x01];
  var KEY_STORE = 'mavKey1';
  var sodiumP = null;

  function loadScript(src) {
    return new Promise(function (ok, ng) {
      var s = document.createElement('script'); s.src = src; s.onload = ok; s.onerror = ng;
      document.head.appendChild(s);
    });
  }
  function sodium() {
    if (!sodiumP) {
      sodiumP = (window.sodium ? Promise.resolve() :
        loadScript('vendor/libsodium.js').then(function () { return loadScript('vendor/libsodium-wrappers.js'); }))
        .then(function () { return window.sodium.ready; }).then(function () { return window.sodium; });
      sodiumP.catch(function () { sodiumP = null; });
    }
    return sodiumP;
  }

  function b64dec(s) {
    var bin = atob(String(s).replace(/-/g, '+').replace(/_/g, '/').replace(/\s/g, ''));
    var u = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
    return u;
  }
  function b64enc(u) { var s = ''; for (var i = 0; i < u.length; i++) s += String.fromCharCode(u[i]); return btoa(s); }
  function read(f, a, b) { return f.slice(a, b).arrayBuffer().then(function (x) { return new Uint8Array(x); }); }
  function u32(u, o) { return new DataView(u.buffer, u.byteOffset, u.byteLength).getUint32(o, true); }

  // 鍵ペアはこのアプリの保存領域に置く（ホーム画面のアプリとSafariのタブでは別になる）
  function getKey() {
    return sodium().then(function (na) {
      var saved = null;
      try { saved = JSON.parse(localStorage.getItem(KEY_STORE)); } catch (e) {}
      if (saved && saved.pk && saved.sk) return { publicKey: b64dec(saved.pk), privateKey: b64dec(saved.sk) };
      var kp = na.crypto_box_keypair();
      localStorage.setItem(KEY_STORE, JSON.stringify({ pk: b64enc(kp.publicKey), sk: b64enc(kp.privateKey) }));
      if (navigator.storage && navigator.storage.persist) navigator.storage.persist().catch(function () {});
      return { publicKey: kp.publicKey, privateKey: kp.privateKey };
    });
  }
  function publicKeyText() { return getKey().then(function (k) { return b64enc(k.publicKey); }); }

  function isMav(f) {
    return read(f, 0, 8).then(function (u) {
      if (u.length < 8) return false;
      for (var i = 0; i < 8; i++) if (u[i] !== MAGIC[i]) return false;
      return true;
    }).catch(function () { return false; });
  }

  function fail(code) { var e = new Error(code); e.code = code; throw e; }

  // 復号してMP4のBlobを返す。区切りごとに認証し、通らなければ何も返さない。
  function open(f, onProgress) {
    var na, key, H, K, hdr, keys, aad;
    return Promise.all([sodium(), getKey(), read(f, 0, 12)]).then(function (r) {
      na = r[0]; key = r[1];
      var pre = r[2];
      if (pre.length < 12) fail('broken');
      for (var i = 0; i < 8; i++) if (pre[i] !== MAGIC[i]) fail('notmav');
      H = u32(pre, 8);
      if (16 + H > f.size) fail('broken');
      return read(f, 0, 16 + H);
    }).then(function (head) {
      hdr = JSON.parse(new TextDecoder().decode(head.subarray(12, 12 + H)));
      K = u32(head, 12 + H);
      if (hdr.v !== 1) fail('version');
      return Promise.all([crypto.subtle.digest('SHA-256', head.slice(0, 12 + H)), read(f, 16 + H, 16 + H + K)]);
    }).then(function (r) {
      aad = new Uint8Array(r[0]);
      keys = JSON.parse(new TextDecoder().decode(r[1])).keys || [];
      var pk = key.publicKey;
      var ids = [na.crypto_generichash(16, pk), na.crypto_generichash(32, pk).subarray(0, 16), na.crypto_generichash(64, pk).subarray(0, 16)]
        .map(function (x) { return na.to_hex(x); });
      var row = keys.filter(function (k) { return ids.indexOf(String(k.id).toLowerCase()) >= 0; })[0];
      if (!row) fail('nokey');
      var vk;
      try { vk = na.crypto_box_seal_open(b64dec(row.box), pk, key.privateKey); } catch (e) { fail('nokey'); }
      var chunk = hdr.chunk, size = hdr.size;
      if (!(chunk >= 65536 && chunk <= 4194304 && (chunk & (chunk - 1)) === 0)) fail('broken');
      if (!(size >= 0 && Math.floor(size) === size)) fail('broken');
      var n = Math.max(1, Math.ceil(size / chunk));
      var base = 16 + H + K;
      if (f.size !== base + size + n * 16) fail('broken');
      var nb = b64dec(hdr.nonce);
      if (nb.length !== 16) fail('broken');
      var parts = [];
      function step(i) {
        if (i >= n) return Promise.resolve();
        var len = Math.min(chunk, size - i * chunk) + 16;
        var start = base + i * (chunk + 16);
        return read(f, start, start + len).then(function (c) {
          var nonce = new Uint8Array(24); nonce.set(nb, 0);
          new DataView(nonce.buffer).setUint32(16, i >>> 0, true);
          new DataView(nonce.buffer).setUint32(20, Math.floor(i / 4294967296), true);
          var pt;
          try { pt = na.crypto_aead_xchacha20poly1305_ietf_decrypt(null, c, aad, nonce, vk); } catch (e) { fail('broken'); }
          parts.push(pt);
          if (onProgress) onProgress((i + 1) / n);
          return step(i + 1);
        });
      }
      return step(0).then(function () {
        return { blob: new Blob(parts, { type: 'video/mp4' }), meta: hdr.meta || {}, media: hdr.media };
      });
    });
  }

  return { isMav: isMav, open: open, publicKeyText: publicKeyText, sodium: sodium };
})();
