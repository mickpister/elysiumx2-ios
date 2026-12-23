"use strict";
(() => {
  // node_modules/@noble/hashes/utils.js
  function isBytes(a) {
    return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array" && "BYTES_PER_ELEMENT" in a && a.BYTES_PER_ELEMENT === 1;
  }
  var atitle = (title) => title ? `"${title}" ` : "";
  var hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
  function anumber(n, title = "") {
    if (typeof n !== "number")
      throw new TypeError(atitle(title) + "expected number, got " + typeof n);
    if (!Number.isSafeInteger(n) || n < 0)
      throw new RangeError(atitle(title) + "expected integer >= 0, got " + n);
    return n;
  }
  function _checkOutputLength(length, title = "outputLen") {
    anumber(length, title);
    if (length >= 2 ** 29)
      throw new RangeError(atitle(title) + "expected fewer than 2^29 bytes");
    return length;
  }
  function abool(value, title = "") {
    if (typeof value !== "boolean")
      throw new TypeError(atitle(title) + "expected boolean, got type=" + typeof value);
    return value;
  }
  function abytes(value, length, title = "") {
    if (isBytes(value) && (length === void 0 || value.length === length))
      return value;
    if (length !== void 0)
      anumber(length, "length");
    const bytes = isBytes(value);
    const ofLen = length !== void 0 ? ` of length ${length}` : "";
    const got = bytes ? `length=${value.length}` : `type=${typeof value}`;
    const message = atitle(title) + "expected Uint8Array" + ofLen + ", got " + got;
    if (!bytes)
      throw new TypeError(message);
    throw new RangeError(message);
  }
  function ahash(h) {
    if (typeof h !== "function" || typeof h.create !== "function")
      throw new TypeError("expected hash wrapped by utils.createHasher");
    if (Object.prototype.hasOwnProperty.call(h, "tupleMode") && h.tupleMode)
      throw new TypeError("expected a byte-stream hash");
    anumber(h.outputLen);
    anumber(h.blockLen);
    if (h.outputLen < 1 || h.blockLen < 1)
      throw new Error("hash blockLen / outputLen must be >= 1");
  }
  var aobject = (value, label) => {
    if (value === null || typeof value !== "object" || Array.isArray(value) || Object.prototype.toString.call(value) !== "[object Object]")
      throw new TypeError(atitle(label === "object" ? "" : label) + "expected object, got type=" + typeof value);
  };
  var aopts = (value, label) => {
    aobject(value, label);
    if (ArrayBuffer.isView(value))
      throw new TypeError(`"${label}" expected object, got ArrayBuffer view`);
    if (hasOwn(value, "__proto__"))
      throw new TypeError(`"${label}.__proto__" is not allowed`);
  };
  function aexists(instance, checkFinished = true) {
    if (checkFinished !== true && checkFinished !== false)
      throw new TypeError('"checkFinished" expected boolean, got type=' + typeof checkFinished);
    if (instance.destroyed)
      throw new Error("hash was destroyed");
    if (checkFinished && instance.finished)
      throw new Error("digest() was already called");
  }
  function aoutput(out, instance) {
    abytes(out, void 0, "output");
    const min = instance.outputLen;
    if (!(out.length >= min)) {
      throw new RangeError('"output" expected length >= ' + min);
    }
  }
  function _i32(arr) {
    return new Int32Array(arr.buffer, arr.byteOffset, Math.floor(arr.byteLength / 4));
  }
  function clean(...arrays) {
    for (let i = 0; i < arrays.length; i++) {
      arrays[i].fill(0);
    }
  }
  var isLE = /* @__PURE__ */ (() => new Uint8Array(new Uint32Array([287454020]).buffer)[0] === 68)();
  function byteSwap(word) {
    return word << 24 & 4278190080 | word << 8 & 16711680 | word >>> 8 & 65280 | word >>> 24 & 255;
  }
  function byteSwap32(arr) {
    for (let i = 0; i < arr.length; i++) {
      arr[i] = byteSwap(arr[i]);
    }
    return arr;
  }
  var swap32IfBE = isLE ? (u) => u : byteSwap32;
  var hasHexBuiltin = /* @__PURE__ */ (() => (
    // @ts-ignore
    typeof Uint8Array.from([]).toHex === "function" && typeof Uint8Array.fromHex === "function"
  ))();
  var hexes = /* @__PURE__ */ Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));
  function bytesToHex(bytes) {
    abytes(bytes);
    if (hasHexBuiltin)
      return bytes.toHex();
    const batch = [];
    let hex2 = "";
    for (const byte of bytes) {
      batch.push(hexes[byte]);
      if (batch.length === 4096) {
        hex2 += batch.join("");
        batch.length = 0;
      }
    }
    return hex2 + batch.join("");
  }
  function concatBytes(...arrays) {
    let sum = 0;
    for (let i = 0; i < arrays.length; i++) {
      const a = arrays[i];
      abytes(a);
      sum += a.length;
    }
    const res = new Uint8Array(sum);
    for (let i = 0, pad = 0; i < arrays.length; i++) {
      const a = arrays[i];
      res.set(a, pad);
      pad += a.length;
    }
    return res;
  }
  function checkOpts(defaults, opts, title = "opts", keys = []) {
    aopts(defaults, "defaults");
    if (opts !== void 0)
      aopts(opts, title);
    const merged = Object.assign(/* @__PURE__ */ Object.create(null), defaults, opts);
    if (opts === void 0)
      return merged;
    const proto = Object.getPrototypeOf(opts);
    if ((proto === Object.prototype || proto === null) && Object.getOwnPropertyNames(opts).length === Object.keys(opts).length)
      return merged;
    for (const k of keys.concat(Object.keys(defaults))) {
      if (hasOwn(opts, k)) {
        if (!Object.prototype.propertyIsEnumerable.call(opts, k))
          merged[k] = opts[k];
      } else if (k in opts) {
        for (let p = proto; p !== null; p = Object.getPrototypeOf(p)) {
          if (!hasOwn(p, k))
            continue;
          if (p === Object.prototype)
            break;
          throw new TypeError(`"${k}" option must be an own property`);
        }
      }
    }
    return merged;
  }
  function _hashOnce(hash, message) {
    try {
      _checkOutputLength(hash.outputLen);
      return hash.update(message).digest();
    } catch (error) {
      hash.destroy();
      throw error;
    }
  }
  function _digestOutput(hash) {
    let out;
    try {
      out = new Uint8Array(_checkOutputLength(hash.outputLen));
      hash.digestInto(out);
      return out;
    } catch (error) {
      if (out)
        clean(out);
      hash.destroy();
      throw error;
    }
  }
  function _wrapShortHash(stateful, maxLen, direct, onlyDefaultOpts = false) {
    const U8_PROTOTYPE = Uint8Array.prototype;
    const GET_PROTOTYPE = Object.getPrototypeOf;
    const IS_VIEW = ArrayBuffer.isView;
    const HAS_OWN = Object.prototype.hasOwnProperty;
    const GET_TAG = Object.getOwnPropertyDescriptor(GET_PROTOTYPE(U8_PROTOTYPE), Symbol.toStringTag).get;
    const oneShot = (msg, opts) => (
      // These intrinsic checks cannot invoke input-controlled code: Proxies fail isView before
      // getPrototypeOf, while subclasses, Buffer, cross-realm views, and forged metadata stay on the
      // stateful path. Passing all checks guarantees a plain Uint8Array, so abytes(msg) is skipped.
      onlyDefaultOpts && opts !== void 0 || !IS_VIEW(msg) || GET_PROTOTYPE(msg) !== U8_PROTOTYPE || GET_TAG.call(msg) !== "Uint8Array" || HAS_OWN.call(msg, "length") || HAS_OWN.call(msg, "buffer") || HAS_OWN.call(msg, "byteOffset") || HAS_OWN.call(msg, "byteLength") || msg.length > maxLen ? stateful(msg, opts) : direct(msg, msg.length)
    );
    return Object.freeze(Object.assign(oneShot, stateful));
  }
  function _initHasher(hashC, hashCons, info) {
    const tmp = hashCons(void 0);
    hashC.outputLen = tmp.outputLen;
    hashC.blockLen = tmp.blockLen;
    hashC.canXOF = tmp.canXOF;
    hashC.create = (opts) => hashCons(opts);
    if (info)
      Object.assign(hashC, info);
    return Object.freeze(hashC);
  }
  function _createHasher(hashCons, info) {
    const hashC = (msg, opts) => {
      const h = hashCons(opts);
      try {
        return h.update(msg).digest();
      } catch (error) {
        h.destroy();
        throw error;
      }
    };
    return _initHasher(hashC, hashCons, info);
  }
  function _createXOFHasher(hashCons, info) {
    const hashC = (msg, opts) => _hashOnce(hashCons(opts), msg);
    return _initHasher(hashC, hashCons, info);
  }
  function randomBytes(bytesLength = 32) {
    anumber(bytesLength, "bytesLength");
    const cr = typeof globalThis === "object" ? globalThis.crypto : null;
    if (typeof cr?.getRandomValues !== "function")
      throw new Error("crypto.getRandomValues must be defined");
    if (bytesLength > 65536)
      throw new RangeError(`"bytesLength" expected <= 65536, got ${bytesLength}`);
    return cr.getRandomValues(new Uint8Array(bytesLength));
  }
  var oidNist = (suffix) => ({
    // Current NIST hashAlgs suffixes used here fit in one DER subidentifier octet.
    // Larger suffix values would need base-128 OID encoding and a different length byte.
    oid: Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2, suffix])
  });

  // node_modules/@noble/hashes/sha3.js
  var SHA3_IOTA = /* @__PURE__ */ (() => {
    const t = new Int32Array(48);
    for (let round = 0, R = 1; round < 24; round++) {
      for (let j = 0; j < 7; j++) {
        R = (R << 1 ^ (R >> 7) * 113) & 255;
        if (R & 2) {
          if (j === 0)
            t[round] ^= 1;
          else
            t[round + 24] ^= 1 << (1 << j - 1) - 1;
        }
      }
    }
    return t;
  })();
  var rotl = (x, s) => x << s | x >>> 32 - s;
  function _keccakP1600BI(s, t, rounds = 24) {
    let v;
    let c0, c1, c2, c3, c4;
    let c5, c6, c7, c8, c9;
    let d0, d1, d2, d3, d4;
    let d5, d6, d7, d8, d9;
    let e0, e1, e2, e3, e4;
    c0 = s[0] ^ s[10] ^ s[20] ^ s[30] ^ s[40];
    c1 = s[1] ^ s[11] ^ s[21] ^ s[31] ^ s[41];
    c2 = s[2] ^ s[12] ^ s[22] ^ s[32] ^ s[42];
    c3 = s[3] ^ s[13] ^ s[23] ^ s[33] ^ s[43];
    c4 = s[4] ^ s[14] ^ s[24] ^ s[34] ^ s[44];
    c5 = s[5] ^ s[15] ^ s[25] ^ s[35] ^ s[45];
    c6 = s[6] ^ s[16] ^ s[26] ^ s[36] ^ s[46];
    c7 = s[7] ^ s[17] ^ s[27] ^ s[37] ^ s[47];
    c8 = s[8] ^ s[18] ^ s[28] ^ s[38] ^ s[48];
    c9 = s[9] ^ s[19] ^ s[29] ^ s[39] ^ s[49];
    const start = 24 - rounds;
    for (let round = start & ~1; round < 24; round++) {
      if (round < start)
        t.set(s);
      else {
        const a = s, b = t;
        d0 = rotl(c3, 1) ^ c8;
        d1 = c2 ^ c9;
        d2 = rotl(c5, 1) ^ c0;
        d3 = c4 ^ c1;
        d4 = rotl(c7, 1) ^ c2;
        d5 = c6 ^ c3;
        d6 = rotl(c9, 1) ^ c4;
        d7 = c8 ^ c5;
        d8 = rotl(c1, 1) ^ c6;
        d9 = c0 ^ c7;
        e0 = a[0] ^ d0;
        e1 = rotl(a[12] ^ d2, 22);
        e2 = rotl(a[25] ^ d5, 22);
        e3 = rotl(a[37] ^ d7, 11);
        e4 = rotl(a[48] ^ d8, 7);
        v = e0 ^ e1 & e2 ^ SHA3_IOTA[round];
        b[0] = v;
        c0 = v;
        v = e1 ^ ~e2 & e3;
        b[2] = v;
        c2 = v;
        v = ~e2 ^ (e3 | e4);
        b[4] = v;
        c4 = v;
        v = e3 ^ e4 & e0;
        b[6] = v;
        c6 = v;
        v = e4 ^ (e0 | e1);
        b[8] = v;
        c8 = v;
        e0 = rotl(a[6] ^ d6, 14);
        e1 = rotl(a[18] ^ d8, 10);
        e2 = rotl(a[21] ^ d1, 2);
        e3 = rotl(a[33] ^ d3, 23);
        e4 = rotl(a[45] ^ d5, 31);
        v = e0 ^ e1 & e2;
        b[10] = v;
        c0 ^= v;
        v = e1 ^ (e2 | e3);
        b[12] = v;
        c2 ^= v;
        v = e2 ^ (~e3 | e4);
        b[14] = v;
        c4 ^= v;
        v = e3 ^ e4 & e0;
        b[16] = v;
        c6 ^= v;
        v = e4 ^ (e0 | e1);
        b[18] = v;
        c8 ^= v;
        e0 = rotl(a[3] ^ d3, 1);
        e1 = rotl(a[14] ^ d4, 3);
        e2 = rotl(a[27] ^ d7, 13);
        e3 = rotl(a[38] ^ d8, 4);
        e4 = rotl(a[40] ^ d0, 9);
        v = e0 ^ e1 & e2;
        b[20] = v;
        c0 ^= v;
        v = e1 ^ (e2 | e3);
        b[22] = v;
        c2 ^= v;
        v = e2 ^ e3 & e4;
        b[24] = v;
        c4 ^= v;
        v = e3 ^ (e4 | ~e0);
        b[26] = v;
        c6 ^= v;
        v = e4 ^ (e0 | e1);
        b[28] = v;
        c8 ^= v;
        e0 = rotl(a[9] ^ d9, 14);
        e1 = rotl(a[10] ^ d0, 18);
        e2 = rotl(a[22] ^ d2, 5);
        e3 = rotl(a[35] ^ d5, 8);
        e4 = rotl(a[46] ^ d6, 28);
        v = e0 ^ (e1 | e2);
        b[30] = v;
        c0 ^= v;
        v = e1 ^ e2 & ~e3;
        b[32] = v;
        c2 ^= v;
        v = e2 ^ e3 & e4;
        b[34] = v;
        c4 ^= v;
        v = e3 ^ (e4 | e0);
        b[36] = v;
        c6 ^= v;
        v = e4 ^ e0 & e1;
        b[38] = v;
        c8 ^= v;
        e0 = rotl(a[4] ^ d4, 31);
        e1 = rotl(a[17] ^ d7, 28);
        e2 = rotl(a[29] ^ d9, 20);
        e3 = rotl(a[31] ^ d1, 21);
        e4 = rotl(a[42] ^ d2, 1);
        v = e0 ^ e1 & e2;
        b[40] = v;
        c0 ^= v;
        v = e1 ^ (e2 | ~e3);
        b[42] = v;
        c2 ^= v;
        v = e2 ^ (e3 | e4);
        b[44] = v;
        c4 ^= v;
        v = e3 ^ e4 & e0;
        b[46] = v;
        c6 ^= v;
        v = e4 ^ (e0 | e1);
        b[48] = v;
        c8 ^= v;
        e0 = a[1] ^ d1;
        e1 = rotl(a[13] ^ d3, 22);
        e2 = rotl(a[24] ^ d4, 21);
        e3 = rotl(a[36] ^ d6, 10);
        e4 = rotl(a[49] ^ d9, 7);
        v = e0 ^ e1 & e2 ^ SHA3_IOTA[round + 24];
        b[1] = v;
        c1 = v;
        v = e1 ^ ~e2 & e3;
        b[3] = v;
        c3 = v;
        v = ~e2 ^ (e3 | e4);
        b[5] = v;
        c5 = v;
        v = e3 ^ e4 & e0;
        b[7] = v;
        c7 = v;
        v = e4 ^ (e0 | e1);
        b[9] = v;
        c9 = v;
        e0 = rotl(a[7] ^ d7, 14);
        e1 = rotl(a[19] ^ d9, 10);
        e2 = rotl(a[20] ^ d0, 1);
        e3 = rotl(a[32] ^ d2, 22);
        e4 = rotl(a[44] ^ d4, 30);
        v = e0 ^ e1 & e2;
        b[11] = v;
        c1 ^= v;
        v = e1 ^ (e2 | e3);
        b[13] = v;
        c3 ^= v;
        v = e2 ^ (~e3 | e4);
        b[15] = v;
        c5 ^= v;
        v = e3 ^ e4 & e0;
        b[17] = v;
        c7 ^= v;
        v = e4 ^ (e0 | e1);
        b[19] = v;
        c9 ^= v;
        e0 = a[2] ^ d2;
        e1 = rotl(a[15] ^ d5, 3);
        e2 = rotl(a[26] ^ d6, 12);
        e3 = rotl(a[39] ^ d9, 4);
        e4 = rotl(a[41] ^ d1, 9);
        v = e0 ^ e1 & e2;
        b[21] = v;
        c1 ^= v;
        v = e1 ^ (e2 | e3);
        b[23] = v;
        c3 ^= v;
        v = e2 ^ e3 & e4;
        b[25] = v;
        c5 ^= v;
        v = e3 ^ (e4 | ~e0);
        b[27] = v;
        c7 ^= v;
        v = e4 ^ (e0 | e1);
        b[29] = v;
        c9 ^= v;
        e0 = rotl(a[8] ^ d8, 13);
        e1 = rotl(a[11] ^ d1, 18);
        e2 = rotl(a[23] ^ d3, 5);
        e3 = rotl(a[34] ^ d4, 7);
        e4 = rotl(a[47] ^ d7, 28);
        v = e0 ^ (e1 | e2);
        b[31] = v;
        c1 ^= v;
        v = e1 ^ e2 & ~e3;
        b[33] = v;
        c3 ^= v;
        v = e2 ^ e3 & e4;
        b[35] = v;
        c5 ^= v;
        v = e3 ^ (e4 | e0);
        b[37] = v;
        c7 ^= v;
        v = e4 ^ e0 & e1;
        b[39] = v;
        c9 ^= v;
        e0 = rotl(a[5] ^ d5, 31);
        e1 = rotl(a[16] ^ d6, 27);
        e2 = rotl(a[28] ^ d8, 19);
        e3 = rotl(a[30] ^ d0, 20);
        e4 = rotl(a[43] ^ d3, 1);
        v = e0 ^ e1 & e2;
        b[41] = v;
        c1 ^= v;
        v = e1 ^ (e2 | ~e3);
        b[43] = v;
        c3 ^= v;
        v = e2 ^ (e3 | e4);
        b[45] = v;
        c5 ^= v;
        v = e3 ^ e4 & e0;
        b[47] = v;
        c7 ^= v;
        v = e4 ^ (e0 | e1);
        b[49] = v;
        c9 ^= v;
      }
      round++;
      {
        const a = t, b = s;
        d0 = rotl(c3, 1) ^ c8;
        d1 = c2 ^ c9;
        d2 = rotl(c5, 1) ^ c0;
        d3 = c4 ^ c1;
        d4 = rotl(c7, 1) ^ c2;
        d5 = c6 ^ c3;
        d6 = rotl(c9, 1) ^ c4;
        d7 = c8 ^ c5;
        d8 = rotl(c1, 1) ^ c6;
        d9 = c0 ^ c7;
        e0 = a[0] ^ d0;
        e1 = rotl(a[12] ^ d2, 22);
        e2 = rotl(a[25] ^ d5, 22);
        e3 = rotl(a[37] ^ d7, 11);
        e4 = rotl(a[48] ^ d8, 7);
        v = e0 ^ e1 & e2 ^ SHA3_IOTA[round];
        b[0] = v;
        c0 = v;
        v = e1 ^ ~e2 & e3;
        b[2] = v;
        c2 = v;
        v = ~e2 ^ (e3 | e4);
        b[4] = v;
        c4 = v;
        v = e3 ^ e4 & e0;
        b[6] = v;
        c6 = v;
        v = e4 ^ (e0 | e1);
        b[8] = v;
        c8 = v;
        e0 = rotl(a[6] ^ d6, 14);
        e1 = rotl(a[18] ^ d8, 10);
        e2 = rotl(a[21] ^ d1, 2);
        e3 = rotl(a[33] ^ d3, 23);
        e4 = rotl(a[45] ^ d5, 31);
        v = e0 ^ e1 & e2;
        b[10] = v;
        c0 ^= v;
        v = e1 ^ (e2 | e3);
        b[12] = v;
        c2 ^= v;
        v = e2 ^ (~e3 | e4);
        b[14] = v;
        c4 ^= v;
        v = e3 ^ e4 & e0;
        b[16] = v;
        c6 ^= v;
        v = e4 ^ (e0 | e1);
        b[18] = v;
        c8 ^= v;
        e0 = rotl(a[3] ^ d3, 1);
        e1 = rotl(a[14] ^ d4, 3);
        e2 = rotl(a[27] ^ d7, 13);
        e3 = rotl(a[38] ^ d8, 4);
        e4 = rotl(a[40] ^ d0, 9);
        v = e0 ^ e1 & e2;
        b[20] = v;
        c0 ^= v;
        v = e1 ^ (e2 | e3);
        b[22] = v;
        c2 ^= v;
        v = e2 ^ e3 & e4;
        b[24] = v;
        c4 ^= v;
        v = e3 ^ (e4 | ~e0);
        b[26] = v;
        c6 ^= v;
        v = e4 ^ (e0 | e1);
        b[28] = v;
        c8 ^= v;
        e0 = rotl(a[9] ^ d9, 14);
        e1 = rotl(a[10] ^ d0, 18);
        e2 = rotl(a[22] ^ d2, 5);
        e3 = rotl(a[35] ^ d5, 8);
        e4 = rotl(a[46] ^ d6, 28);
        v = e0 ^ (e1 | e2);
        b[30] = v;
        c0 ^= v;
        v = e1 ^ e2 & ~e3;
        b[32] = v;
        c2 ^= v;
        v = e2 ^ e3 & e4;
        b[34] = v;
        c4 ^= v;
        v = e3 ^ (e4 | e0);
        b[36] = v;
        c6 ^= v;
        v = e4 ^ e0 & e1;
        b[38] = v;
        c8 ^= v;
        e0 = rotl(a[4] ^ d4, 31);
        e1 = rotl(a[17] ^ d7, 28);
        e2 = rotl(a[29] ^ d9, 20);
        e3 = rotl(a[31] ^ d1, 21);
        e4 = rotl(a[42] ^ d2, 1);
        v = e0 ^ e1 & e2;
        b[40] = v;
        c0 ^= v;
        v = e1 ^ (e2 | ~e3);
        b[42] = v;
        c2 ^= v;
        v = e2 ^ (e3 | e4);
        b[44] = v;
        c4 ^= v;
        v = e3 ^ e4 & e0;
        b[46] = v;
        c6 ^= v;
        v = e4 ^ (e0 | e1);
        b[48] = v;
        c8 ^= v;
        e0 = a[1] ^ d1;
        e1 = rotl(a[13] ^ d3, 22);
        e2 = rotl(a[24] ^ d4, 21);
        e3 = rotl(a[36] ^ d6, 10);
        e4 = rotl(a[49] ^ d9, 7);
        v = e0 ^ e1 & e2 ^ SHA3_IOTA[round + 24];
        b[1] = v;
        c1 = v;
        v = e1 ^ ~e2 & e3;
        b[3] = v;
        c3 = v;
        v = ~e2 ^ (e3 | e4);
        b[5] = v;
        c5 = v;
        v = e3 ^ e4 & e0;
        b[7] = v;
        c7 = v;
        v = e4 ^ (e0 | e1);
        b[9] = v;
        c9 = v;
        e0 = rotl(a[7] ^ d7, 14);
        e1 = rotl(a[19] ^ d9, 10);
        e2 = rotl(a[20] ^ d0, 1);
        e3 = rotl(a[32] ^ d2, 22);
        e4 = rotl(a[44] ^ d4, 30);
        v = e0 ^ e1 & e2;
        b[11] = v;
        c1 ^= v;
        v = e1 ^ (e2 | e3);
        b[13] = v;
        c3 ^= v;
        v = e2 ^ (~e3 | e4);
        b[15] = v;
        c5 ^= v;
        v = e3 ^ e4 & e0;
        b[17] = v;
        c7 ^= v;
        v = e4 ^ (e0 | e1);
        b[19] = v;
        c9 ^= v;
        e0 = a[2] ^ d2;
        e1 = rotl(a[15] ^ d5, 3);
        e2 = rotl(a[26] ^ d6, 12);
        e3 = rotl(a[39] ^ d9, 4);
        e4 = rotl(a[41] ^ d1, 9);
        v = e0 ^ e1 & e2;
        b[21] = v;
        c1 ^= v;
        v = e1 ^ (e2 | e3);
        b[23] = v;
        c3 ^= v;
        v = e2 ^ e3 & e4;
        b[25] = v;
        c5 ^= v;
        v = e3 ^ (e4 | ~e0);
        b[27] = v;
        c7 ^= v;
        v = e4 ^ (e0 | e1);
        b[29] = v;
        c9 ^= v;
        e0 = rotl(a[8] ^ d8, 13);
        e1 = rotl(a[11] ^ d1, 18);
        e2 = rotl(a[23] ^ d3, 5);
        e3 = rotl(a[34] ^ d4, 7);
        e4 = rotl(a[47] ^ d7, 28);
        v = e0 ^ (e1 | e2);
        b[31] = v;
        c1 ^= v;
        v = e1 ^ e2 & ~e3;
        b[33] = v;
        c3 ^= v;
        v = e2 ^ e3 & e4;
        b[35] = v;
        c5 ^= v;
        v = e3 ^ (e4 | e0);
        b[37] = v;
        c7 ^= v;
        v = e4 ^ e0 & e1;
        b[39] = v;
        c9 ^= v;
        e0 = rotl(a[5] ^ d5, 31);
        e1 = rotl(a[16] ^ d6, 27);
        e2 = rotl(a[28] ^ d8, 19);
        e3 = rotl(a[30] ^ d0, 20);
        e4 = rotl(a[43] ^ d3, 1);
        v = e0 ^ e1 & e2;
        b[41] = v;
        c1 ^= v;
        v = e1 ^ (e2 | ~e3);
        b[43] = v;
        c3 ^= v;
        v = e2 ^ (e3 | e4);
        b[45] = v;
        c5 ^= v;
        v = e3 ^ e4 & e0;
        b[47] = v;
        c7 ^= v;
        v = e4 ^ (e0 | e1);
        b[49] = v;
        c9 ^= v;
      }
    }
  }
  function unshuffle32(x) {
    let t = (x ^ x >>> 1) & 572662306;
    x ^= t ^ t << 1;
    t = (x ^ x >>> 2) & 202116108;
    x ^= t ^ t << 2;
    t = (x ^ x >>> 4) & 15728880;
    x ^= t ^ t << 4;
    t = (x ^ x >>> 8) & 65280;
    return x ^ t ^ t << 8;
  }
  function shuffle32(x) {
    let t = (x ^ x >>> 8) & 65280;
    x ^= t ^ t << 8;
    t = (x ^ x >>> 4) & 15728880;
    x ^= t ^ t << 4;
    t = (x ^ x >>> 2) & 202116108;
    x ^= t ^ t << 2;
    t = (x ^ x >>> 1) & 572662306;
    return x ^ t ^ t << 1;
  }
  function toBI(s, words) {
    for (let i = 0; i < words; i += 2) {
      const lo = unshuffle32(s[i]);
      const hi = unshuffle32(s[i + 1]);
      s[i] = lo & 65535 | hi << 16;
      s[i + 1] = lo >>> 16 | hi & 4294901760;
    }
  }
  function fromBI(s, words) {
    for (let i = 0; i < words; i += 2) {
      const ev = s[i];
      const od = s[i + 1];
      s[i] = shuffle32(ev & 65535 | od << 16);
      s[i + 1] = shuffle32(ev >>> 16 | od & 4294901760);
    }
  }
  function flipLC(s) {
    s[2] = ~s[2];
    s[3] = ~s[3];
    s[14] = ~s[14];
    s[15] = ~s[15];
    s[16] = ~s[16];
    s[17] = ~s[17];
    s[28] = ~s[28];
    s[29] = ~s[29];
    s[34] = ~s[34];
    s[35] = ~s[35];
    s[44] = ~s[44];
    s[45] = ~s[45];
  }
  var SHA3_SCRATCH = /* @__PURE__ */ new Int32Array(50);
  function wipeScratch() {
    for (let i = 0; i < 50; i++)
      SHA3_SCRATCH[i] = 0;
  }
  function keccakP1600(s, rounds) {
    toBI(s, 50);
    flipLC(s);
    _keccakP1600BI(s, SHA3_SCRATCH, rounds);
    flipLC(s);
    fromBI(s, 50);
    wipeScratch();
  }
  function absorbBlocksBI(s, data, offset, blocks, rateWords, rounds) {
    toBI(s, 50);
    flipLC(s);
    for (let b = 0; b < blocks; b++, offset += rateWords) {
      for (let i = 0; i < rateWords; i += 2) {
        const lo = unshuffle32(data[offset + i]);
        const hi = unshuffle32(data[offset + i + 1]);
        s[i] ^= lo & 65535 | hi << 16;
        s[i + 1] ^= lo >>> 16 | hi & 4294901760;
      }
      _keccakP1600BI(s, SHA3_SCRATCH, rounds);
    }
    flipLC(s);
    fromBI(s, 50);
    wipeScratch();
  }
  var setBytes = Uint8Array.prototype.set;
  var checkRounds = (rounds) => {
    anumber(rounds, "rounds");
    if (rounds < 1 || rounds > 24)
      throw new Error('"rounds" expected integer 1..24');
  };
  var Keccak = class _Keccak {
    state;
    pos = 0;
    posOut = 0;
    finished = false;
    state32;
    // Int32Array view of `stateI32Src` (normally `state32`) that the permutation runs on.
    stateI32;
    stateI32Src;
    destroyed = false;
    blockLen;
    suffix;
    outputLen;
    canXOF;
    enableXOF = false;
    rounds;
    // NOTE: we accept arguments in bytes instead of bits here.
    constructor(blockLen, suffix, outputLen, enableXOF = false, rounds = 24) {
      anumber(blockLen, "blockLen");
      anumber(suffix, "suffix");
      anumber(rounds, "rounds");
      abool(enableXOF, "enableXOF");
      this.blockLen = blockLen;
      this.suffix = suffix;
      this.outputLen = outputLen;
      this.enableXOF = enableXOF;
      this.canXOF = enableXOF;
      this.rounds = rounds;
      anumber(outputLen, "outputLen");
      if (!(0 < blockLen && blockLen < 200))
        throw new Error('"blockLen" must be 1..199');
      const buffer = new ArrayBuffer(200);
      this.state = new Uint8Array(buffer);
      this.state32 = this.stateI32Src = new Uint32Array(buffer);
      this.stateI32 = new Int32Array(buffer);
    }
    clone() {
      return this._cloneInto();
    }
    keccak() {
      const { state32, rounds } = this;
      if (this.stateI32Src !== state32) {
        this.stateI32 = _i32(state32);
        this.stateI32Src = state32;
      }
      checkRounds(rounds);
      swap32IfBE(state32);
      keccakP1600(this.stateI32, rounds);
      swap32IfBE(state32);
      this.posOut = 0;
      this.pos = 0;
    }
    update(data) {
      aexists(this);
      abytes(data);
      const { blockLen, state, state32 } = this;
      const len = data.length;
      const canUseI32 = blockLen % 4 === 0 && data.byteOffset % 4 === 0;
      const blockLen32 = blockLen >>> 2;
      const dataI32 = canUseI32 && len >= blockLen ? _i32(data) : void 0;
      const canBatchBI = isLE && blockLen % 8 === 0 && this.keccak === _Keccak.prototype.keccak;
      for (let pos = 0; pos < len; ) {
        if (dataI32 !== void 0 && this.pos === 0 && pos % 4 === 0 && len - pos >= blockLen) {
          if (this.stateI32Src !== state32) {
            this.stateI32 = _i32(state32);
            this.stateI32Src = state32;
          }
          const stateI32 = this.stateI32;
          const blocks = Math.floor((len - pos) / blockLen);
          if (canBatchBI && blocks >= 2) {
            checkRounds(this.rounds);
            absorbBlocksBI(stateI32, dataI32, pos / 4, blocks, blockLen32, this.rounds);
            pos += blocks * blockLen;
            this.posOut = 0;
            continue;
          }
          for (let i = 0, o = pos / 4; i < blockLen32; i++)
            stateI32[i] ^= dataI32[o + i];
          pos += blockLen;
          this.pos = blockLen;
          this.keccak();
          continue;
        }
        const take = Math.min(blockLen - this.pos, len - pos);
        for (let i = 0; i < take; i++)
          state[this.pos++] ^= data[pos++];
        if (this.pos === blockLen)
          this.keccak();
      }
      return this;
    }
    finish() {
      if (this.finished)
        return;
      this.finished = true;
      const { state, suffix, pos, blockLen } = this;
      state[pos] ^= suffix;
      if ((suffix & 128) !== 0 && pos === blockLen - 1)
        this.keccak();
      state[blockLen - 1] ^= 128;
      this.keccak();
    }
    writeInto(out, length) {
      aexists(this, false);
      abytes(out);
      this.finish();
      const bufferOut = this.state;
      const { blockLen } = this;
      for (let pos = 0, len = length ?? out.length; pos < len; ) {
        if (this.posOut >= blockLen)
          this.keccak();
        const take = Math.min(blockLen - this.posOut, len - pos);
        setBytes.call(out, bufferOut.subarray(this.posOut, this.posOut + take), pos);
        this.posOut += take;
        pos += take;
      }
      return out;
    }
    xofInto(out) {
      if (!this.enableXOF)
        throw new Error("XOF is not enabled");
      return this.writeInto(out);
    }
    xof(bytes) {
      return this.xofInto(new Uint8Array(_checkOutputLength(bytes, "bytes")));
    }
    digestInto(out) {
      aoutput(out, this);
      if (this.finished)
        throw new Error("digest() was already called");
      this.writeInto(out, this.outputLen);
      this.destroy();
    }
    digest() {
      aexists(this);
      return _digestOutput(this);
    }
    destroy() {
      this.destroyed = true;
      this.state.fill(0);
    }
    _cloneInto(to) {
      const { blockLen, suffix, outputLen, rounds, enableXOF } = this;
      to ||= new _Keccak(blockLen, suffix, outputLen, enableXOF, rounds);
      to.blockLen = blockLen;
      to.state32.set(this.state32);
      to.pos = this.pos;
      to.posOut = this.posOut;
      to.finished = this.finished;
      to.rounds = rounds;
      to.suffix = suffix;
      to.outputLen = outputLen;
      to.enableXOF = enableXOF;
      to.canXOF = this.canXOF;
      to.destroyed = this.destroyed;
      return to;
    }
  };
  function keccakOneShotCore(input, len, suffix, blockLen, outputLen, state, state32, stateI32) {
    for (let i = 0; i < len; i++)
      state[i] = input[i];
    state[len] ^= suffix;
    const inWords = (len >>> 3) + 1 << 1;
    const lastInTail = len >= blockLen - 8;
    if (lastInTail)
      state[blockLen - 1] ^= 128;
    swap32IfBE(state32);
    toBI(stateI32, inWords);
    if (!lastInTail)
      stateI32[(blockLen >>> 2) - 1] = -2147483648;
    flipLC(stateI32);
    _keccakP1600BI(stateI32, SHA3_SCRATCH, 24);
    flipLC(stateI32);
    fromBI(stateI32, outputLen + 7 >>> 3 << 1);
    swap32IfBE(state32);
    wipeScratch();
    const out = new Uint8Array(outputLen);
    for (let i = 0; i < outputLen; i++)
      out[i] = state[i];
    return out;
  }
  var KeccakFixed = class _KeccakFixed {
    state;
    pos = 0;
    posOut = 0;
    finished = false;
    state32;
    stateI32;
    destroyed = false;
    blockLen;
    suffix;
    outputLen;
    canXOF = false;
    constructor(blockLen, suffix, outputLen) {
      this.blockLen = blockLen;
      this.suffix = suffix;
      this.outputLen = outputLen;
      const buffer = new ArrayBuffer(200);
      this.state = new Uint8Array(buffer);
      this.state32 = new Uint32Array(buffer);
      this.stateI32 = new Int32Array(buffer);
    }
    clone() {
      return this._cloneInto();
    }
    keccak() {
      const { state32 } = this;
      swap32IfBE(state32);
      keccakP1600(this.stateI32, 24);
      swap32IfBE(state32);
      this.posOut = 0;
      this.pos = 0;
    }
    update(data) {
      aexists(this);
      abytes(data);
      const { blockLen, state, stateI32 } = this;
      const len = data.length;
      const blockLen32 = blockLen >>> 2;
      const dataI32 = data.byteOffset % 4 === 0 && len >= blockLen ? _i32(data) : void 0;
      for (let pos = 0; pos < len; ) {
        if (dataI32 !== void 0 && this.pos === 0 && pos % 4 === 0 && len - pos >= blockLen) {
          const blocks = Math.floor((len - pos) / blockLen);
          if (isLE && blocks >= 2) {
            absorbBlocksBI(stateI32, dataI32, pos / 4, blocks, blockLen32, 24);
            pos += blocks * blockLen;
            this.posOut = 0;
            continue;
          }
          for (let i = 0, o = pos / 4; i < blockLen32; i++)
            stateI32[i] ^= dataI32[o + i];
          pos += blockLen;
          this.keccak();
          continue;
        }
        const take = Math.min(blockLen - this.pos, len - pos);
        for (let i = 0; i < take; i++)
          state[this.pos++] ^= data[pos++];
        if (this.pos === blockLen)
          this.keccak();
      }
      return this;
    }
    digestInto(out) {
      aexists(this);
      aoutput(out, this);
      this.finished = true;
      const { state, suffix, pos, blockLen, outputLen } = this;
      state[pos] ^= suffix;
      state[blockLen - 1] ^= 128;
      this.keccak();
      for (let i = 0; i < outputLen; i++)
        out[i] = state[i];
      this.destroy();
    }
    digest() {
      aexists(this);
      const out = new Uint8Array(this.outputLen);
      this.digestInto(out);
      return out;
    }
    destroy() {
      this.destroyed = true;
      this.state.fill(0);
    }
    _cloneInto(to) {
      const { blockLen, suffix, outputLen } = this;
      to ||= new _KeccakFixed(blockLen, suffix, outputLen);
      to.blockLen = blockLen;
      to.state32.set(this.state32);
      to.pos = this.pos;
      to.posOut = this.posOut;
      to.finished = this.finished;
      to.suffix = suffix;
      to.outputLen = outputLen;
      to.destroyed = this.destroyed;
      return to;
    }
  };
  var genKeccak = (suffix, blockLen, outputLen, info) => {
    const stateful = _createHasher(() => new KeccakFixed(blockLen, suffix, outputLen), info);
    const buf = new ArrayBuffer(200);
    const sharedState = new Uint8Array(buf);
    const sharedState32 = new Uint32Array(buf);
    const sharedStateI32 = new Int32Array(buf);
    let busy = false;
    const hashOneShot = (input, len) => {
      const shared = !busy;
      const b = shared ? buf : new ArrayBuffer(200);
      const state = shared ? sharedState : new Uint8Array(b);
      const state32 = shared ? sharedState32 : new Uint32Array(b);
      const stateI32 = shared ? sharedStateI32 : new Int32Array(b);
      if (shared)
        busy = true;
      try {
        return keccakOneShotCore(input, len, suffix, blockLen, outputLen, state, state32, stateI32);
      } finally {
        for (let i = 0; i < 50; i++)
          stateI32[i] = 0;
        if (shared)
          busy = false;
      }
    };
    return _wrapShortHash(stateful, blockLen - 1, hashOneShot);
  };
  var sha3_256 = /* @__PURE__ */ genKeccak(
    6,
    136,
    32,
    /* @__PURE__ */ oidNist(8)
  );
  var genShake = (suffix, blockLen, outputLen, info = {}) => _createXOFHasher((opts = {}) => {
    opts = checkOpts({}, opts, "opts", ["dkLen"]);
    return new Keccak(blockLen, suffix, opts.dkLen === void 0 ? outputLen : opts.dkLen, true);
  }, info);
  var shake256 = /* @__PURE__ */ genShake(31, 136, 32, /* @__PURE__ */ oidNist(12));

  // packages/pqc-overlay/src/bytes.ts
  function concat(...parts) {
    const size = parts.reduce((n, p) => n + p.length, 0);
    const out = new Uint8Array(size);
    let offset = 0;
    for (const part of parts) {
      out.set(part, offset);
      offset += part.length;
    }
    return out;
  }
  function utf8(text) {
    return new TextEncoder().encode(text);
  }
  function sha3(data) {
    return sha3_256(data);
  }
  function random(length) {
    return randomBytes(length);
  }
  function uint64be(value) {
    const n = BigInt(value);
    if (n < 0n || n > 0xffffffffffffffffn) throw new Error("sequence out of uint64 range");
    const out = new Uint8Array(8);
    let rest = n;
    for (let i = 7; i >= 0; i--) {
      out[i] = Number(rest & 0xffn);
      rest >>= 8n;
    }
    return out;
  }
  function hex(data) {
    return Buffer.from(data).toString("hex");
  }
  function fromHex(text) {
    return new Uint8Array(Buffer.from(text, "hex"));
  }
  function equal(a, b) {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
  }
  function zeroize(...buffers) {
    for (const buf of buffers) {
      if (buf) buf.fill(0);
    }
  }
  function fingerprint(pkTls) {
    return hex(sha3(pkTls));
  }

  // node_modules/@noble/ciphers/utils.js
  function isBytes2(a) {
    return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array" && "BYTES_PER_ELEMENT" in a && a.BYTES_PER_ELEMENT === 1;
  }
  var atitle2 = (title) => title ? `"${title}" ` : "";
  function abool2(value, title = "") {
    if (typeof value !== "boolean")
      throw new TypeError(atitle2(title) + "expected boolean, got type=" + typeof value);
    return value;
  }
  function anumber2(n, title = "") {
    if (typeof n !== "number")
      throw new TypeError(atitle2(title) + "expected number, got " + typeof n);
    if (!Number.isSafeInteger(n) || n < 0)
      throw new RangeError(atitle2(title) + "expected integer >= 0, got " + n);
    return n;
  }
  function abytes2(value, length, title = "") {
    if (isBytes2(value) && (length === void 0 || value.length === length))
      return value;
    if (length !== void 0)
      anumber2(length, "length");
    const bytes = isBytes2(value);
    const ofLen = length !== void 0 ? ` of length ${length}` : "";
    const got = bytes ? `length=${value.length}` : `type=${typeof value}`;
    const message = atitle2(title) + "expected Uint8Array" + ofLen + ", got " + got;
    if (!bytes)
      throw new TypeError(message);
    throw new RangeError(message);
  }
  function u32(arr) {
    return new Uint32Array(arr.buffer, arr.byteOffset, Math.floor(arr.byteLength / 4));
  }
  function clean2(...arrays) {
    for (let i = 0; i < arrays.length; i++) {
      arrays[i].fill(0);
    }
  }
  var isLE2 = /* @__PURE__ */ (() => new Uint8Array(new Uint32Array([287454020]).buffer)[0] === 68)();
  function byteSwap2(word) {
    return word << 24 & 4278190080 | word << 8 & 16711680 | word >>> 8 & 65280 | word >>> 24 & 255;
  }
  function byteSwap322(arr) {
    for (let i = 0; i < arr.length; i++) {
      arr[i] = byteSwap2(arr[i]);
    }
    return arr;
  }
  var swap32IfBE2 = isLE2 ? (u) => u : byteSwap322;
  function overlapBytes(a, b) {
    if (!a.byteLength || !b.byteLength)
      return false;
    return a.buffer === b.buffer && // best we can do, may fail with an obscure Proxy
    a.byteOffset < b.byteOffset + b.byteLength && // a starts before b end
    b.byteOffset < a.byteOffset + a.byteLength;
  }
  function equalBytes(a, b) {
    a = abytes2(a);
    b = abytes2(b);
    if (a.length !== b.length)
      return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++)
      diff |= a[i] ^ b[i];
    return diff === 0;
  }
  function _checkExtraAAD(args, withAAD, start = 0) {
    for (let i = start; i < args.length; i++) {
      if (isBytes2(args[i]))
        throw new TypeError(withAAD ? "AAD expected as a single argument" : "AAD not supported");
    }
  }
  function _consumeEncryption(consumed) {
    if (!consumed)
      return true;
    const error = new Error("cannot encrypt() twice with same key + nonce");
    Object.defineProperty(error, "code", { value: "ERR_CIPHER_ENCRYPT_TWICE" });
    throw error;
  }
  var wrapCipher = /* @__NO_SIDE_EFFECTS__ */ (params, constructor) => {
    function wrappedCipher(key, ...args) {
      abytes2(key, void 0, "key");
      if (params.nonceLength !== void 0) {
        const nonce = args[0];
        abytes2(nonce, params.varSizeNonce ? void 0 : params.nonceLength, "nonce");
        args[0] = copyBytes(nonce);
      }
      const tagl = params.tagLength;
      const aadStart = params.nonceLength !== void 0 ? 1 : 0;
      if (!params.withAAD)
        _checkExtraAAD(args, false, aadStart);
      if (params.withAAD && args[aadStart] !== void 0)
        abytes2(args[aadStart], void 0, "AAD");
      const cipher = constructor(key, ...args);
      const checkOutput = (fnLength, output) => {
        if (output !== void 0) {
          if (fnLength !== 2)
            throw new TypeError("cipher output not supported");
          abytes2(output, void 0, "output");
        }
      };
      let consumed = false;
      const wrCipher = {
        encrypt(data, output) {
          consumed = _consumeEncryption(consumed);
          abytes2(data, void 0, "data");
          checkOutput(cipher.encrypt.length, output);
          return cipher.encrypt(data, output);
        },
        decrypt(data, output) {
          abytes2(data, void 0, "data");
          if (tagl && data.length < tagl)
            throw new Error('"ciphertext" expected length >= tagLength=' + tagl);
          checkOutput(cipher.decrypt.length, output);
          return cipher.decrypt(data, output);
        }
      };
      return wrCipher;
    }
    Object.assign(wrappedCipher, params);
    return wrappedCipher;
  };
  function getOutput(expectedLength, out, onlyAligned = true) {
    anumber2(expectedLength, "expectedLength");
    abool2(onlyAligned, "onlyAligned");
    if (out === void 0)
      return new Uint8Array(expectedLength);
    abytes2(out, expectedLength, "output");
    if (onlyAligned && !isAligned32(out))
      throw new Error("invalid output, must be aligned");
    return out;
  }
  function isAligned32(bytes) {
    return bytes.byteOffset % 4 === 0;
  }
  function copyBytes(bytes) {
    abytes2(bytes);
    const res = new Uint8Array(bytes.length);
    res.set(bytes);
    return res;
  }

  // node_modules/@noble/ciphers/_polyval.js
  var BLOCK_SIZE = 16;
  var BIG_THRESHOLD = 512;
  var R8 = /* @__PURE__ */ (() => {
    const t = new Int32Array(256);
    for (let i = 0; i < 256; i++) {
      let r = 0;
      for (let b = 0; b < 8; b++)
        if (i & 1 << b)
          r ^= 3774873600 >>> 7 - b;
      t[i] = r;
    }
    return t;
  })();
  var W0 = /* @__PURE__ */ new Int32Array(1024);
  var W1 = /* @__PURE__ */ new Int32Array(1024);
  var W2 = /* @__PURE__ */ new Int32Array(1024);
  var W3 = /* @__PURE__ */ new Int32Array(1024);
  var ST = /* @__PURE__ */ new Int32Array(4);
  var PAD = /* @__PURE__ */ new Uint8Array(BLOCK_SIZE);
  var be32 = (b, i) => b[i] << 24 | b[i + 1] << 16 | b[i + 2] << 8 | b[i + 3];
  var rbe32 = (b, i) => b[i + 3] << 24 | b[i + 2] << 16 | b[i + 1] << 8 | b[i];
  var putBE32 = (o, off, v) => {
    o[off] = v >>> 24;
    o[off + 1] = v >>> 16;
    o[off + 2] = v >>> 8;
    o[off + 3] = v;
  };
  function fillTables(w0, w1, w2, w3, tables, bits, h0, h1, h2, h3) {
    const n = 1 << bits;
    for (let t = 0; t < tables; t++) {
      const off = t * n;
      w0[off] = 0;
      w1[off] = 0;
      w2[off] = 0;
      w3[off] = 0;
      for (let bit = n >>> 1; bit >= 1; bit >>>= 1) {
        const idx = off + bit;
        w0[idx] = h0;
        w1[idx] = h1;
        w2[idx] = h2;
        w3[idx] = h3;
        const m = -(h3 & 1);
        h3 = h3 >>> 1 | h2 << 31;
        h2 = h2 >>> 1 | h1 << 31;
        h1 = h1 >>> 1 | h0 << 31;
        h0 = h0 >>> 1 ^ 3774873600 & m;
      }
      for (let i = 2; i < n; i <<= 1) {
        const bi = off + i;
        const b0 = w0[bi];
        const b1 = w1[bi];
        const b2 = w2[bi];
        const b3 = w3[bi];
        for (let j = 1; j < i; j++) {
          const ji = off + j;
          const di = bi + j;
          w0[di] = b0 ^ w0[ji];
          w1[di] = b1 ^ w1[ji];
          w2[di] = b2 ^ w2[ji];
          w3[di] = b3 ^ w3[ji];
        }
      }
    }
  }
  function mulBlock(w0, w1, w2, w3, big, s0, s1, s2, s3) {
    let z0 = 0;
    let z1 = 0;
    let z2 = 0;
    let z3 = 0;
    for (let wi = 3; wi >= 0; wi--) {
      let w = wi === 3 ? s3 : wi === 2 ? s2 : wi === 1 ? s1 : s0;
      if (big) {
        if (wi < 3) {
          const a = z3;
          z3 = z2;
          z2 = z1;
          z1 = z0 ^ a << 31 ^ a << 30 ^ a << 25;
          z0 = a ^ a >>> 1 ^ a >>> 2 ^ a >>> 7;
        }
        const i0 = w >>> 24;
        const i1 = (w >>> 16 & 255) + 256;
        const i2 = (w >>> 8 & 255) + 512;
        const i3 = (w & 255) + 768;
        z0 ^= w0[i0] ^ w0[i1] ^ w0[i2] ^ w0[i3];
        z1 ^= w1[i0] ^ w1[i1] ^ w1[i2] ^ w1[i3];
        z2 ^= w2[i0] ^ w2[i1] ^ w2[i2] ^ w2[i3];
        z3 ^= w3[i0] ^ w3[i1] ^ w3[i2] ^ w3[i3];
      } else {
        for (let k = 0; k < 4; k++) {
          const r = R8[z3 & 255];
          z3 = z3 >>> 8 | z2 << 24;
          z2 = z2 >>> 8 | z1 << 24;
          z1 = z1 >>> 8 | z0 << 24;
          z0 = z0 >>> 8 ^ r;
          const hi = w >>> 4 & 15;
          const lo = (w & 15) + 16;
          z0 ^= w0[hi] ^ w0[lo];
          z1 ^= w1[hi] ^ w1[lo];
          z2 ^= w2[hi] ^ w2[lo];
          z3 ^= w3[hi] ^ w3[lo];
          w >>>= 8;
        }
      }
    }
    ST[0] = z0;
    ST[1] = z1;
    ST[2] = z2;
    ST[3] = z3;
  }
  function qm8ScratchBlocks(data, fullBytes, rev) {
    let s0 = ST[0], s1 = ST[1], s2 = ST[2], s3 = ST[3];
    if (!rev) {
      for (let p = 0; p < fullBytes; p += 16) {
        let i0 = s3 >>> 24 ^ data[p + 12], i1 = ((s3 >>> 16 ^ data[p + 13]) & 255) + 256;
        let i2 = ((s3 >>> 8 ^ data[p + 14]) & 255) + 512, i3 = ((s3 ^ data[p + 15]) & 255) + 768;
        let z0 = W0[i0] ^ W0[i1] ^ W0[i2] ^ W0[i3], z1 = W1[i0] ^ W1[i1] ^ W1[i2] ^ W1[i3];
        let z2 = W2[i0] ^ W2[i1] ^ W2[i2] ^ W2[i3], z3 = W3[i0] ^ W3[i1] ^ W3[i2] ^ W3[i3];
        let a = z3;
        z3 = z2;
        z2 = z1;
        z1 = z0 ^ a << 31 ^ a << 30 ^ a << 25;
        z0 = a ^ a >>> 1 ^ a >>> 2 ^ a >>> 7;
        i0 = s2 >>> 24 ^ data[p + 8];
        i1 = ((s2 >>> 16 ^ data[p + 9]) & 255) + 256;
        i2 = ((s2 >>> 8 ^ data[p + 10]) & 255) + 512;
        i3 = ((s2 ^ data[p + 11]) & 255) + 768;
        z0 ^= W0[i0] ^ W0[i1] ^ W0[i2] ^ W0[i3];
        z1 ^= W1[i0] ^ W1[i1] ^ W1[i2] ^ W1[i3];
        z2 ^= W2[i0] ^ W2[i1] ^ W2[i2] ^ W2[i3];
        z3 ^= W3[i0] ^ W3[i1] ^ W3[i2] ^ W3[i3];
        a = z3;
        z3 = z2;
        z2 = z1;
        z1 = z0 ^ a << 31 ^ a << 30 ^ a << 25;
        z0 = a ^ a >>> 1 ^ a >>> 2 ^ a >>> 7;
        i0 = s1 >>> 24 ^ data[p + 4];
        i1 = ((s1 >>> 16 ^ data[p + 5]) & 255) + 256;
        i2 = ((s1 >>> 8 ^ data[p + 6]) & 255) + 512;
        i3 = ((s1 ^ data[p + 7]) & 255) + 768;
        z0 ^= W0[i0] ^ W0[i1] ^ W0[i2] ^ W0[i3];
        z1 ^= W1[i0] ^ W1[i1] ^ W1[i2] ^ W1[i3];
        z2 ^= W2[i0] ^ W2[i1] ^ W2[i2] ^ W2[i3];
        z3 ^= W3[i0] ^ W3[i1] ^ W3[i2] ^ W3[i3];
        a = z3;
        z3 = z2;
        z2 = z1;
        z1 = z0 ^ a << 31 ^ a << 30 ^ a << 25;
        z0 = a ^ a >>> 1 ^ a >>> 2 ^ a >>> 7;
        i0 = s0 >>> 24 ^ data[p];
        i1 = ((s0 >>> 16 ^ data[p + 1]) & 255) + 256;
        i2 = ((s0 >>> 8 ^ data[p + 2]) & 255) + 512;
        i3 = ((s0 ^ data[p + 3]) & 255) + 768;
        s0 = z0 ^ W0[i0] ^ W0[i1] ^ W0[i2] ^ W0[i3];
        s1 = z1 ^ W1[i0] ^ W1[i1] ^ W1[i2] ^ W1[i3];
        s2 = z2 ^ W2[i0] ^ W2[i1] ^ W2[i2] ^ W2[i3];
        s3 = z3 ^ W3[i0] ^ W3[i1] ^ W3[i2] ^ W3[i3];
      }
    } else {
      for (let p = 0; p < fullBytes; p += 16) {
        let i0 = s3 >>> 24 ^ data[p + 3], i1 = ((s3 >>> 16 ^ data[p + 2]) & 255) + 256;
        let i2 = ((s3 >>> 8 ^ data[p + 1]) & 255) + 512, i3 = ((s3 ^ data[p]) & 255) + 768;
        let z0 = W0[i0] ^ W0[i1] ^ W0[i2] ^ W0[i3], z1 = W1[i0] ^ W1[i1] ^ W1[i2] ^ W1[i3];
        let z2 = W2[i0] ^ W2[i1] ^ W2[i2] ^ W2[i3], z3 = W3[i0] ^ W3[i1] ^ W3[i2] ^ W3[i3];
        let a = z3;
        z3 = z2;
        z2 = z1;
        z1 = z0 ^ a << 31 ^ a << 30 ^ a << 25;
        z0 = a ^ a >>> 1 ^ a >>> 2 ^ a >>> 7;
        i0 = s2 >>> 24 ^ data[p + 7];
        i1 = ((s2 >>> 16 ^ data[p + 6]) & 255) + 256;
        i2 = ((s2 >>> 8 ^ data[p + 5]) & 255) + 512;
        i3 = ((s2 ^ data[p + 4]) & 255) + 768;
        z0 ^= W0[i0] ^ W0[i1] ^ W0[i2] ^ W0[i3];
        z1 ^= W1[i0] ^ W1[i1] ^ W1[i2] ^ W1[i3];
        z2 ^= W2[i0] ^ W2[i1] ^ W2[i2] ^ W2[i3];
        z3 ^= W3[i0] ^ W3[i1] ^ W3[i2] ^ W3[i3];
        a = z3;
        z3 = z2;
        z2 = z1;
        z1 = z0 ^ a << 31 ^ a << 30 ^ a << 25;
        z0 = a ^ a >>> 1 ^ a >>> 2 ^ a >>> 7;
        i0 = s1 >>> 24 ^ data[p + 11];
        i1 = ((s1 >>> 16 ^ data[p + 10]) & 255) + 256;
        i2 = ((s1 >>> 8 ^ data[p + 9]) & 255) + 512;
        i3 = ((s1 ^ data[p + 8]) & 255) + 768;
        z0 ^= W0[i0] ^ W0[i1] ^ W0[i2] ^ W0[i3];
        z1 ^= W1[i0] ^ W1[i1] ^ W1[i2] ^ W1[i3];
        z2 ^= W2[i0] ^ W2[i1] ^ W2[i2] ^ W2[i3];
        z3 ^= W3[i0] ^ W3[i1] ^ W3[i2] ^ W3[i3];
        a = z3;
        z3 = z2;
        z2 = z1;
        z1 = z0 ^ a << 31 ^ a << 30 ^ a << 25;
        z0 = a ^ a >>> 1 ^ a >>> 2 ^ a >>> 7;
        i0 = s0 >>> 24 ^ data[p + 15];
        i1 = ((s0 >>> 16 ^ data[p + 14]) & 255) + 256;
        i2 = ((s0 >>> 8 ^ data[p + 13]) & 255) + 512;
        i3 = ((s0 ^ data[p + 12]) & 255) + 768;
        s0 = z0 ^ W0[i0] ^ W0[i1] ^ W0[i2] ^ W0[i3];
        s1 = z1 ^ W1[i0] ^ W1[i1] ^ W1[i2] ^ W1[i3];
        s2 = z2 ^ W2[i0] ^ W2[i1] ^ W2[i2] ^ W2[i3];
        s3 = z3 ^ W3[i0] ^ W3[i1] ^ W3[i2] ^ W3[i3];
      }
    }
    ST[0] = s0;
    ST[1] = s1;
    ST[2] = s2;
    ST[3] = s3;
  }
  function _ghashScratchInit(h0, h1, h2, h3, totalLen) {
    ST[0] = 0;
    ST[1] = 0;
    ST[2] = 0;
    ST[3] = 0;
    const big = totalLen > BIG_THRESHOLD;
    fillTables(W0, W1, W2, W3, big ? 4 : 2, big ? 8 : 4, h0, h1, h2, h3);
    return big ? 1024 : 32;
  }
  function _ghashScratchReset() {
    ST[0] = 0;
    ST[1] = 0;
    ST[2] = 0;
    ST[3] = 0;
  }
  function _ghashScratchUpdate(wipeLen, data, rev) {
    const len = data.length;
    const full = len - len % BLOCK_SIZE;
    if (full > 0) {
      if (wipeLen === 1024) {
        qm8ScratchBlocks(data, full, rev);
      } else {
        for (let p = 0; p < full; p += BLOCK_SIZE) {
          if (!rev) {
            mulBlock(W0, W1, W2, W3, false, ST[0] ^ be32(data, p), ST[1] ^ be32(data, p + 4), ST[2] ^ be32(data, p + 8), ST[3] ^ be32(data, p + 12));
          } else {
            mulBlock(W0, W1, W2, W3, false, ST[0] ^ rbe32(data, p + 12), ST[1] ^ rbe32(data, p + 8), ST[2] ^ rbe32(data, p + 4), ST[3] ^ rbe32(data, p));
          }
        }
      }
    }
    if (full < len) {
      PAD.fill(0);
      PAD.set(data.subarray(full));
      try {
        if (wipeLen === 1024)
          qm8ScratchBlocks(PAD, BLOCK_SIZE, rev);
        else if (!rev)
          mulBlock(W0, W1, W2, W3, false, ST[0] ^ be32(PAD, 0), ST[1] ^ be32(PAD, 4), ST[2] ^ be32(PAD, 8), ST[3] ^ be32(PAD, 12));
        else
          mulBlock(W0, W1, W2, W3, false, ST[0] ^ rbe32(PAD, 12), ST[1] ^ rbe32(PAD, 8), ST[2] ^ rbe32(PAD, 4), ST[3] ^ rbe32(PAD, 0));
      } finally {
        PAD.fill(0);
      }
    }
  }
  function _ghashScratchWord(wipeLen, w0, w1, w2, w3) {
    mulBlock(W0, W1, W2, W3, wipeLen === 1024, ST[0] ^ w0, ST[1] ^ w1, ST[2] ^ w2, ST[3] ^ w3);
  }
  function _ghashScratchState() {
    return ST;
  }
  function _ghashScratchDigest(out, off, m0, m1, m2, m3, rev) {
    putBE32(out, off, ST[0] ^ m0);
    putBE32(out, off + 4, ST[1] ^ m1);
    putBE32(out, off + 8, ST[2] ^ m2);
    putBE32(out, off + 12, ST[3] ^ m3);
    if (rev)
      out.subarray(off, off + BLOCK_SIZE).reverse();
  }
  function _ghashScratchWipe(wipeLen) {
    ST.fill(0);
    PAD.fill(0);
    W0.fill(0, 0, wipeLen);
    W1.fill(0, 0, wipeLen);
    W2.fill(0, 0, wipeLen);
    W3.fill(0, 0, wipeLen);
  }

  // node_modules/@noble/ciphers/aes.js
  var BLOCK_SIZE2 = 16;
  var POLY = 283;
  function validateKeyLength(key) {
    if (![16, 24, 32].includes(key.length))
      throw new Error('"aes key" expected Uint8Array of length 16/24/32, got length=' + key.length);
  }
  function mul2(n) {
    return n << 1 ^ POLY & -(n >> 7);
  }
  function mul(a, b) {
    let res = 0;
    for (; b > 0; b >>= 1) {
      res ^= a & -(b & 1);
      a = mul2(a);
    }
    return res;
  }
  var sbox = /* @__PURE__ */ (() => {
    const t = new Uint8Array(256);
    for (let i = 0, x = 1; i < 256; i++, x ^= mul2(x))
      t[i] = x;
    const box = new Uint8Array(256);
    box[0] = 99;
    for (let i = 0; i < 255; i++) {
      let x = t[255 - i];
      x |= x << 8;
      box[t[i]] = (x ^ x >> 4 ^ x >> 5 ^ x >> 6 ^ x >> 7 ^ 99) & 255;
    }
    clean2(t);
    return box;
  })();
  var rotr32_8 = (n) => n << 24 | n >>> 8;
  var rotl32_8 = (n) => n << 8 | n >>> 24;
  var genEncT = (shift) => {
    const t = new Int32Array(256);
    for (let i = 0; i < 256; i++) {
      const s = sbox[i];
      let v = mul(s, 3) << 24 | s << 16 | s << 8 | mul(s, 2);
      for (let k = 0; k < shift; k++)
        v = rotl32_8(v);
      t[i] = v;
    }
    return t;
  };
  var TE0 = /* @__PURE__ */ genEncT(0);
  var TE1 = /* @__PURE__ */ genEncT(1);
  var TE2 = /* @__PURE__ */ genEncT(2);
  var TE3 = /* @__PURE__ */ genEncT(3);
  var xPowers = /* @__PURE__ */ (() => {
    const p = new Uint8Array(16);
    for (let i = 0, x = 1; i < 16; i++, x = mul2(x))
      p[i] = x;
    return p;
  })();
  var XK = /* @__PURE__ */ new Int32Array(60);
  var BLK = /* @__PURE__ */ new Int32Array(4);
  var IO_CHUNK = /* @__PURE__ */ new Int32Array(1024);
  var CTR_TAIL = /* @__PURE__ */ new Uint8Array(BLOCK_SIZE2);
  var AEAD_TAG = /* @__PURE__ */ new Uint8Array(BLOCK_SIZE2);
  var le32 = (b, i) => b[i] | b[i + 1] << 8 | b[i + 2] << 16 | b[i + 3] << 24;
  var putLE32 = (o, i, v) => {
    o[i] = v;
    o[i + 1] = v >>> 8;
    o[i + 2] = v >>> 16;
    o[i + 3] = v >>> 24;
  };
  var subWord = (w) => sbox[w & 255] | sbox[w >>> 8 & 255] << 8 | sbox[w >>> 16 & 255] << 16 | sbox[w >>> 24] << 24;
  function expandKeyInto(key, out) {
    abytes2(key, void 0, "aes key");
    validateKeyLength(key);
    const len = key.length;
    const nk = len >>> 2;
    const totalWords = len + 28;
    for (let i = 0, p = 0; i < nk; i++, p += 4)
      out[i] = le32(key, p);
    for (let i = nk; i < totalWords; i++) {
      let t = out[i - 1];
      if (i % nk === 0)
        t = subWord(rotr32_8(t)) ^ xPowers[i / nk - 1];
      else if (nk > 6 && (i & 7) === 4)
        t = subWord(t);
      out[i] = out[i - nk] ^ t;
    }
    return totalWords;
  }
  function aesEncBlockXK(s0, s1, s2, s3, totalWords) {
    const rkEnd = totalWords - 4;
    s0 ^= XK[0];
    s1 ^= XK[1];
    s2 ^= XK[2];
    s3 ^= XK[3];
    let t0 = 0, t1 = 0, t2 = 0, t3 = 0;
    for (let k = 4; k < rkEnd - 4; k += 8) {
      t0 = TE0[s0 & 255] ^ TE1[s1 >>> 8 & 255] ^ TE2[s2 >>> 16 & 255] ^ TE3[s3 >>> 24] ^ XK[k];
      t1 = TE0[s1 & 255] ^ TE1[s2 >>> 8 & 255] ^ TE2[s3 >>> 16 & 255] ^ TE3[s0 >>> 24] ^ XK[k + 1];
      t2 = TE0[s2 & 255] ^ TE1[s3 >>> 8 & 255] ^ TE2[s0 >>> 16 & 255] ^ TE3[s1 >>> 24] ^ XK[k + 2];
      t3 = TE0[s3 & 255] ^ TE1[s0 >>> 8 & 255] ^ TE2[s1 >>> 16 & 255] ^ TE3[s2 >>> 24] ^ XK[k + 3];
      s0 = TE0[t0 & 255] ^ TE1[t1 >>> 8 & 255] ^ TE2[t2 >>> 16 & 255] ^ TE3[t3 >>> 24] ^ XK[k + 4];
      s1 = TE0[t1 & 255] ^ TE1[t2 >>> 8 & 255] ^ TE2[t3 >>> 16 & 255] ^ TE3[t0 >>> 24] ^ XK[k + 5];
      s2 = TE0[t2 & 255] ^ TE1[t3 >>> 8 & 255] ^ TE2[t0 >>> 16 & 255] ^ TE3[t1 >>> 24] ^ XK[k + 6];
      s3 = TE0[t3 & 255] ^ TE1[t0 >>> 8 & 255] ^ TE2[t1 >>> 16 & 255] ^ TE3[t2 >>> 24] ^ XK[k + 7];
    }
    t0 = TE0[s0 & 255] ^ TE1[s1 >>> 8 & 255] ^ TE2[s2 >>> 16 & 255] ^ TE3[s3 >>> 24] ^ XK[rkEnd - 4];
    t1 = TE0[s1 & 255] ^ TE1[s2 >>> 8 & 255] ^ TE2[s3 >>> 16 & 255] ^ TE3[s0 >>> 24] ^ XK[rkEnd - 3];
    t2 = TE0[s2 & 255] ^ TE1[s3 >>> 8 & 255] ^ TE2[s0 >>> 16 & 255] ^ TE3[s1 >>> 24] ^ XK[rkEnd - 2];
    t3 = TE0[s3 & 255] ^ TE1[s0 >>> 8 & 255] ^ TE2[s1 >>> 16 & 255] ^ TE3[s2 >>> 24] ^ XK[rkEnd - 1];
    BLK[0] = (sbox[t0 & 255] | sbox[t1 >>> 8 & 255] << 8 | sbox[t2 >>> 16 & 255] << 16 | sbox[t3 >>> 24] << 24) ^ XK[rkEnd];
    BLK[1] = (sbox[t1 & 255] | sbox[t2 >>> 8 & 255] << 8 | sbox[t3 >>> 16 & 255] << 16 | sbox[t0 >>> 24] << 24) ^ XK[rkEnd + 1];
    BLK[2] = (sbox[t2 & 255] | sbox[t3 >>> 8 & 255] << 8 | sbox[t0 >>> 16 & 255] << 16 | sbox[t1 >>> 24] << 24) ^ XK[rkEnd + 2];
    BLK[3] = (sbox[t3 & 255] | sbox[t0 >>> 8 & 255] << 8 | sbox[t1 >>> 16 & 255] << 16 | sbox[t2 >>> 24] << 24) ^ XK[rkEnd + 3];
  }
  function ctrChunkR12Univ(r1_t0_base, u0_base, u1_base, u2_base, u3_base, lo, kb, isCtrLE, src32, dst32, p, end, o) {
    const m0 = XK[o], m1 = XK[o + 1], m2 = XK[o + 2], m3 = XK[o + 3];
    const m4 = XK[o + 4], m5 = XK[o + 5], m6 = XK[o + 6], m7 = XK[o + 7];
    const m8 = XK[o + 8], m9 = XK[o + 9], m10 = XK[o + 10], m11 = XK[o + 11];
    const m12 = XK[o + 12], m13 = XK[o + 13], m14 = XK[o + 14], m15 = XK[o + 15];
    const m16 = XK[o + 16], m17 = XK[o + 17], m18 = XK[o + 18], m19 = XK[o + 19];
    const m20 = XK[o + 20], m21 = XK[o + 21], m22 = XK[o + 22], m23 = XK[o + 23];
    const m24 = XK[o + 24], m25 = XK[o + 25], m26 = XK[o + 26], m27 = XK[o + 27];
    const m28 = XK[o + 28], m29 = XK[o + 29], m30 = XK[o + 30], m31 = XK[o + 31];
    const k12 = XK[12], k13 = XK[13], k14 = XK[14], k15 = XK[15];
    const k16 = XK[16], k17 = XK[17], k18 = XK[18], k19 = XK[19];
    const k20 = XK[20], k21 = XK[21], k22 = XK[22], k23 = XK[23];
    const k24 = XK[24], k25 = XK[25], k26 = XK[26], k27 = XK[27];
    for (; p < end; p += 4, lo++) {
      const rt0 = r1_t0_base ^ (isCtrLE ? TE0[lo ^ kb] : TE3[lo ^ kb]);
      let s0 = u0_base ^ TE0[rt0 & 255];
      let s1 = u1_base ^ TE3[rt0 >>> 24];
      let s2 = u2_base ^ TE2[rt0 >>> 16 & 255];
      let s3 = u3_base ^ TE1[rt0 >>> 8 & 255];
      let t0 = 0, t1 = 0, t2 = 0, t3 = 0;
      if (o > 12) {
        t0 = TE0[s0 & 255] ^ TE1[s1 >>> 8 & 255] ^ TE2[s2 >>> 16 & 255] ^ TE3[s3 >>> 24] ^ k12;
        t1 = TE0[s1 & 255] ^ TE1[s2 >>> 8 & 255] ^ TE2[s3 >>> 16 & 255] ^ TE3[s0 >>> 24] ^ k13;
        t2 = TE0[s2 & 255] ^ TE1[s3 >>> 8 & 255] ^ TE2[s0 >>> 16 & 255] ^ TE3[s1 >>> 24] ^ k14;
        t3 = TE0[s3 & 255] ^ TE1[s0 >>> 8 & 255] ^ TE2[s1 >>> 16 & 255] ^ TE3[s2 >>> 24] ^ k15;
        s0 = TE0[t0 & 255] ^ TE1[t1 >>> 8 & 255] ^ TE2[t2 >>> 16 & 255] ^ TE3[t3 >>> 24] ^ k16;
        s1 = TE0[t1 & 255] ^ TE1[t2 >>> 8 & 255] ^ TE2[t3 >>> 16 & 255] ^ TE3[t0 >>> 24] ^ k17;
        s2 = TE0[t2 & 255] ^ TE1[t3 >>> 8 & 255] ^ TE2[t0 >>> 16 & 255] ^ TE3[t1 >>> 24] ^ k18;
        s3 = TE0[t3 & 255] ^ TE1[t0 >>> 8 & 255] ^ TE2[t1 >>> 16 & 255] ^ TE3[t2 >>> 24] ^ k19;
        if (o > 20) {
          t0 = TE0[s0 & 255] ^ TE1[s1 >>> 8 & 255] ^ TE2[s2 >>> 16 & 255] ^ TE3[s3 >>> 24] ^ k20;
          t1 = TE0[s1 & 255] ^ TE1[s2 >>> 8 & 255] ^ TE2[s3 >>> 16 & 255] ^ TE3[s0 >>> 24] ^ k21;
          t2 = TE0[s2 & 255] ^ TE1[s3 >>> 8 & 255] ^ TE2[s0 >>> 16 & 255] ^ TE3[s1 >>> 24] ^ k22;
          t3 = TE0[s3 & 255] ^ TE1[s0 >>> 8 & 255] ^ TE2[s1 >>> 16 & 255] ^ TE3[s2 >>> 24] ^ k23;
          s0 = TE0[t0 & 255] ^ TE1[t1 >>> 8 & 255] ^ TE2[t2 >>> 16 & 255] ^ TE3[t3 >>> 24] ^ k24;
          s1 = TE0[t1 & 255] ^ TE1[t2 >>> 8 & 255] ^ TE2[t3 >>> 16 & 255] ^ TE3[t0 >>> 24] ^ k25;
          s2 = TE0[t2 & 255] ^ TE1[t3 >>> 8 & 255] ^ TE2[t0 >>> 16 & 255] ^ TE3[t1 >>> 24] ^ k26;
          s3 = TE0[t3 & 255] ^ TE1[t0 >>> 8 & 255] ^ TE2[t1 >>> 16 & 255] ^ TE3[t2 >>> 24] ^ k27;
        }
      }
      t0 = TE0[s0 & 255] ^ TE1[s1 >>> 8 & 255] ^ TE2[s2 >>> 16 & 255] ^ TE3[s3 >>> 24] ^ m0;
      t1 = TE0[s1 & 255] ^ TE1[s2 >>> 8 & 255] ^ TE2[s3 >>> 16 & 255] ^ TE3[s0 >>> 24] ^ m1;
      t2 = TE0[s2 & 255] ^ TE1[s3 >>> 8 & 255] ^ TE2[s0 >>> 16 & 255] ^ TE3[s1 >>> 24] ^ m2;
      t3 = TE0[s3 & 255] ^ TE1[s0 >>> 8 & 255] ^ TE2[s1 >>> 16 & 255] ^ TE3[s2 >>> 24] ^ m3;
      s0 = TE0[t0 & 255] ^ TE1[t1 >>> 8 & 255] ^ TE2[t2 >>> 16 & 255] ^ TE3[t3 >>> 24] ^ m4;
      s1 = TE0[t1 & 255] ^ TE1[t2 >>> 8 & 255] ^ TE2[t3 >>> 16 & 255] ^ TE3[t0 >>> 24] ^ m5;
      s2 = TE0[t2 & 255] ^ TE1[t3 >>> 8 & 255] ^ TE2[t0 >>> 16 & 255] ^ TE3[t1 >>> 24] ^ m6;
      s3 = TE0[t3 & 255] ^ TE1[t0 >>> 8 & 255] ^ TE2[t1 >>> 16 & 255] ^ TE3[t2 >>> 24] ^ m7;
      t0 = TE0[s0 & 255] ^ TE1[s1 >>> 8 & 255] ^ TE2[s2 >>> 16 & 255] ^ TE3[s3 >>> 24] ^ m8;
      t1 = TE0[s1 & 255] ^ TE1[s2 >>> 8 & 255] ^ TE2[s3 >>> 16 & 255] ^ TE3[s0 >>> 24] ^ m9;
      t2 = TE0[s2 & 255] ^ TE1[s3 >>> 8 & 255] ^ TE2[s0 >>> 16 & 255] ^ TE3[s1 >>> 24] ^ m10;
      t3 = TE0[s3 & 255] ^ TE1[s0 >>> 8 & 255] ^ TE2[s1 >>> 16 & 255] ^ TE3[s2 >>> 24] ^ m11;
      s0 = TE0[t0 & 255] ^ TE1[t1 >>> 8 & 255] ^ TE2[t2 >>> 16 & 255] ^ TE3[t3 >>> 24] ^ m12;
      s1 = TE0[t1 & 255] ^ TE1[t2 >>> 8 & 255] ^ TE2[t3 >>> 16 & 255] ^ TE3[t0 >>> 24] ^ m13;
      s2 = TE0[t2 & 255] ^ TE1[t3 >>> 8 & 255] ^ TE2[t0 >>> 16 & 255] ^ TE3[t1 >>> 24] ^ m14;
      s3 = TE0[t3 & 255] ^ TE1[t0 >>> 8 & 255] ^ TE2[t1 >>> 16 & 255] ^ TE3[t2 >>> 24] ^ m15;
      t0 = TE0[s0 & 255] ^ TE1[s1 >>> 8 & 255] ^ TE2[s2 >>> 16 & 255] ^ TE3[s3 >>> 24] ^ m16;
      t1 = TE0[s1 & 255] ^ TE1[s2 >>> 8 & 255] ^ TE2[s3 >>> 16 & 255] ^ TE3[s0 >>> 24] ^ m17;
      t2 = TE0[s2 & 255] ^ TE1[s3 >>> 8 & 255] ^ TE2[s0 >>> 16 & 255] ^ TE3[s1 >>> 24] ^ m18;
      t3 = TE0[s3 & 255] ^ TE1[s0 >>> 8 & 255] ^ TE2[s1 >>> 16 & 255] ^ TE3[s2 >>> 24] ^ m19;
      s0 = TE0[t0 & 255] ^ TE1[t1 >>> 8 & 255] ^ TE2[t2 >>> 16 & 255] ^ TE3[t3 >>> 24] ^ m20;
      s1 = TE0[t1 & 255] ^ TE1[t2 >>> 8 & 255] ^ TE2[t3 >>> 16 & 255] ^ TE3[t0 >>> 24] ^ m21;
      s2 = TE0[t2 & 255] ^ TE1[t3 >>> 8 & 255] ^ TE2[t0 >>> 16 & 255] ^ TE3[t1 >>> 24] ^ m22;
      s3 = TE0[t3 & 255] ^ TE1[t0 >>> 8 & 255] ^ TE2[t1 >>> 16 & 255] ^ TE3[t2 >>> 24] ^ m23;
      t0 = TE0[s0 & 255] ^ TE1[s1 >>> 8 & 255] ^ TE2[s2 >>> 16 & 255] ^ TE3[s3 >>> 24] ^ m24;
      t1 = TE0[s1 & 255] ^ TE1[s2 >>> 8 & 255] ^ TE2[s3 >>> 16 & 255] ^ TE3[s0 >>> 24] ^ m25;
      t2 = TE0[s2 & 255] ^ TE1[s3 >>> 8 & 255] ^ TE2[s0 >>> 16 & 255] ^ TE3[s1 >>> 24] ^ m26;
      t3 = TE0[s3 & 255] ^ TE1[s0 >>> 8 & 255] ^ TE2[s1 >>> 16 & 255] ^ TE3[s2 >>> 24] ^ m27;
      dst32[p] = src32[p] ^ (sbox[t0 & 255] | sbox[t1 >>> 8 & 255] << 8 | sbox[t2 >>> 16 & 255] << 16 | sbox[t3 >>> 24] << 24) ^ m28;
      dst32[p + 1] = src32[p + 1] ^ (sbox[t1 & 255] | sbox[t2 >>> 8 & 255] << 8 | sbox[t3 >>> 16 & 255] << 16 | sbox[t0 >>> 24] << 24) ^ m29;
      dst32[p + 2] = src32[p + 2] ^ (sbox[t2 & 255] | sbox[t3 >>> 8 & 255] << 8 | sbox[t0 >>> 16 & 255] << 16 | sbox[t1 >>> 24] << 24) ^ m30;
      dst32[p + 3] = src32[p + 3] ^ (sbox[t3 & 255] | sbox[t0 >>> 8 & 255] << 8 | sbox[t1 >>> 16 & 255] << 16 | sbox[t2 >>> 24] << 24) ^ m31;
    }
  }
  function ctrWordsXK(totalWords, isCtrLE, isCtr32, c0, c1, c2, c3, src32, dst32, n32) {
    let ctrNum = (isCtrLE ? c0 : byteSwap2(c3)) >>> 0;
    if (n32 <= 8) {
      for (let p2 = 0; p2 < n32; p2 += 4) {
        if (isCtrLE)
          c0 = ctrNum;
        else
          c3 = byteSwap2(ctrNum);
        aesEncBlockXK(c0, c1, c2, c3, totalWords);
        dst32[p2] = src32[p2] ^ BLK[0];
        dst32[p2 + 1] = src32[p2 + 1] ^ BLK[1];
        dst32[p2 + 2] = src32[p2 + 2] ^ BLK[2];
        dst32[p2 + 3] = src32[p2 + 3] ^ BLK[3];
        ctrNum = ctrNum + 1 >>> 0;
        if (!isCtr32 && !isCtrLE && ctrNum === 0) {
          const w2 = byteSwap2(c2) + 1 >>> 0;
          c2 = byteSwap2(w2);
          if (w2 === 0) {
            const w1 = byteSwap2(c1) + 1 >>> 0;
            c1 = byteSwap2(w1);
            if (w1 === 0)
              c0 = byteSwap2(byteSwap2(c0) + 1 >>> 0);
          }
        }
      }
      if (isCtrLE)
        c0 = ctrNum;
      else
        c3 = byteSwap2(ctrNum);
      BLK[0] = c0;
      BLK[1] = c1;
      BLK[2] = c2;
      BLK[3] = c3;
      return;
    }
    const k0 = XK[0], k1 = XK[1], k2 = XK[2], k3 = XK[3];
    const k4 = XK[4], k5 = XK[5], k6 = XK[6], k7 = XK[7];
    const k8 = XK[8], k9 = XK[9], k10 = XK[10], k11 = XK[11];
    const o = totalWords - 32;
    const kb = isCtrLE ? k0 & 255 : k3 >>> 24;
    let r1_t0_base, r1_t1_part, r1_t2_part, r1_t3_part;
    if (isCtrLE) {
      const s1c = c1 ^ k1, s2c = c2 ^ k2, s3c = c3 ^ k3;
      r1_t0_base = TE1[s1c >>> 8 & 255] ^ TE2[s2c >>> 16 & 255] ^ TE3[s3c >>> 24] ^ k4;
      r1_t1_part = TE0[s1c & 255] ^ TE1[s2c >>> 8 & 255] ^ TE2[s3c >>> 16 & 255] ^ k5;
      r1_t2_part = TE0[s2c & 255] ^ TE1[s3c >>> 8 & 255] ^ TE3[s1c >>> 24] ^ k6;
      r1_t3_part = TE0[s3c & 255] ^ TE2[s1c >>> 16 & 255] ^ TE3[s2c >>> 24] ^ k7;
    } else {
      const s0c = c0 ^ k0, s1c = c1 ^ k1, s2c = c2 ^ k2;
      r1_t0_base = TE0[s0c & 255] ^ TE1[s1c >>> 8 & 255] ^ TE2[s2c >>> 16 & 255] ^ k4;
      r1_t1_part = TE0[s1c & 255] ^ TE1[s2c >>> 8 & 255] ^ TE3[s0c >>> 24] ^ k5;
      r1_t2_part = TE0[s2c & 255] ^ TE2[s0c >>> 16 & 255] ^ TE3[s1c >>> 24] ^ k6;
      r1_t3_part = TE1[s0c >>> 8 & 255] ^ TE2[s1c >>> 16 & 255] ^ TE3[s2c >>> 24] ^ k7;
    }
    let p = 0;
    while (p < n32) {
      const lo = ctrNum & 255;
      const remWords = 256 - lo << 2;
      const end = p + remWords < n32 ? p + remWords : n32;
      let t1i, t2i, t3i;
      if (isCtrLE) {
        const s0i = ctrNum ^ k0;
        t1i = r1_t1_part ^ TE3[s0i >>> 24];
        t2i = r1_t2_part ^ TE2[s0i >>> 16 & 255];
        t3i = r1_t3_part ^ TE1[s0i >>> 8 & 255];
      } else {
        const s3i = byteSwap2(ctrNum) ^ k3;
        t1i = r1_t1_part ^ TE2[s3i >>> 16 & 255];
        t2i = r1_t2_part ^ TE1[s3i >>> 8 & 255];
        t3i = r1_t3_part ^ TE0[s3i & 255];
      }
      const u0_base = TE1[t1i >>> 8 & 255] ^ TE2[t2i >>> 16 & 255] ^ TE3[t3i >>> 24] ^ k8;
      const u1_base = TE0[t1i & 255] ^ TE1[t2i >>> 8 & 255] ^ TE2[t3i >>> 16 & 255] ^ k9;
      const u2_base = TE0[t2i & 255] ^ TE1[t3i >>> 8 & 255] ^ TE3[t1i >>> 24] ^ k10;
      const u3_base = TE0[t3i & 255] ^ TE2[t1i >>> 16 & 255] ^ TE3[t2i >>> 24] ^ k11;
      ctrChunkR12Univ(r1_t0_base, u0_base, u1_base, u2_base, u3_base, lo, kb, isCtrLE, src32, dst32, p, end, o);
      const blocksDone = end - p >>> 2;
      const nextCtr = ctrNum + blocksDone >>> 0;
      if (!isCtr32 && !isCtrLE && nextCtr < ctrNum) {
        const w2 = byteSwap2(c2) + 1 >>> 0;
        c2 = byteSwap2(w2);
        if (w2 === 0) {
          const w1 = byteSwap2(c1) + 1 >>> 0;
          c1 = byteSwap2(w1);
          if (w1 === 0)
            c0 = byteSwap2(byteSwap2(c0) + 1 >>> 0);
        }
        const s0c = c0 ^ k0, s1c = c1 ^ k1, s2c = c2 ^ k2;
        r1_t0_base = TE0[s0c & 255] ^ TE1[s1c >>> 8 & 255] ^ TE2[s2c >>> 16 & 255] ^ k4;
        r1_t1_part = TE0[s1c & 255] ^ TE1[s2c >>> 8 & 255] ^ TE3[s0c >>> 24] ^ k5;
        r1_t2_part = TE0[s2c & 255] ^ TE2[s0c >>> 16 & 255] ^ TE3[s1c >>> 24] ^ k6;
        r1_t3_part = TE1[s0c >>> 8 & 255] ^ TE2[s1c >>> 16 & 255] ^ TE3[s2c >>> 24] ^ k7;
      }
      ctrNum = nextCtr;
      p = end;
    }
    if (isCtrLE)
      c0 = ctrNum;
    else
      c3 = byteSwap2(ctrNum);
    BLK[0] = c0;
    BLK[1] = c1;
    BLK[2] = c2;
    BLK[3] = c3;
  }
  var MAX_ALIGNED_CHUNK = 1073741824;
  function ctrCoreXK(totalWords, isCtrLE, isCtr32, c0, c1, c2, c3, src, dst) {
    const len = src.length;
    const full = len - len % BLOCK_SIZE2;
    if (full > 0) {
      if (isLE2 && ((src.byteOffset | dst.byteOffset) & 3) === 0) {
        let off = 0;
        while (off < full) {
          const chunk = full - off > MAX_ALIGNED_CHUNK ? MAX_ALIGNED_CHUNK : full - off;
          const n32 = chunk >>> 2;
          const s32 = new Int32Array(src.buffer, src.byteOffset + off, n32);
          const d32 = new Int32Array(dst.buffer, dst.byteOffset + off, n32);
          ctrWordsXK(totalWords, isCtrLE, isCtr32, c0, c1, c2, c3, s32, d32, n32);
          c0 = BLK[0];
          c1 = BLK[1];
          c2 = BLK[2];
          c3 = BLK[3];
          off += chunk;
        }
      } else {
        try {
          let off = 0;
          while (off < full) {
            const chunk = full - off > 4096 ? 4096 : full - off;
            const n32 = chunk >>> 2;
            for (let i = 0, p = off; i < n32; i++, p += 4)
              IO_CHUNK[i] = le32(src, p);
            ctrWordsXK(totalWords, isCtrLE, isCtr32, c0, c1, c2, c3, IO_CHUNK, IO_CHUNK, n32);
            c0 = BLK[0];
            c1 = BLK[1];
            c2 = BLK[2];
            c3 = BLK[3];
            for (let i = 0, p = off; i < n32; i++, p += 4)
              putLE32(dst, p, IO_CHUNK[i]);
            off += chunk;
          }
        } finally {
          IO_CHUNK.fill(0);
        }
      }
    }
    if (full < len) {
      aesEncBlockXK(c0, c1, c2, c3, totalWords);
      try {
        putLE32(CTR_TAIL, 0, BLK[0]);
        putLE32(CTR_TAIL, 4, BLK[1]);
        putLE32(CTR_TAIL, 8, BLK[2]);
        putLE32(CTR_TAIL, 12, BLK[3]);
        for (let i = full, pos = 0; i < len; i++, pos++)
          dst[i] = src[i] ^ CTR_TAIL[pos];
      } finally {
        CTR_TAIL.fill(0);
      }
    }
    BLK[0] = c0;
    BLK[1] = c1;
    BLK[2] = c2;
    BLK[3] = c3;
  }
  function feedAeadLengths(wipeLen, aadLen, dataLen, rev) {
    const aBits = aadLen * 8;
    const dBits = dataLen * 8;
    const ahi = Math.floor(aBits / 4294967296) | 0;
    const alo = aBits | 0;
    const dhi = Math.floor(dBits / 4294967296) | 0;
    const dlo = dBits | 0;
    if (rev)
      _ghashScratchWord(wipeLen, dhi, dlo, ahi, alo);
    else
      _ghashScratchWord(wipeLen, ahi, alo, dhi, dlo);
  }
  var gcm = /* @__PURE__ */ wrapCipher({ blockSize: 16, nonceLength: 12, tagLength: 16, withAAD: true, varSizeNonce: true }, function aesgcm(key, nonce, AAD, ...extra) {
    _checkExtraAAD(extra, true);
    if (nonce.length < 8)
      throw new Error("aes/gcm: invalid nonce length");
    const tagLength = 16;
    const is96 = nonce.length === 12;
    function initGcm(tw, dataLen) {
      const aadLen = AAD ? AAD.length : 0;
      aesEncBlockXK(0, 0, 0, 0, tw);
      const macLen = is96 ? dataLen + aadLen : dataLen + aadLen + nonce.length;
      const wipeLen = _ghashScratchInit(byteSwap2(BLK[0]), byteSwap2(BLK[1]), byteSwap2(BLK[2]), byteSwap2(BLK[3]), macLen);
      let j0;
      let j1;
      let j2;
      let j3;
      if (is96) {
        j0 = le32(nonce, 0);
        j1 = le32(nonce, 4);
        j2 = le32(nonce, 8);
        j3 = 16777216;
      } else {
        _ghashScratchUpdate(wipeLen, nonce, false);
        const nb = nonce.length * 8;
        _ghashScratchWord(wipeLen, 0, 0, Math.floor(nb / 4294967296) | 0, nb | 0);
        const st = _ghashScratchState();
        j0 = byteSwap2(st[0]);
        j1 = byteSwap2(st[1]);
        j2 = byteSwap2(st[2]);
        j3 = byteSwap2(st[3]);
        _ghashScratchReset();
      }
      aesEncBlockXK(j0, j1, j2, j3, tw);
      const tm0 = byteSwap2(BLK[0]);
      const tm1 = byteSwap2(BLK[1]);
      const tm2 = byteSwap2(BLK[2]);
      const tm3 = byteSwap2(BLK[3]);
      const c3 = byteSwap2(byteSwap2(j3) + 1 >>> 0);
      return { wipeLen, aadLen, j0, j1, j2, c3, tm0, tm1, tm2, tm3 };
    }
    return {
      encrypt(plaintext) {
        const len = plaintext.length;
        let wipeLen = 0;
        try {
          const tw = expandKeyInto(key, XK);
          const out = new Uint8Array(len + tagLength);
          const g = initGcm(tw, len);
          wipeLen = g.wipeLen;
          const ct = out.subarray(0, len);
          ctrCoreXK(tw, false, true, g.j0, g.j1, g.j2, g.c3, plaintext, ct);
          if (AAD && g.aadLen)
            _ghashScratchUpdate(wipeLen, AAD, false);
          if (len)
            _ghashScratchUpdate(wipeLen, ct, false);
          feedAeadLengths(wipeLen, g.aadLen, len, false);
          _ghashScratchDigest(out, len, g.tm0, g.tm1, g.tm2, g.tm3, false);
          return out;
        } finally {
          XK.fill(0);
          BLK.fill(0);
          if (wipeLen)
            _ghashScratchWipe(wipeLen);
        }
      },
      decrypt(ciphertext) {
        const data = ciphertext.subarray(0, -tagLength);
        const passedTag = ciphertext.subarray(-tagLength);
        const len = data.length;
        let wipeLen = 0;
        try {
          const tw = expandKeyInto(key, XK);
          const g = initGcm(tw, len);
          wipeLen = g.wipeLen;
          if (AAD && g.aadLen)
            _ghashScratchUpdate(wipeLen, AAD, false);
          if (len)
            _ghashScratchUpdate(wipeLen, data, false);
          feedAeadLengths(wipeLen, g.aadLen, len, false);
          _ghashScratchDigest(AEAD_TAG, 0, g.tm0, g.tm1, g.tm2, g.tm3, false);
          if (!equalBytes(AEAD_TAG, passedTag))
            throw new Error("aes-gcm: invalid tag");
          const out = new Uint8Array(len);
          ctrCoreXK(tw, false, true, g.j0, g.j1, g.j2, g.c3, data, out);
          return out;
        } finally {
          XK.fill(0);
          BLK.fill(0);
          AEAD_TAG.fill(0);
          if (wipeLen)
            _ghashScratchWipe(wipeLen);
        }
      }
    };
  });

  // node_modules/@noble/ciphers/_arx.js
  function rotl2(a, b) {
    return a << b | a >>> 32 - b;
  }
  function _getPoly1305Output(length, output, key, nonce, AAD) {
    const out = getOutput(length, output, false);
    if (output && (overlapBytes(out, key) || overlapBytes(out, nonce)))
      throw new RangeError("output overlapping key or nonce is not supported");
    if (output && AAD && overlapBytes(out, AAD))
      throw new RangeError("output overlapping AAD is not supported");
    return out;
  }

  // node_modules/@noble/ciphers/_poly1305.js
  var TWO_22 = 4194304;
  var INV_22 = 1 / 4194304;
  var INV_32 = 1 / 4294967296;
  function polyCarryFold(st, off) {
    let c = 0;
    for (let i = 0; i < 5; i++) {
      const v = st[off + i] + c;
      c = Math.floor(v * INV_22);
      st[off + i] = v - c * TWO_22;
    }
    let h5 = st[off + 5] + c;
    c = Math.floor(h5 / 1048576);
    st[off + 5] = h5 - c * 1048576;
    let h0 = st[off] + c * 5;
    c = Math.floor(h0 * INV_22);
    st[off] = h0 - c * TWO_22;
    for (let i = 1; i < 5; i++) {
      const v = st[off + i] + c;
      c = v >>> 22;
      st[off + i] = v & 4194303;
    }
    h5 = st[off + 5] + c;
    c = h5 >>> 20;
    st[off + 5] = h5 & 1048575;
    h0 = st[off] + c * 5;
    c = h0 >>> 22;
    st[off] = h0 & 4194303;
    st[off + 1] += c;
  }
  function _polyInitR2(st) {
    const r0 = st[6];
    const r1 = st[7];
    const r2 = st[8];
    const r3 = st[9];
    const r4 = st[10];
    const r5 = st[11];
    const s1 = 20 * r1;
    const s2 = 20 * r2;
    const s3 = 20 * r3;
    const s4 = 20 * r4;
    const s5 = 20 * r5;
    st[12] = r0 * r0 + r1 * s5 + r2 * s4 + r3 * s3 + r4 * s2 + r5 * s1;
    st[13] = r0 * r1 + r1 * r0 + r2 * s5 + r3 * s4 + r4 * s3 + r5 * s2;
    st[14] = r0 * r2 + r1 * r1 + r2 * r0 + r3 * s5 + r4 * s4 + r5 * s3;
    st[15] = r0 * r3 + r1 * r2 + r2 * r1 + r3 * r0 + r4 * s5 + r5 * s4;
    st[16] = r0 * r4 + r1 * r3 + r2 * r2 + r3 * r1 + r4 * r0 + r5 * s5;
    st[17] = r0 * r5 + r1 * r4 + r2 * r3 + r3 * r2 + r4 * r1 + r5 * r0;
    polyCarryFold(st, 12);
  }
  function _polyBlocks2Way(st, m32, n32) {
    let h0 = st[0];
    let h1 = st[1];
    let h2 = st[2];
    let h3 = st[3];
    let h4 = st[4];
    let h5 = st[5];
    const r0 = st[6];
    const r1 = st[7];
    const r2 = st[8];
    const r3 = st[9];
    const r4 = st[10];
    const r5 = st[11];
    const q0 = st[12];
    const q1 = st[13];
    const q2 = st[14];
    const q3 = st[15];
    const q4 = st[16];
    const q5 = st[17];
    const s1 = 20 * r1;
    const s2 = 20 * r2;
    const s3 = 20 * r3;
    const s4 = 20 * r4;
    const s5 = 20 * r5;
    const p1 = 20 * q1;
    const p2 = 20 * q2;
    const p3 = 20 * q3;
    const p4 = 20 * q4;
    const p5 = 20 * q5;
    for (let i = 0; i < n32; i += 8) {
      const a0 = m32[i];
      const a1 = m32[i + 1];
      const a2 = m32[i + 2];
      const a3 = m32[i + 3];
      const b0 = m32[i + 4];
      const b1 = m32[i + 5];
      const b2 = m32[i + 6];
      const b3 = m32[i + 7];
      h0 += a0 & 4194303;
      h1 += (a0 >>> 22 | a1 << 10) & 4194303;
      h2 += (a1 >>> 12 | a2 << 20) & 4194303;
      h3 += a2 >>> 2 & 4194303;
      h4 += (a2 >>> 24 | a3 << 8) & 4194303;
      h5 += a3 >>> 14 | 262144;
      const m0 = b0 & 4194303;
      const m1 = (b0 >>> 22 | b1 << 10) & 4194303;
      const m2 = (b1 >>> 12 | b2 << 20) & 4194303;
      const m3 = b2 >>> 2 & 4194303;
      const m4 = (b2 >>> 24 | b3 << 8) & 4194303;
      const m5 = b3 >>> 14 | 262144;
      const d0 = h0 * q0 + h1 * p5 + h2 * p4 + h3 * p3 + h4 * p2 + h5 * p1 + m0 * r0 + m1 * s5 + m2 * s4 + m3 * s3 + m4 * s2 + m5 * s1;
      const d1 = h0 * q1 + h1 * q0 + h2 * p5 + h3 * p4 + h4 * p3 + h5 * p2 + m0 * r1 + m1 * r0 + m2 * s5 + m3 * s4 + m4 * s3 + m5 * s2;
      const d2 = h0 * q2 + h1 * q1 + h2 * q0 + h3 * p5 + h4 * p4 + h5 * p3 + m0 * r2 + m1 * r1 + m2 * r0 + m3 * s5 + m4 * s4 + m5 * s3;
      const d3 = h0 * q3 + h1 * q2 + h2 * q1 + h3 * q0 + h4 * p5 + h5 * p4 + m0 * r3 + m1 * r2 + m2 * r1 + m3 * r0 + m4 * s5 + m5 * s4;
      const d4 = h0 * q4 + h1 * q3 + h2 * q2 + h3 * q1 + h4 * q0 + h5 * p5 + m0 * r4 + m1 * r3 + m2 * r2 + m3 * r1 + m4 * r0 + m5 * s5;
      const d5 = h0 * q5 + h1 * q4 + h2 * q3 + h3 * q2 + h4 * q1 + h5 * q0 + m0 * r5 + m1 * r4 + m2 * r3 + m3 * r2 + m4 * r1 + m5 * r0;
      const c0 = d0 * INV_22 | 0;
      const c1 = d1 * INV_22 | 0;
      const c2 = d2 * INV_22 | 0;
      const c3 = d3 * INV_22 | 0;
      const c4 = d4 * INV_22 | 0;
      const c5 = d5 * INV_22 | 0;
      const t0 = (d0 & 4194303) + c5 * 20;
      const t1 = (d1 & 4194303) + c0;
      const t2 = (d2 & 4194303) + c1;
      const t3 = (d3 & 4194303) + c2;
      const t4 = (d4 & 4194303) + c3;
      const t5 = (d5 & 4194303) + c4;
      h0 = (t0 & 4194303) + (t5 >>> 22) * 20;
      h1 = (t1 & 4194303) + (t0 >>> 22);
      h2 = (t2 & 4194303) + (t1 >>> 22);
      h3 = (t3 & 4194303) + (t2 >>> 22);
      h4 = (t4 & 4194303) + (t3 >>> 22);
      h5 = (t5 & 4194303) + (t4 >>> 22);
    }
    st[0] = h0;
    st[1] = h1;
    st[2] = h2;
    st[3] = h3;
    st[4] = h4;
    st[5] = h5;
  }
  function _polyStep1(st, w0, w1, w2, w3, hibit = 262144) {
    const r0 = st[6];
    const r1 = st[7];
    const r2 = st[8];
    const r3 = st[9];
    const r4 = st[10];
    const r5 = st[11];
    const s1 = 20 * r1;
    const s2 = 20 * r2;
    const s3 = 20 * r3;
    const s4 = 20 * r4;
    const s5 = 20 * r5;
    const h0 = st[0] + (w0 & 4194303);
    const h1 = st[1] + ((w0 >>> 22 | w1 << 10) & 4194303);
    const h2 = st[2] + ((w1 >>> 12 | w2 << 20) & 4194303);
    const h3 = st[3] + (w2 >>> 2 & 4194303);
    const h4 = st[4] + ((w2 >>> 24 | w3 << 8) & 4194303);
    const h5 = st[5] + (w3 >>> 14 | hibit);
    const d0 = h0 * r0 + h1 * s5 + h2 * s4 + h3 * s3 + h4 * s2 + h5 * s1;
    const d1 = h0 * r1 + h1 * r0 + h2 * s5 + h3 * s4 + h4 * s3 + h5 * s2;
    const d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s5 + h4 * s4 + h5 * s3;
    const d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s5 + h5 * s4;
    const d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0 + h5 * s5;
    const d5 = h0 * r5 + h1 * r4 + h2 * r3 + h3 * r2 + h4 * r1 + h5 * r0;
    const c0 = d0 * INV_22 | 0;
    const c1 = d1 * INV_22 | 0;
    const c2 = d2 * INV_22 | 0;
    const c3 = d3 * INV_22 | 0;
    const c4 = d4 * INV_22 | 0;
    const c5 = d5 * INV_22 | 0;
    const t0 = (d0 & 4194303) + c5 * 20;
    const t1 = (d1 & 4194303) + c0;
    const t2 = (d2 & 4194303) + c1;
    const t3 = (d3 & 4194303) + c2;
    const t4 = (d4 & 4194303) + c3;
    const t5 = (d5 & 4194303) + c4;
    st[0] = (t0 & 4194303) + (t5 >>> 22) * 20;
    st[1] = (t1 & 4194303) + (t0 >>> 22);
    st[2] = (t2 & 4194303) + (t1 >>> 22);
    st[3] = (t3 & 4194303) + (t2 >>> 22);
    st[4] = (t4 & 4194303) + (t3 >>> 22);
    st[5] = (t5 & 4194303) + (t4 >>> 22);
  }
  function _polyInitKey(st, k0, k1, k2, k3, wantR2) {
    k0 &= 268435455;
    k1 &= 268435452;
    k2 &= 268435452;
    k3 &= 268435452;
    st.fill(0, 0, 6);
    st[6] = k0 & 4194303;
    st[7] = (k0 >>> 22 | k1 << 10) & 4194303;
    st[8] = (k1 >>> 12 | k2 << 20) & 4194303;
    st[9] = k2 >>> 2 & 4194303;
    st[10] = (k2 >>> 24 | k3 << 8) & 4194303;
    st[11] = k3 >>> 14;
    if (wantR2)
      _polyInitR2(st);
  }
  function _polyFinalize(st, pad, out, off) {
    polyCarryFold(st, 0);
    let h0 = st[0];
    let h1 = st[1];
    let h2 = st[2];
    let h3 = st[3];
    let h4 = st[4];
    let h5 = st[5];
    let g0 = h0 + 5;
    let c = g0 >>> 22;
    g0 &= 4194303;
    let g1 = h1 + c;
    c = g1 >>> 22;
    g1 &= 4194303;
    let g2 = h2 + c;
    c = g2 >>> 22;
    g2 &= 4194303;
    let g3 = h3 + c;
    c = g3 >>> 22;
    g3 &= 4194303;
    let g4 = h4 + c;
    c = g4 >>> 22;
    g4 &= 4194303;
    let g5 = h5 + c;
    c = g5 >>> 20;
    g5 &= 1048575;
    const mask = -c;
    const nmask = ~mask;
    h0 = h0 & nmask | g0 & mask;
    h1 = h1 & nmask | g1 & mask;
    h2 = h2 & nmask | g2 & mask;
    h3 = h3 & nmask | g3 & mask;
    h4 = h4 & nmask | g4 & mask;
    h5 = h5 & nmask | g5 & mask;
    let f = 0;
    for (let i = 0; i < 4; i++) {
      const oi = i === 0 ? (h0 | h1 << 22) >>> 0 : i === 1 ? (h1 >>> 10 | h2 << 12) >>> 0 : i === 2 ? (h2 >>> 20 | h3 << 2 | h4 << 24) >>> 0 : (h4 >>> 8 | h5 << 14) >>> 0;
      f = oi + pad[i] + Math.floor(f * INV_32);
      const w = f | 0;
      out[off + i * 4] = w;
      out[off + i * 4 + 1] = w >>> 8;
      out[off + i * 4 + 2] = w >>> 16;
      out[off + i * 4 + 3] = w >>> 24;
    }
  }

  // node_modules/@noble/ciphers/chacha.js
  function chachaCore(s, k, n, out, cnt, rounds = 20) {
    let y00 = s[0], y01 = s[1], y02 = s[2], y03 = s[3], y04 = k[0], y05 = k[1], y06 = k[2], y07 = k[3], y08 = k[4], y09 = k[5], y10 = k[6], y11 = k[7], y12 = cnt, y13 = n[0], y14 = n[1], y15 = n[2];
    let x00 = y00, x01 = y01, x02 = y02, x03 = y03, x04 = y04, x05 = y05, x06 = y06, x07 = y07, x08 = y08, x09 = y09, x10 = y10, x11 = y11, x12 = y12, x13 = y13, x14 = y14, x15 = y15;
    for (let r = 0; r < rounds; r += 2) {
      x00 = x00 + x04 | 0;
      x12 = rotl2(x12 ^ x00, 16);
      x08 = x08 + x12 | 0;
      x04 = rotl2(x04 ^ x08, 12);
      x00 = x00 + x04 | 0;
      x12 = rotl2(x12 ^ x00, 8);
      x08 = x08 + x12 | 0;
      x04 = rotl2(x04 ^ x08, 7);
      x01 = x01 + x05 | 0;
      x13 = rotl2(x13 ^ x01, 16);
      x09 = x09 + x13 | 0;
      x05 = rotl2(x05 ^ x09, 12);
      x01 = x01 + x05 | 0;
      x13 = rotl2(x13 ^ x01, 8);
      x09 = x09 + x13 | 0;
      x05 = rotl2(x05 ^ x09, 7);
      x02 = x02 + x06 | 0;
      x14 = rotl2(x14 ^ x02, 16);
      x10 = x10 + x14 | 0;
      x06 = rotl2(x06 ^ x10, 12);
      x02 = x02 + x06 | 0;
      x14 = rotl2(x14 ^ x02, 8);
      x10 = x10 + x14 | 0;
      x06 = rotl2(x06 ^ x10, 7);
      x03 = x03 + x07 | 0;
      x15 = rotl2(x15 ^ x03, 16);
      x11 = x11 + x15 | 0;
      x07 = rotl2(x07 ^ x11, 12);
      x03 = x03 + x07 | 0;
      x15 = rotl2(x15 ^ x03, 8);
      x11 = x11 + x15 | 0;
      x07 = rotl2(x07 ^ x11, 7);
      x00 = x00 + x05 | 0;
      x15 = rotl2(x15 ^ x00, 16);
      x10 = x10 + x15 | 0;
      x05 = rotl2(x05 ^ x10, 12);
      x00 = x00 + x05 | 0;
      x15 = rotl2(x15 ^ x00, 8);
      x10 = x10 + x15 | 0;
      x05 = rotl2(x05 ^ x10, 7);
      x01 = x01 + x06 | 0;
      x12 = rotl2(x12 ^ x01, 16);
      x11 = x11 + x12 | 0;
      x06 = rotl2(x06 ^ x11, 12);
      x01 = x01 + x06 | 0;
      x12 = rotl2(x12 ^ x01, 8);
      x11 = x11 + x12 | 0;
      x06 = rotl2(x06 ^ x11, 7);
      x02 = x02 + x07 | 0;
      x13 = rotl2(x13 ^ x02, 16);
      x08 = x08 + x13 | 0;
      x07 = rotl2(x07 ^ x08, 12);
      x02 = x02 + x07 | 0;
      x13 = rotl2(x13 ^ x02, 8);
      x08 = x08 + x13 | 0;
      x07 = rotl2(x07 ^ x08, 7);
      x03 = x03 + x04 | 0;
      x14 = rotl2(x14 ^ x03, 16);
      x09 = x09 + x14 | 0;
      x04 = rotl2(x04 ^ x09, 12);
      x03 = x03 + x04 | 0;
      x14 = rotl2(x14 ^ x03, 8);
      x09 = x09 + x14 | 0;
      x04 = rotl2(x04 ^ x09, 7);
    }
    let oi = 0;
    out[oi++] = y00 + x00 | 0;
    out[oi++] = y01 + x01 | 0;
    out[oi++] = y02 + x02 | 0;
    out[oi++] = y03 + x03 | 0;
    out[oi++] = y04 + x04 | 0;
    out[oi++] = y05 + x05 | 0;
    out[oi++] = y06 + x06 | 0;
    out[oi++] = y07 + x07 | 0;
    out[oi++] = y08 + x08 | 0;
    out[oi++] = y09 + x09 | 0;
    out[oi++] = y10 + x10 | 0;
    out[oi++] = y11 + x11 | 0;
    out[oi++] = y12 + x12 | 0;
    out[oi++] = y13 + x13 | 0;
    out[oi++] = y14 + x14 | 0;
    out[oi++] = y15 + x15 | 0;
  }
  var SIGMA32 = /* @__PURE__ */ Uint32Array.of(1634760805, 857760878, 2036477234, 1797285236);
  var AEAD_K = /* @__PURE__ */ new Uint32Array(8);
  var AEAD_N = /* @__PURE__ */ new Uint32Array(3);
  var AEAD_I = /* @__PURE__ */ new Uint32Array(4);
  var AEAD_I1 = /* @__PURE__ */ (() => AEAD_I.subarray(1))();
  var BLK_U8 = /* @__PURE__ */ new Uint8Array(64);
  var BLK_U32 = /* @__PURE__ */ (() => new Uint32Array(BLK_U8.buffer))();
  var CHUNK_U8 = /* @__PURE__ */ new Uint8Array(4096);
  var CHUNK_I32 = /* @__PURE__ */ (() => new Int32Array(CHUNK_U8.buffer))();
  var POLY_ST = /* @__PURE__ */ new Float64Array(18);
  var POLY_PAD = /* @__PURE__ */ new Uint32Array(4);
  var TAG_BUF = /* @__PURE__ */ new Uint8Array(16);
  function i32le(b, i) {
    return b[i] | b[i + 1] << 8 | b[i + 2] << 16 | b[i + 3] << 24;
  }
  var MAX_AEAD_LENGTH = 4294967294 * 64;
  function checkAeadLength(len) {
    if (len > MAX_AEAD_LENGTH)
      throw new Error("arx: counter overflow");
  }
  function loadAeadKeyNonce(key, nonce, isX) {
    if (key.length !== 32)
      abytes2(key, 32, "arx key");
    for (let i = 0; i < 8; i++)
      AEAD_K[i] = i32le(key, i * 4);
    if (isX) {
      if (nonce.length !== 24)
        throw new Error("arx: extended nonce must be 24 bytes");
      for (let i = 0; i < 4; i++)
        AEAD_I[i] = i32le(nonce, i * 4);
      chachaCore(SIGMA32, AEAD_K, AEAD_I1, BLK_U32, AEAD_I[0]);
      AEAD_K[0] = BLK_U32[0] - SIGMA32[0] | 0;
      AEAD_K[1] = BLK_U32[1] - SIGMA32[1] | 0;
      AEAD_K[2] = BLK_U32[2] - SIGMA32[2] | 0;
      AEAD_K[3] = BLK_U32[3] - SIGMA32[3] | 0;
      AEAD_K[4] = BLK_U32[12] - AEAD_I[0] | 0;
      AEAD_K[5] = BLK_U32[13] - AEAD_I[1] | 0;
      AEAD_K[6] = BLK_U32[14] - AEAD_I[2] | 0;
      AEAD_K[7] = BLK_U32[15] - AEAD_I[3] | 0;
      AEAD_N[0] = 0;
      AEAD_N[1] = i32le(nonce, 16);
      AEAD_N[2] = i32le(nonce, 20);
    } else {
      if (nonce.length !== 12)
        throw new Error("arx: nonce must be 12 or 16 bytes");
      AEAD_N[0] = i32le(nonce, 0);
      AEAD_N[1] = i32le(nonce, 4);
      AEAD_N[2] = i32le(nonce, 8);
    }
  }
  function xorAeadPayload(src, dst) {
    const len = src.length;
    const fullBytes = len - len % 64;
    let cnt = 1;
    if (fullBytes > 0) {
      if (isLE2 && ((src.byteOffset | dst.byteOffset) & 3) === 0) {
        const d32 = u32(src);
        const o32 = u32(dst);
        const fullWords = fullBytes / 4;
        for (let p = 0; p < fullWords; p += 16, cnt++) {
          chachaCore(SIGMA32, AEAD_K, AEAD_N, BLK_U32, cnt);
          for (let j = 0; j < 16; j++)
            o32[p + j] = d32[p + j] ^ BLK_U32[j];
        }
      } else {
        for (let pos = 0; pos < fullBytes; pos += 64, cnt++) {
          chachaCore(SIGMA32, AEAD_K, AEAD_N, BLK_U32, cnt);
          if (!isLE2)
            swap32IfBE2(BLK_U32);
          for (let j = 0; j < 64; j++)
            dst[pos + j] = src[pos + j] ^ BLK_U8[j];
        }
      }
    }
    const rem = len - fullBytes;
    if (rem > 0) {
      chachaCore(SIGMA32, AEAD_K, AEAD_N, BLK_U32, cnt);
      if (!isLE2)
        swap32IfBE2(BLK_U32);
      for (let j = 0; j < rem; j++)
        dst[fullBytes + j] = src[fullBytes + j] ^ BLK_U8[j];
    }
  }
  function absorbPadded(buf) {
    const len = buf.length;
    let pos = 0;
    if (len >= 128 && isLE2) {
      const full32 = len - len % 32;
      if ((buf.byteOffset & 3) === 0) {
        _polyBlocks2Way(POLY_ST, new Int32Array(buf.buffer, buf.byteOffset, full32 / 4), full32 / 4);
        pos = full32;
      } else {
        for (; pos < full32; ) {
          const take = Math.min(4096, full32 - pos);
          CHUNK_U8.set(buf.subarray(pos, pos + take));
          _polyBlocks2Way(POLY_ST, CHUNK_I32, take >>> 2);
          pos += take;
        }
        CHUNK_I32.fill(0);
      }
    }
    const full16 = len - len % 16;
    for (; pos < full16; pos += 16) {
      _polyStep1(POLY_ST, i32le(buf, pos), i32le(buf, pos + 4), i32le(buf, pos + 8), i32le(buf, pos + 12));
    }
    const rem = len - full16;
    if (rem > 0) {
      BLK_U32.fill(0, 0, 4);
      for (let j = 0; j < rem; j++)
        BLK_U8[j] = buf[full16 + j];
      _polyStep1(POLY_ST, i32le(BLK_U8, 0), i32le(BLK_U8, 4), i32le(BLK_U8, 8), i32le(BLK_U8, 12));
    }
  }
  function computeTag(ct, aad, tagOut, off, authKey) {
    const aadLen = aad ? aad.length : 0;
    const wantR2 = isLE2 && (ct.length >= 128 || aadLen >= 128);
    if (authKey) {
      for (let i = 0; i < 4; i++)
        POLY_PAD[i] = i32le(authKey, 16 + i * 4) >>> 0;
      _polyInitKey(POLY_ST, i32le(authKey, 0), i32le(authKey, 4), i32le(authKey, 8), i32le(authKey, 12), wantR2);
    } else {
      chachaCore(SIGMA32, AEAD_K, AEAD_N, BLK_U32, 0);
      POLY_PAD[0] = BLK_U32[4];
      POLY_PAD[1] = BLK_U32[5];
      POLY_PAD[2] = BLK_U32[6];
      POLY_PAD[3] = BLK_U32[7];
      _polyInitKey(POLY_ST, BLK_U32[0] | 0, BLK_U32[1] | 0, BLK_U32[2] | 0, BLK_U32[3] | 0, wantR2);
    }
    if (aadLen > 0)
      absorbPadded(aad);
    if (ct.length > 0)
      absorbPadded(ct);
    _polyStep1(POLY_ST, aadLen | 0, Math.floor(aadLen / 4294967296) | 0, ct.length | 0, Math.floor(ct.length / 4294967296) | 0);
    _polyFinalize(POLY_ST, POLY_PAD, tagOut, off);
  }
  function wipeAead(clearTag) {
    AEAD_K.fill(0);
    AEAD_N.fill(0);
    AEAD_I.fill(0);
    BLK_U32.fill(0);
    POLY_ST.fill(0);
    POLY_PAD.fill(0);
    if (clearTag)
      TAG_BUF.fill(0);
  }
  function pinAAD(AAD) {
    return AAD === void 0 ? void 0 : abytes2(AAD, void 0, "AAD").subarray(0, AAD.length);
  }
  function makeAead(isX) {
    return (key, nonce, AAD, ...extra) => {
      _checkExtraAAD(extra, true);
      return {
        encrypt(plaintext, output) {
          const aad = pinAAD(AAD);
          const plength = plaintext.length;
          checkAeadLength(plength);
          const out = _getPoly1305Output(plength + 16, output, key, nonce, aad);
          const oPlain = out.subarray(0, plength);
          try {
            loadAeadKeyNonce(key, nonce, isX);
            let src = plaintext;
            if (output && overlapBytes(plaintext, oPlain) && plaintext.byteOffset < oPlain.byteOffset) {
              oPlain.set(plaintext);
              src = oPlain;
            }
            xorAeadPayload(src, oPlain);
            computeTag(oPlain, aad, out, plength);
            return out;
          } finally {
            wipeAead(false);
          }
        },
        decrypt(ciphertext, output) {
          const aad = pinAAD(AAD);
          const plength = ciphertext.length - 16;
          checkAeadLength(plength);
          const out = _getPoly1305Output(plength, output, key, nonce);
          const data = ciphertext.subarray(0, plength);
          const passedTag = ciphertext.subarray(plength);
          try {
            loadAeadKeyNonce(key, nonce, isX);
            computeTag(data, aad, TAG_BUF, 0);
            if (!equalBytes(passedTag, TAG_BUF))
              throw new Error("invalid tag");
            let src = data;
            if (output && overlapBytes(data, out) && data.byteOffset < out.byteOffset) {
              out.set(data);
              src = out;
            }
            xorAeadPayload(src, out);
            return out;
          } finally {
            wipeAead(true);
          }
        }
      };
    };
  }
  var chacha20poly1305 = /* @__PURE__ */ wrapCipher(
    { blockSize: 64, nonceLength: 12, tagLength: 16, withAAD: true },
    /* @__PURE__ */ makeAead(false)
  );

  // packages/pqc-overlay/src/aead.ts
  function split(sealed) {
    if (sealed.length < 16) throw new Error("AEAD output shorter than the authentication tag");
    return { ciphertext: sealed.slice(0, sealed.length - 16), tag: sealed.slice(sealed.length - 16) };
  }
  function join(sealed) {
    const out = new Uint8Array(sealed.ciphertext.length + sealed.tag.length);
    out.set(sealed.ciphertext, 0);
    out.set(sealed.tag, sealed.ciphertext.length);
    return out;
  }
  function aeadSeal(alg, key, nonce, plaintext, aad) {
    const sealed = alg === "AES-256-GCM" ? gcm(key, nonce, aad).encrypt(plaintext) : chacha20poly1305(key, nonce, aad).encrypt(plaintext);
    return split(sealed);
  }
  function aeadOpen(alg, key, nonce, sealed, aad) {
    try {
      const cipher = alg === "AES-256-GCM" ? gcm(key, nonce, aad) : chacha20poly1305(key, nonce, aad);
      return cipher.decrypt(join(sealed));
    } catch {
      return null;
    }
  }

  // node_modules/@noble/hashes/hmac.js
  var _HMAC = class {
    oHash;
    iHash;
    blockLen;
    outputLen;
    canXOF = false;
    finished = false;
    destroyed = false;
    constructor(hash, key) {
      ahash(hash);
      abytes(key, void 0, "key");
      this.iHash = hash.create();
      if (typeof this.iHash.update !== "function")
        throw new Error("expected Hash instance");
      this.blockLen = this.iHash.blockLen;
      this.outputLen = this.iHash.outputLen;
      const blockLen = this.blockLen;
      const pad = new Uint8Array(blockLen);
      let hashedKey;
      let oHash;
      try {
        if (key.length > blockLen) {
          const keyHash = hash.create();
          try {
            hashedKey = new Uint8Array(_checkOutputLength(keyHash.outputLen));
            keyHash.update(key).digestInto(hashedKey);
          } finally {
            keyHash.destroy();
          }
        }
        pad.set(hashedKey ?? key);
        for (let i = 0; i < pad.length; i++)
          pad[i] ^= 54;
        this.iHash.update(pad);
        this.oHash = oHash = hash.create();
        for (let i = 0; i < pad.length; i++)
          pad[i] ^= 54 ^ 92;
        oHash.update(pad);
      } catch (error) {
        this.iHash.destroy();
        oHash?.destroy();
        throw error;
      } finally {
        clean(pad);
        if (hashedKey)
          clean(hashedKey);
      }
    }
    update(buf) {
      aexists(this);
      this.iHash.update(buf);
      return this;
    }
    digestInto(out) {
      aexists(this);
      aoutput(out, this);
      this.finished = true;
      const buf = out.subarray(0, this.outputLen);
      this.iHash.digestInto(buf);
      this.oHash.update(buf);
      this.oHash.digestInto(buf);
      this.destroy();
    }
    digest() {
      aexists(this);
      return _digestOutput(this);
    }
    _cloneInto(to) {
      const existing = to;
      to ||= Object.create(Object.getPrototypeOf(this), {});
      const { oHash, iHash, finished, destroyed, blockLen, outputLen, canXOF } = this;
      to = to;
      to.finished = finished;
      to.destroyed = destroyed;
      to.blockLen = blockLen;
      to.outputLen = outputLen;
      to.canXOF = canXOF;
      to.oHash = oHash._cloneInto(existing?.oHash);
      to.iHash = iHash._cloneInto(existing?.iHash);
      return to;
    }
    clone() {
      return this._cloneInto();
    }
    destroy() {
      this.destroyed = true;
      this.oHash.destroy();
      this.iHash.destroy();
    }
  };
  var hmac = /* @__PURE__ */ (() => {
    const hmac_ = ((hash, key, message) => _hashOnce(new _HMAC(hash, key), message));
    hmac_.create = (hash, key) => new _HMAC(hash, key);
    return hmac_;
  })();

  // node_modules/@noble/hashes/hkdf.js
  function extract(hash, ikm, salt) {
    ahash(hash);
    if (salt === void 0)
      salt = new Uint8Array(hash.outputLen);
    return hmac(hash, salt, ikm);
  }
  var HKDF_COUNTER = /* @__PURE__ */ Uint8Array.of(0);
  var EMPTY_BUFFER = /* @__PURE__ */ Uint8Array.of();
  function expand(hash, prk, info, length = 32, _recycled) {
    ahash(hash);
    anumber(length, "length");
    abytes(prk, void 0, "prk");
    const olen = hash.outputLen;
    if (prk.length < olen)
      throw new Error('"prk" must be at least HashLen octets');
    if (length > 255 * olen)
      throw new Error("Length must be <= 255*HashLen");
    const blocks = Math.ceil(length / olen);
    if (info === void 0)
      info = EMPTY_BUFFER;
    else
      abytes(info, void 0, "info");
    if (!blocks) {
      if (_recycled)
        clean(prk);
      return new Uint8Array();
    }
    const okm = _recycled && blocks === 1 ? prk : new Uint8Array(blocks * olen);
    const { iHash, oHash } = hmac.create(hash, prk);
    const T = _recycled ? prk : new Uint8Array(olen);
    const worker = blocks > 1 ? _recycled?.iHash || hash.create() : void 0;
    for (let counter = 0; counter < blocks - 1; counter++) {
      HKDF_COUNTER[0] = counter + 1;
      const iWork = iHash._cloneInto(worker);
      if (counter)
        iWork.update(T);
      iWork.update(info).update(HKDF_COUNTER).digestInto(T);
      oHash._cloneInto(worker).update(T).digestInto(T);
      okm.set(T, olen * counter);
    }
    HKDF_COUNTER[0] = blocks;
    if (blocks > 1)
      iHash.update(T);
    iHash.update(info).update(HKDF_COUNTER).digestInto(T);
    oHash.update(T).digestInto(T);
    okm.set(T, olen * (blocks - 1));
    iHash.destroy();
    oHash.destroy();
    worker?.destroy();
    if (T !== okm)
      clean(T);
    clean(HKDF_COUNTER);
    if (length === okm.length)
      return okm;
    const res = okm.slice(0, length);
    clean(okm);
    return res;
  }

  // packages/pqc-overlay/src/kdf.ts
  var LABEL_SESS = "ELYSIUMX2-SESS-V1";
  var LABEL_COOKIE = "ELYSIUMX2-COOKIE-V1";
  var LABEL_SYNC = "ELYSIUMX2-SYNC-V1";
  function deriveHybridKeys(input) {
    const ikm = concat(input.ssPqc, input.ssTls, sha3(input.pkTls), sha3(input.sigmaBr));
    const prk = extract(sha3_256, ikm, input.sid);
    return {
      prk,
      kSess: expand(sha3_256, prk, utf8(LABEL_SESS), 32),
      kCookie: expand(sha3_256, prk, utf8(LABEL_COOKIE), 32),
      kSync: expand(sha3_256, prk, utf8(LABEL_SYNC), 32)
    };
  }
  function cookieNonce(kCookie, n) {
    return expand(sha3_256, kCookie, concat(utf8("NONCE"), uint64be(n)), 12);
  }
  function envelopeNonce(kSess, n, direction = "c2s") {
    const label = direction === "s2c" ? "ENV-NONCE-S2C" : "ENV-NONCE";
    return expand(sha3_256, kSess, concat(utf8(label), uint64be(n)), 12);
  }
  function cookieAad(pkTls, sid, n) {
    return concat(sha3(pkTls), sid, uint64be(n));
  }
  function syncMac(kSync, sid, nLast, pkTls) {
    return hmac(sha3_256, kSync, concat(sid, uint64be(nLast), sha3(pkTls)));
  }

  // node_modules/@noble/post-quantum/_hashes.js
  var KECCAK_LC_MASK = 4342146;
  function unshuffle322(x) {
    let t = (x ^ x >>> 1) & 572662306;
    x ^= t ^ t << 1;
    t = (x ^ x >>> 2) & 202116108;
    x ^= t ^ t << 2;
    t = (x ^ x >>> 4) & 15728880;
    x ^= t ^ t << 4;
    t = (x ^ x >>> 8) & 65280;
    return x ^ t ^ t << 8;
  }
  function shuffle322(x) {
    let t = (x ^ x >>> 8) & 65280;
    x ^= t ^ t << 8;
    t = (x ^ x >>> 4) & 15728880;
    x ^= t ^ t << 4;
    t = (x ^ x >>> 2) & 202116108;
    x ^= t ^ t << 2;
    t = (x ^ x >>> 1) & 572662306;
    return x ^ t ^ t << 1;
  }
  function initLCState(s) {
    s.fill(0);
    s[2] = -1;
    s[3] = -1;
    s[14] = -1;
    s[15] = -1;
    s[16] = -1;
    s[17] = -1;
    s[28] = -1;
    s[29] = -1;
    s[34] = -1;
    s[35] = -1;
    s[44] = -1;
    s[45] = -1;
  }
  function xorBytesBI(s, dstWord, src, srcOff, lanes) {
    for (let i = 0; i < lanes; i++, dstWord += 2, srcOff += 8) {
      const lo = unshuffle322(src[srcOff] | src[srcOff + 1] << 8 | src[srcOff + 2] << 16 | src[srcOff + 3] << 24);
      const hi = unshuffle322(src[srcOff + 4] | src[srcOff + 5] << 8 | src[srcOff + 6] << 16 | src[srcOff + 7] << 24);
      s[dstWord] ^= lo & 65535 | hi << 16;
      s[dstWord + 1] ^= lo >>> 16 | hi & 4294901760;
    }
  }
  function writeBILane(dst, dstOff, ev, od) {
    const lo = shuffle322(ev & 65535 | od << 16);
    const hi = shuffle322(ev >>> 16 | od & 4294901760);
    dst[dstOff] = lo;
    dst[dstOff + 1] = lo >>> 8;
    dst[dstOff + 2] = lo >>> 16;
    dst[dstOff + 3] = lo >>> 24;
    dst[dstOff + 4] = hi;
    dst[dstOff + 5] = hi >>> 8;
    dst[dstOff + 6] = hi >>> 16;
    dst[dstOff + 7] = hi >>> 24;
  }
  function writeBIState(dst, dstOff, s, nLanes) {
    writeBILane(dst, dstOff, s[0], s[1]);
    writeBILane(dst, dstOff + 8, ~s[2], ~s[3]);
    if (nLanes >= 3)
      writeBILane(dst, dstOff + 16, s[4], s[5]);
    if (nLanes === 4)
      writeBILane(dst, dstOff + 24, s[6], s[7]);
  }
  function unpackBILanes(dst, dstOff, s, lanes) {
    for (let lane = 0; lane < lanes; lane++) {
      const m = KECCAK_LC_MASK >>> lane & 1 ? -1 : 0;
      writeBILane(dst, dstOff + (lane << 3), s[lane << 1] ^ m, s[(lane << 1) + 1] ^ m);
    }
  }
  function keccakAbsorbBI(s, t, buf, rate, ds, in1, in2 = null, in3 = null) {
    const rateLanes = rate >>> 3;
    initLCState(s);
    let pos = 0;
    const absorb = (src) => {
      let off = 0;
      const len = src.length;
      if (pos > 0) {
        const need = rate - pos;
        if (len < need) {
          buf.set(src, pos);
          pos += len;
          return;
        }
        buf.set(src.subarray(0, need), pos);
        xorBytesBI(s, 0, buf, 0, rateLanes);
        _keccakP1600BI(s, t);
        off = need;
        pos = 0;
      }
      while (off + rate <= len) {
        xorBytesBI(s, 0, src, off, rateLanes);
        _keccakP1600BI(s, t);
        off += rate;
      }
      if (off < len) {
        buf.set(src.subarray(off), 0);
        pos = len - off;
      }
    };
    absorb(in1);
    if (in2 !== null)
      absorb(in2);
    if (in3 !== null)
      absorb(in3);
    const tailLanes = pos + 8 >>> 3;
    buf.fill(0, pos, tailLanes << 3);
    buf[pos] = pos === rate - 1 ? ds | 128 : ds;
    xorBytesBI(s, 0, buf, 0, tailLanes);
    if (pos < rate - 1)
      s[(rateLanes << 1) - 1] ^= 2147483648 | 0;
    _keccakP1600BI(s, t);
  }
  function keccakSqueezeBytesBI(s, t, rateLanes, out) {
    let pos = 0;
    const len = out.length;
    while (pos < len) {
      if (pos > 0)
        _keccakP1600BI(s, t);
      for (let lane = 0; lane < rateLanes && pos < len; lane++) {
        const m = KECCAK_LC_MASK >>> lane & 1 ? -1 : 0;
        const ev = s[lane << 1] ^ m;
        const od = s[(lane << 1) + 1] ^ m;
        if (len - pos >= 8) {
          writeBILane(out, pos, ev, od);
          pos += 8;
        } else {
          const lo = shuffle322(ev & 65535 | od << 16);
          const hi = shuffle322(ev >>> 16 | od & 4294901760);
          for (let b = 0; pos < len; b++, pos++) {
            out[pos] = b < 4 ? lo >>> (b << 3) : hi >>> (b - 4 << 3);
          }
        }
      }
    }
  }
  function copyN(dst, dstOff, src, srcOff, n) {
    for (let i = 0; i < n; i++)
      dst[dstOff + i] = src[srcOff + i];
  }
  function readWordBE(src, off) {
    return src[off] << 24 | src[off + 1] << 16 | src[off + 2] << 8 | src[off + 3];
  }
  function writeWordBE(dst, off, w) {
    dst[off] = w >>> 24;
    dst[off + 1] = w >>> 16;
    dst[off + 2] = w >>> 8;
    dst[off + 3] = w;
  }

  // node_modules/@noble/post-quantum/utils.js
  var abytesDoc = abytes;
  var randomBytes3 = randomBytes;
  function aobject2(value, title = "object") {
    if (value === null || typeof value !== "object" || Array.isArray(value) || Object.prototype.toString.call(value) !== "[object Object]")
      throw new TypeError(title === "object" ? "expected valid options object" : `"${title}" expected object, got type=${typeof value}`);
    return value;
  }
  function equalBytes2(a, b) {
    a = abytes(a);
    b = abytes(b);
    if (a.length !== b.length)
      return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++)
      diff |= a[i] ^ b[i];
    return diff === 0;
  }
  function copyBytes2(bytes) {
    return new Uint8Array(abytes(bytes));
  }
  function validateOpts(opts) {
    if (isBytes(opts))
      throw new TypeError('"opts" expected object, got Uint8Array');
    if (ArrayBuffer.isView(opts))
      throw new TypeError('"opts" expected object, got ArrayBuffer view');
    aobject2(opts, "opts");
  }
  var hasOwn2 = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
  function getOwnOption(opts, key) {
    if (hasOwn2(opts, key))
      return opts[key];
    if (!(key in opts))
      return void 0;
    for (let p = Object.getPrototypeOf(opts); p !== null; p = Object.getPrototypeOf(p)) {
      if (!hasOwn2(p, key))
        continue;
      if (p === Object.prototype)
        return void 0;
      throw new TypeError(`"${key}" option must be an own property`);
    }
    return void 0;
  }
  var VER_OPT_KEYS = /* @__PURE__ */ Object.freeze([
    "context"
  ]);
  var SIG_OPT_KEYS = /* @__PURE__ */ Object.freeze([
    "context",
    "extraEntropy"
  ]);
  function checkOptKeys(opts, allowed) {
    validateOpts(opts);
    for (const k of Object.keys(opts)) {
      if (allowed.includes(k))
        continue;
      if (opts[k] === void 0)
        continue;
      throw new TypeError('unexpected option "' + String(k) + '"; expected one of: ' + allowed.join(", "));
    }
    const normalized = /* @__PURE__ */ Object.create(null);
    for (const k of allowed) {
      const v = getOwnOption(opts, k);
      if (v !== void 0)
        normalized[k] = v;
    }
    return Object.freeze(normalized);
  }
  function validateVerOpts(opts, allowed = VER_OPT_KEYS) {
    const normalized = checkOptKeys(opts, allowed);
    if (normalized.context !== void 0)
      abytes(normalized.context, void 0, "opts.context");
    return normalized;
  }
  function validateSigOpts(opts, allowed = SIG_OPT_KEYS) {
    const normalized = checkOptKeys(opts, allowed);
    if (normalized.context !== void 0)
      abytes(normalized.context, void 0, "opts.context");
    if (normalized.extraEntropy !== false && normalized.extraEntropy !== void 0)
      abytes(normalized.extraEntropy, void 0, "opts.extraEntropy");
    return normalized;
  }
  function cleanBytes(...list) {
    for (const t of list) {
      if (Array.isArray(t))
        for (const b of t)
          b.fill(0);
      else if (t)
        t.fill(0);
    }
  }
  function getMask(bits) {
    anumber(bits, "bits");
    if (bits > 32)
      throw new RangeError('"bits" expected <= 32, got ' + bits);
    return bits === 32 ? 4294967295 : ~(-1 << bits) >>> 0;
  }
  var EMPTY = /* @__PURE__ */ Uint8Array.of();
  function getMessage(msg, ctx = EMPTY) {
    abytes(msg, void 0, "msg");
    abytes(ctx, void 0, "ctx");
    if (ctx.length > 255)
      throw new RangeError("context should be 255 bytes or less");
    return concatBytes(new Uint8Array([0, ctx.length]), ctx, msg);
  }
  var oidNistP = /* @__PURE__ */ Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2]);
  var XOF_OID_OUTPUT_LEN = /* @__PURE__ */ (() => ({
    "060960864801650304020b": 32,
    // id-shake128, SHAKE128(M, 256)
    "060960864801650304020c": 64
    // id-shake256, SHAKE256(M, 512)
  }))();
  function checkHash(hash, requiredStrength = 0) {
    if (typeof hash !== "function" || typeof hash.create !== "function")
      throw new TypeError('"hash" expected hash function, got type=' + typeof hash);
    ahash(hash);
    anumber(requiredStrength, "requiredStrength");
    const oid = hash.oid;
    abytes(oid, void 0, "hash.oid");
    if (!equalBytes2(oid.subarray(0, 10), oidNistP))
      throw new Error('"hash.oid" is invalid: expected NIST hash');
    const xofLen = XOF_OID_OUTPUT_LEN[bytesToHex(oid)];
    if (xofLen !== void 0 && hash.outputLen !== xofLen) {
      throw new Error("Pre-hash XOF output length must be " + xofLen + " bytes for this OID, got: " + hash.outputLen);
    }
    const collisionResistance = hash.outputLen * 8 / 2;
    if (requiredStrength > collisionResistance) {
      throw new Error("Pre-hash security strength too low: " + collisionResistance + ", required: " + requiredStrength);
    }
  }
  function getMessagePrehash(hash, msg, ctx = EMPTY) {
    checkHash(hash);
    abytes(msg, void 0, "msg");
    abytes(ctx, void 0, "ctx");
    if (ctx.length > 255)
      throw new RangeError("context should be 255 bytes or less");
    const { outputLen, oid } = hash;
    const hashed = abytes(hash(msg), outputLen, "hash(msg)");
    return concatBytes(new Uint8Array([1, ctx.length]), ctx, oid, hashed);
  }

  // node_modules/@noble/post-quantum/ml-kem.js
  var N = 256;
  var Q = 3329;
  var Q_HALF = 1664;
  var F = 3303;
  var ROOT_OF_UNITY = 17;
  var QINV = -3327;
  var F_MONT = 512;
  var PARAMS = /* @__PURE__ */ (() => Object.freeze({
    512: Object.freeze({ N, Q, K: 2, ETA1: 3, ETA2: 2, du: 10, dv: 4, RBGstrength: 128 }),
    768: Object.freeze({ N, Q, K: 3, ETA1: 2, ETA2: 2, du: 10, dv: 4, RBGstrength: 192 }),
    1024: Object.freeze({ N, Q, K: 4, ETA1: 2, ETA2: 2, du: 11, dv: 5, RBGstrength: 256 })
  }))();
  var NTT_TABLES = /* @__PURE__ */ (() => {
    const cmodQ = (x) => {
      const r = (x % Q + Q) % Q;
      return r > Q_HALF ? r - Q : r;
    };
    const pows = new Uint16Array(128);
    let p = 1;
    for (let i = 0; i < 128; i++) {
      pows[i] = p;
      p = p * ROOT_OF_UNITY % Q;
    }
    const zetasMont = new Int16Array(128);
    let z1 = 0;
    for (let i = 0; i < 128; i++) {
      let brv = 0;
      for (let b = 0, x = i; b < 7; b++, x >>= 1)
        brv = brv << 1 | x & 1;
      const z = pows[brv];
      if (i === 1)
        z1 = z;
      zetasMont[i] = cmodQ(z * 65536);
    }
    const gammasMont = new Int16Array(128);
    for (let i = 0; i < 128; i++) {
      const zm = zetasMont[64 + (i >> 1)];
      gammasMont[i] = i & 1 ? -zm : zm;
    }
    const z1fMont = cmodQ(z1 * F * 65536);
    return { zetasMont, gammasMont, z1fMont };
  })();
  function nttForward(a, off) {
    const { zetasMont } = NTT_TABLES;
    let k = 0;
    for (let len = 128; len >= 8; len >>= 2) {
      const half = len >> 1, step = len << 1;
      for (let start = 0; start < N; start += step) {
        const z0 = zetasMont[++k], k1 = k << 1;
        const z1 = zetasMont[k1], z2 = zetasMont[k1 + 1];
        for (let j = off + start, end = off + start + half; j < end; j++) {
          const j1 = j + half, j2 = j + len, j3 = j2 + half;
          const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
          const p2 = Math.imul(x2, z0);
          const t2 = p2 - Math.imul(Math.imul(p2, QINV) << 16 >> 16, Q) >> 16;
          const p3 = Math.imul(x3, z0);
          const t3 = p3 - Math.imul(Math.imul(p3, QINV) << 16 >> 16, Q) >> 16;
          const y0 = x0 + t2 | 0, y2 = x0 - t2 | 0, y1 = x1 + t3 | 0, y3 = x1 - t3 | 0;
          const q1 = Math.imul(y1, z1);
          const u1 = q1 - Math.imul(Math.imul(q1, QINV) << 16 >> 16, Q) >> 16;
          const q3 = Math.imul(y3, z2);
          const u3 = q3 - Math.imul(Math.imul(q3, QINV) << 16 >> 16, Q) >> 16;
          a[j] = y0 + u1 | 0;
          a[j1] = y0 - u1 | 0;
          a[j2] = y2 + u3 | 0;
          a[j3] = y2 - u3 | 0;
        }
      }
      k += N / len;
    }
    for (let start = 0; start < N; start += 4) {
      const z = zetasMont[++k], j = off + start;
      const x0 = a[j], x2 = a[j + 2], p0 = Math.imul(x2, z);
      const t0 = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
      a[j] = x0 + t0 | 0;
      a[j + 2] = x0 - t0 | 0;
      const x1 = a[j + 1], x3 = a[j + 3], p1 = Math.imul(x3, z);
      const t1 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
      a[j + 1] = x1 + t1 | 0;
      a[j + 3] = x1 - t1 | 0;
    }
  }
  function nttInverse(a, off) {
    const { zetasMont, z1fMont } = NTT_TABLES;
    let k = 127;
    for (let start = 0; start < N; start += 4) {
      const z = zetasMont[k--], j = off + start;
      const x0 = a[j], x2 = a[j + 2], d0 = x2 - x0 | 0, p0 = Math.imul(d0, z);
      a[j] = x0 + x2 | 0;
      a[j + 2] = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
      const x1 = a[j + 1], x3 = a[j + 3], d1 = x3 - x1 | 0, p1 = Math.imul(d1, z);
      a[j + 1] = x1 + x3 | 0;
      a[j + 3] = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
    }
    for (let len = 4; len <= 16; len <<= 2) {
      const dbl = len << 1, step = len << 2;
      for (let start = 0, kp = 128 / len - 1; start < N; start += step, kp--) {
        const kR = kp << 1, kL = kR + 1;
        const zL2 = zetasMont[kL], zR2 = zetasMont[kR], zP = zetasMont[kp];
        for (let j = off + start, end = off + start + len; j < end; j++) {
          const j1 = j + len, j2 = j + dbl, j3 = j2 + len;
          const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
          const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0, p0 = Math.imul(d0, zL2);
          const y1 = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
          const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0, p1 = Math.imul(d1, zR2);
          const y3 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
          a[j] = y0 + y2 | 0;
          const d2 = y2 - y0 | 0, p2 = Math.imul(d2, zP);
          a[j2] = p2 - Math.imul(Math.imul(p2, QINV) << 16 >> 16, Q) >> 16;
          a[j1] = y1 + y3 | 0;
          const d3 = y3 - y1 | 0, p3 = Math.imul(d3, zP);
          a[j3] = p3 - Math.imul(Math.imul(p3, QINV) << 16 >> 16, Q) >> 16;
        }
      }
    }
    const zL = zetasMont[3], zR = zetasMont[2];
    for (let j = off, end = off + 64; j < end; j++) {
      const j1 = j + 64, j2 = j + 128, j3 = j + 192;
      const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
      const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0, p0 = Math.imul(d0, zL);
      const y1 = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
      const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0, p1 = Math.imul(d1, zR);
      const y3 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
      const s0 = y0 + y2 | 0, pS0 = Math.imul(s0, F_MONT);
      a[j] = pS0 - Math.imul(Math.imul(pS0, QINV) << 16 >> 16, Q) >> 16;
      const d2 = y2 - y0 | 0, pD2 = Math.imul(d2, z1fMont);
      a[j2] = pD2 - Math.imul(Math.imul(pD2, QINV) << 16 >> 16, Q) >> 16;
      const s1 = y1 + y3 | 0, pS1 = Math.imul(s1, F_MONT);
      a[j1] = pS1 - Math.imul(Math.imul(pS1, QINV) << 16 >> 16, Q) >> 16;
      const d3 = y3 - y1 | 0, pD3 = Math.imul(d3, z1fMont);
      a[j3] = pD3 - Math.imul(Math.imul(pD3, QINV) << 16 >> 16, Q) >> 16;
    }
  }
  function pack12(out, outOff, p, pOff) {
    for (let i = 0; i < 128; i++) {
      const j = pOff + (i << 1), o = outOff + i * 3;
      const t0 = p[j], t1 = p[j + 1];
      out[o] = t0;
      out[o + 1] = t0 >> 8 | t1 << 4;
      out[o + 2] = t1 >> 4;
    }
  }
  function unpack12(out, outOff, src, srcOff) {
    for (let i = 0; i < 128; i++) {
      const j = outOff + (i << 1), o = srcOff + i * 3;
      const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2];
      const d0 = (b0 | (b1 & 15) << 8) - Q, d1 = (b1 >> 4 | b2 << 4) - Q;
      out[j] = d0 + (d0 >> 31 & Q);
      out[j + 1] = d1 + (d1 >> 31 & Q);
    }
  }
  function unpack12Checked(out, outOff, src, srcOff, fn) {
    for (let i = 0; i < 128; i++) {
      const j = outOff + (i << 1), o = srcOff + i * 3;
      const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2];
      const t0 = b0 | (b1 & 15) << 8, t1 = b1 >> 4 | b2 << 4;
      if (t0 >= Q || t1 >= Q)
        throw new Error(`ML-KEM.${fn}: wrong publicKey modulus`);
      out[j] = t0;
      out[j + 1] = t1;
    }
  }
  function compressPack1(out, outOff, p) {
    for (let i = 0; i < 32; i++) {
      const j = i << 3, o = outOff + i;
      const t0 = (p[j] - 833 ^ p[j] - 2497) >>> 31, t1 = (p[j + 1] - 833 ^ p[j + 1] - 2497) >>> 31, t2 = (p[j + 2] - 833 ^ p[j + 2] - 2497) >>> 31, t3 = (p[j + 3] - 833 ^ p[j + 3] - 2497) >>> 31, t4 = (p[j + 4] - 833 ^ p[j + 4] - 2497) >>> 31, t5 = (p[j + 5] - 833 ^ p[j + 5] - 2497) >>> 31, t6 = (p[j + 6] - 833 ^ p[j + 6] - 2497) >>> 31, t7 = (p[j + 7] - 833 ^ p[j + 7] - 2497) >>> 31;
      out[o] = t0 | t1 << 1 | t2 << 2 | t3 << 3 | t4 << 4 | t5 << 5 | t6 << 6 | t7 << 7;
    }
  }
  function unpackDecompress1(out, src, srcOff) {
    for (let i = 0; i < 32; i++) {
      const j = i << 3, o = srcOff + i;
      const b0 = src[o];
      out[j] = -(b0 & 1) & 1665;
      out[j + 1] = -(b0 >> 1 & 1) & 1665;
      out[j + 2] = -(b0 >> 2 & 1) & 1665;
      out[j + 3] = -(b0 >> 3 & 1) & 1665;
      out[j + 4] = -(b0 >> 4 & 1) & 1665;
      out[j + 5] = -(b0 >> 5 & 1) & 1665;
      out[j + 6] = -(b0 >> 6 & 1) & 1665;
      out[j + 7] = -(b0 >> 7) & 1665;
    }
  }
  function compressPack4(out, outOff, p) {
    for (let i = 0; i < 128; i++) {
      const j = i << 1, o = outOff + i;
      const t0 = Math.imul(p[j], 1260) + 131068 >>> 18 & 15, t1 = Math.imul(p[j + 1], 1260) + 131068 >>> 18 & 15;
      out[o] = t0 | t1 << 4;
    }
  }
  function unpackDecompress4(out, src, srcOff) {
    for (let i = 0; i < 128; i++) {
      const j = i << 1, o = srcOff + i;
      const b0 = src[o];
      out[j] = Math.imul(b0 & 15, Q) + 8 >>> 4;
      out[j + 1] = Math.imul(b0 >> 4, Q) + 8 >>> 4;
    }
  }
  function compressPack5(out, outOff, p) {
    for (let i = 0; i < 32; i++) {
      const j = i << 3, o = outOff + i * 5;
      const t0 = Math.imul(p[j], 2520) + 131068 >>> 18 & 31, t1 = Math.imul(p[j + 1], 2520) + 131068 >>> 18 & 31, t2 = Math.imul(p[j + 2], 2520) + 131068 >>> 18 & 31, t3 = Math.imul(p[j + 3], 2520) + 131068 >>> 18 & 31, t4 = Math.imul(p[j + 4], 2520) + 131068 >>> 18 & 31, t5 = Math.imul(p[j + 5], 2520) + 131068 >>> 18 & 31, t6 = Math.imul(p[j + 6], 2520) + 131068 >>> 18 & 31, t7 = Math.imul(p[j + 7], 2520) + 131068 >>> 18 & 31;
      out[o] = t0 | t1 << 5;
      out[o + 1] = t1 >> 3 | t2 << 2 | t3 << 7;
      out[o + 2] = t3 >> 1 | t4 << 4;
      out[o + 3] = t4 >> 4 | t5 << 1 | t6 << 6;
      out[o + 4] = t6 >> 2 | t7 << 3;
    }
  }
  function unpackDecompress5(out, src, srcOff) {
    for (let i = 0; i < 32; i++) {
      const j = i << 3, o = srcOff + i * 5;
      const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
      out[j] = Math.imul(b0 & 31, Q) + 16 >>> 5;
      out[j + 1] = Math.imul(b0 >> 5 | (b1 & 3) << 3, Q) + 16 >>> 5;
      out[j + 2] = Math.imul(b1 >> 2 & 31, Q) + 16 >>> 5;
      out[j + 3] = Math.imul(b1 >> 7 | (b2 & 15) << 1, Q) + 16 >>> 5;
      out[j + 4] = Math.imul(b2 >> 4 | (b3 & 1) << 4, Q) + 16 >>> 5;
      out[j + 5] = Math.imul(b3 >> 1 & 31, Q) + 16 >>> 5;
      out[j + 6] = Math.imul(b3 >> 6 | (b4 & 7) << 2, Q) + 16 >>> 5;
      out[j + 7] = Math.imul(b4 >> 3, Q) + 16 >>> 5;
    }
  }
  function compress10(x) {
    const u = (x << 10) + 1664, q = Math.imul(u >> 7, 20158) >> 19;
    return q + (3328 - (u - Math.imul(q, Q)) >>> 31) & 1023;
  }
  function compressPack10(out, outOff, p) {
    for (let i = 0; i < 64; i++) {
      const j = i << 2, o = outOff + i * 5;
      const t0 = compress10(p[j]), t1 = compress10(p[j + 1]), t2 = compress10(p[j + 2]), t3 = compress10(p[j + 3]);
      out[o] = t0;
      out[o + 1] = t0 >> 8 | t1 << 2;
      out[o + 2] = t1 >> 6 | t2 << 4;
      out[o + 3] = t2 >> 4 | t3 << 6;
      out[o + 4] = t3 >> 2;
    }
  }
  function unpackDecompress10(out, src, srcOff) {
    for (let i = 0; i < 64; i++) {
      const j = i << 2, o = srcOff + i * 5;
      const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
      out[j] = Math.imul(b0 | (b1 & 3) << 8, Q) + 512 >>> 10;
      out[j + 1] = Math.imul(b1 >> 2 | (b2 & 15) << 6, Q) + 512 >>> 10;
      out[j + 2] = Math.imul(b2 >> 4 | (b3 & 63) << 4, Q) + 512 >>> 10;
      out[j + 3] = Math.imul(b3 >> 6 | b4 << 2, Q) + 512 >>> 10;
    }
  }
  function compress11(x) {
    const u = (x << 11) + 1664, q = Math.imul(u >> 8, 20158) >> 18;
    return q + (3328 - (u - Math.imul(q, Q)) >>> 31) & 2047;
  }
  function compressPack11(out, outOff, p) {
    for (let i = 0; i < 32; i++) {
      const j = i << 3, o = outOff + i * 11;
      const t0 = compress11(p[j]), t1 = compress11(p[j + 1]), t2 = compress11(p[j + 2]), t3 = compress11(p[j + 3]), t4 = compress11(p[j + 4]), t5 = compress11(p[j + 5]), t6 = compress11(p[j + 6]), t7 = compress11(p[j + 7]);
      out[o] = t0;
      out[o + 1] = t0 >> 8 | t1 << 3;
      out[o + 2] = t1 >> 5 | t2 << 6;
      out[o + 3] = t2 >> 2;
      out[o + 4] = t2 >> 10 | t3 << 1;
      out[o + 5] = t3 >> 7 | t4 << 4;
      out[o + 6] = t4 >> 4 | t5 << 7;
      out[o + 7] = t5 >> 1;
      out[o + 8] = t5 >> 9 | t6 << 2;
      out[o + 9] = t6 >> 6 | t7 << 5;
      out[o + 10] = t7 >> 3;
    }
  }
  function unpackDecompress11(out, src, srcOff) {
    for (let i = 0; i < 32; i++) {
      const j = i << 3, o = srcOff + i * 11;
      const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4], b5 = src[o + 5], b6 = src[o + 6], b7 = src[o + 7], b8 = src[o + 8], b9 = src[o + 9], b10 = src[o + 10];
      out[j] = Math.imul(b0 | (b1 & 7) << 8, Q) + 1024 >>> 11;
      out[j + 1] = Math.imul(b1 >> 3 | (b2 & 63) << 5, Q) + 1024 >>> 11;
      out[j + 2] = Math.imul(b2 >> 6 | b3 << 2 | (b4 & 1) << 10, Q) + 1024 >>> 11;
      out[j + 3] = Math.imul(b4 >> 1 | (b5 & 15) << 7, Q) + 1024 >>> 11;
      out[j + 4] = Math.imul(b5 >> 4 | (b6 & 127) << 4, Q) + 1024 >>> 11;
      out[j + 5] = Math.imul(b6 >> 7 | b7 << 1 | (b8 & 3) << 9, Q) + 1024 >>> 11;
      out[j + 6] = Math.imul(b8 >> 2 | (b9 & 31) << 6, Q) + 1024 >>> 11;
      out[j + 7] = Math.imul(b9 >> 5 | b10 << 3, Q) + 1024 >>> 11;
    }
  }
  function barrettCanon(v) {
    const q = Math.imul(v, 20159) + 33554432 >> 26;
    const r = v - Math.imul(q, Q) | 0;
    return r + (r >> 31 & Q) | 0;
  }
  function barrettLarge(v) {
    const q1 = Math.imul(v >> 14, 20159) + 2048 >> 12;
    const r1 = v - Math.imul(q1, Q) | 0;
    const q2 = Math.imul(r1, 20159) + 33554432 >> 26;
    return r1 - Math.imul(q2, Q) | 0;
  }
  function canonModQ(v) {
    const r = barrettLarge(v);
    return r + (r >> 31 & Q) | 0;
  }
  function baseMulAccum(acc, a, aOff, b, bOff) {
    const { gammasMont } = NTT_TABLES;
    for (let i = 0; i < 128; i++) {
      const i2 = i << 1;
      const a0 = a[aOff + i2];
      const a1 = a[aOff + i2 + 1];
      const b0 = b[bOff + i2];
      const b1 = b[bOff + i2 + 1];
      const p1 = Math.imul(a1, b1);
      const t1 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
      acc[i2] = acc[i2] + Math.imul(a0, b0) + Math.imul(t1, gammasMont[i]) | 0;
      acc[i2 + 1] = acc[i2 + 1] + Math.imul(a0, b1) + Math.imul(a1, b0) | 0;
    }
  }
  function precomputeBaseMulG(vec, outG, K) {
    const { gammasMont } = NTT_TABLES;
    for (let j = 0; j < K; j++) {
      const vOff = j * N;
      const gOff = j * 128;
      for (let i = 0; i < 128; i++) {
        const p = Math.imul(vec[vOff + (i << 1) + 1], gammasMont[i]);
        outG[gOff + i] = p - Math.imul(Math.imul(p, QINV) << 16 >> 16, Q) >> 16;
      }
    }
  }
  function baseMulAccumG(acc, a, b, bOff, bG, bGOff) {
    for (let i = 0; i < 128; i++) {
      const i2 = i << 1;
      const a0 = a[i2];
      const a1 = a[i2 + 1];
      const b0 = b[bOff + i2];
      const b1 = b[bOff + i2 + 1];
      acc[i2] = acc[i2] + Math.imul(a0, b0) + Math.imul(a1, bG[bGOff + i]) | 0;
      acc[i2 + 1] = acc[i2 + 1] + Math.imul(a0, b1) + Math.imul(a1, b0) | 0;
    }
  }
  function baseMulDotG(out, a, aBase, b, bG, K) {
    for (let i = 0; i < 128; i++) {
      const i2 = i << 1;
      let c0 = 0;
      let c1 = 0;
      for (let j = 0; j < K; j++) {
        const aj = aBase + j * N + i2;
        const bj = j * N + i2;
        const a0 = a[aj];
        const a1 = a[aj + 1];
        const b0 = b[bj];
        const b1 = b[bj + 1];
        c0 = c0 + Math.imul(a0, b0) + Math.imul(a1, bG[j * 128 + i]) | 0;
        c1 = c1 + Math.imul(a0, b1) + Math.imul(a1, b0) | 0;
      }
      out[i2] = barrettLarge(c0);
      out[i2 + 1] = barrettLarge(c1);
    }
  }
  function reducePolyForINTT(acc) {
    for (let i = 0; i < N; i++)
      acc[i] = barrettLarge(acc[i]);
  }
  function newSponge() {
    return {
      s: new Int32Array(50),
      t: new Int32Array(50),
      tpl: new Int32Array(50),
      b: new Uint8Array(192)
    };
  }
  function cleanSponge(sp) {
    cleanBytes(sp.s, sp.t, sp.tpl, sp.b);
  }
  function writeBIState64(dst, s) {
    writeBILane(dst, 0, s[0], s[1]);
    writeBILane(dst, 8, ~s[2], ~s[3]);
    writeBILane(dst, 16, s[4], s[5]);
    writeBILane(dst, 24, s[6], s[7]);
    writeBILane(dst, 32, s[8], s[9]);
    writeBILane(dst, 40, s[10], s[11]);
    writeBILane(dst, 48, s[12], s[13]);
    writeBILane(dst, 56, ~s[14], ~s[15]);
  }
  function hashG33(sp, seed, k, out) {
    const { s, t } = sp;
    initLCState(s);
    xorBytesBI(s, 0, seed, 0, 4);
    const lo4 = unshuffle322(k | 1536);
    s[8] ^= lo4 & 65535;
    s[9] ^= lo4 >>> 16;
    s[17] ^= 2147483648 | 0;
    _keccakP1600BI(s, t);
    writeBIState64(out, s);
  }
  function hashG64(sp, m, h, out) {
    const { s, t } = sp;
    initLCState(s);
    xorBytesBI(s, 0, m, 0, 4);
    xorBytesBI(s, 8, h, 0, 4);
    s[16] ^= 2;
    s[17] ^= 2147483649 | 0;
    _keccakP1600BI(s, t);
    writeBIState64(out, s);
  }
  function hashH(sp, ek, out) {
    keccakAbsorbBI(sp.s, sp.t, sp.b, 136, 6, ek);
    writeBIState(out, 0, sp.s, 4);
  }
  function hashJ(sp, z, ct, out) {
    keccakAbsorbBI(sp.s, sp.t, sp.b, 136, 31, z, ct);
    writeBIState(out, 0, sp.s, 4);
  }
  function initTpl32(tpl, seed, endWord) {
    initLCState(tpl);
    xorBytesBI(tpl, 0, seed, 0, 4);
    tpl[endWord] ^= 2147483648 | 0;
  }
  function sampleNTTFromTpl(sp, tpl, out, off, x, y) {
    const { s, t } = sp;
    s.set(tpl);
    const lo4 = unshuffle322(x | y << 8 | 2031616);
    s[8] ^= lo4 & 65535;
    s[9] ^= lo4 >>> 16;
    let j = 0;
    while (j < N) {
      _keccakP1600BI(s, t);
      for (let lane = 0; lane < 21 && j < N; lane += 3) {
        const i0 = lane << 1;
        const m0 = KECCAK_LC_MASK >>> lane & 1 ? -1 : 0;
        const e0 = s[i0] ^ m0, o0 = s[i0 + 1] ^ m0;
        const m1 = KECCAK_LC_MASK >>> lane + 1 & 1 ? -1 : 0;
        const e1 = s[i0 + 2] ^ m1, o1 = s[i0 + 3] ^ m1;
        const m2 = KECCAK_LC_MASK >>> lane + 2 & 1 ? -1 : 0;
        const e2 = s[i0 + 4] ^ m2, o2 = s[i0 + 5] ^ m2;
        if (j <= 240) {
          const w0 = shuffle322(e0 & 65535 | o0 << 16);
          const w1 = shuffle322(e0 >>> 16 | o0 & 4294901760);
          const w2 = shuffle322(e1 & 65535 | o1 << 16);
          const w3 = shuffle322(e1 >>> 16 | o1 & 4294901760);
          const w4 = shuffle322(e2 & 65535 | o2 << 16);
          const w5 = shuffle322(e2 >>> 16 | o2 & 4294901760);
          let d;
          d = w0 & 4095;
          out[off + j] = d;
          j += d - Q >>> 31;
          d = w0 >>> 12 & 4095;
          out[off + j] = d;
          j += d - Q >>> 31;
          d = (w0 >>> 24 | w1 << 8) & 4095;
          out[off + j] = d;
          j += d - Q >>> 31;
          d = w1 >>> 4 & 4095;
          out[off + j] = d;
          j += d - Q >>> 31;
          d = w1 >>> 16 & 4095;
          out[off + j] = d;
          j += d - Q >>> 31;
          d = (w1 >>> 28 | w2 << 4) & 4095;
          out[off + j] = d;
          j += d - Q >>> 31;
          d = w2 >>> 8 & 4095;
          out[off + j] = d;
          j += d - Q >>> 31;
          d = w2 >>> 20;
          out[off + j] = d;
          j += d - Q >>> 31;
          d = w3 & 4095;
          out[off + j] = d;
          j += d - Q >>> 31;
          d = w3 >>> 12 & 4095;
          out[off + j] = d;
          j += d - Q >>> 31;
          d = (w3 >>> 24 | w4 << 8) & 4095;
          out[off + j] = d;
          j += d - Q >>> 31;
          d = w4 >>> 4 & 4095;
          out[off + j] = d;
          j += d - Q >>> 31;
          d = w4 >>> 16 & 4095;
          out[off + j] = d;
          j += d - Q >>> 31;
          d = (w4 >>> 28 | w5 << 4) & 4095;
          out[off + j] = d;
          j += d - Q >>> 31;
          d = w5 >>> 8 & 4095;
          out[off + j] = d;
          j += d - Q >>> 31;
          d = w5 >>> 20;
          out[off + j] = d;
          j += d - Q >>> 31;
        } else {
          const b = sp.b;
          writeBILane(b, 0, e0, o0);
          writeBILane(b, 8, e1, o1);
          writeBILane(b, 16, e2, o2);
          for (let p = 0; p < 24 && j < N; p += 3) {
            const d1 = b[p] | (b[p + 1] & 15) << 8;
            if (d1 < Q)
              out[off + j++] = d1;
            const d2 = b[p + 1] >> 4 | b[p + 2] << 4;
            if (d2 < Q && j < N)
              out[off + j++] = d2;
          }
        }
      }
    }
  }
  function cbd2(out, off, buf) {
    for (let i = 0; i < 32; i++) {
      const o = i << 2, j = off + (i << 3);
      const t = buf[o] | buf[o + 1] << 8 | buf[o + 2] << 16 | buf[o + 3] << 24;
      const d = (t & 1431655765) + (t >>> 1 & 1431655765);
      out[j] = (d & 3) - (d >>> 2 & 3);
      out[j + 1] = (d >>> 4 & 3) - (d >>> 6 & 3);
      out[j + 2] = (d >>> 8 & 3) - (d >>> 10 & 3);
      out[j + 3] = (d >>> 12 & 3) - (d >>> 14 & 3);
      out[j + 4] = (d >>> 16 & 3) - (d >>> 18 & 3);
      out[j + 5] = (d >>> 20 & 3) - (d >>> 22 & 3);
      out[j + 6] = (d >>> 24 & 3) - (d >>> 26 & 3);
      out[j + 7] = (d >>> 28 & 3) - (d >>> 30 & 3);
    }
  }
  function sampleCBD2(sp, tpl, out, off, nonce) {
    const { s, t, b } = sp;
    s.set(tpl);
    const lo4 = unshuffle322(nonce | 7936);
    s[8] ^= lo4 & 65535;
    s[9] ^= lo4 >>> 16;
    _keccakP1600BI(s, t);
    unpackBILanes(b, 0, s, 16);
    cbd2(out, off, b);
  }
  function selectKey(cipherText, cipherText2, Khat, Kbar) {
    let diff = 0;
    for (let i = 0; i < cipherText.length; i++)
      diff |= cipherText[i] ^ cipherText2[i];
    const mask = diff - 1 >> 31 & 255;
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i++)
      out[i] = Kbar[i] ^ mask & (Khat[i] ^ Kbar[i]);
    return out;
  }
  function createKyber(params, coders) {
    const { K, du, dv } = params;
    const { cPackU, uDecompU, cPackV, uDecompV, cbd1 } = coders;
    const dkPkeLen = 384 * K;
    const pkLen = dkPkeLen + 32;
    const skLen = 2 * dkPkeLen + 96;
    const duBytes = 32 * du;
    const dvBytes = 32 * dv;
    const ctLen = K * duBytes + dvBytes;
    const msgLen = 32;
    const seedLen = 64;
    const encryptCore = (tHat, A, rho, msg, seed, sponge) => {
      const rHatLen = K * N;
      const rHatGLen = K * 128;
      const baseTmp = rHatLen + rHatGLen;
      const basePolyE = baseTmp + N;
      const baseTplSeed = basePolyE + N;
      const slabLen = A === null ? baseTplSeed + 50 + N + 50 : baseTplSeed + 50;
      const slab = new Int32Array(slabLen);
      const rHat = slab.subarray(0, rHatLen);
      const rHatG = slab.subarray(rHatLen, baseTmp);
      const tmp = slab.subarray(baseTmp, basePolyE);
      const polyE = slab.subarray(basePolyE, baseTplSeed);
      const tplSeed = slab.subarray(baseTplSeed, baseTplSeed + 50);
      const polyA = A === null ? slab.subarray(baseTplSeed + 50, baseTplSeed + 50 + N) : null;
      const tplA = A === null ? slab.subarray(baseTplSeed + 50 + N, slabLen) : null;
      try {
        initTpl32(tplSeed, seed, 33);
        if (tplA !== null)
          initTpl32(tplA, rho, 41);
        for (let i = 0; i < K; i++) {
          cbd1(sponge, tplSeed, rHat, i * N, i);
          nttForward(rHat, i * N);
        }
        precomputeBaseMulG(rHat, rHatG, K);
        const cipherText = new Uint8Array(ctLen);
        for (let i = 0; i < K; i++) {
          if (A !== null) {
            baseMulDotG(tmp, A, i * K * N, rHat, rHatG, K);
          } else {
            tmp.fill(0);
            for (let j = 0; j < K; j++) {
              sampleNTTFromTpl(sponge, tplA, polyA, 0, i, j);
              baseMulAccumG(tmp, polyA, rHat, j * N, rHatG, j * 128);
            }
            reducePolyForINTT(tmp);
          }
          nttInverse(tmp, 0);
          sampleCBD2(sponge, tplSeed, polyE, 0, K + i);
          for (let m = 0; m < N; m++)
            tmp[m] = barrettCanon(tmp[m] + polyE[m] | 0);
          cPackU(cipherText, i * duBytes, tmp);
        }
        baseMulDotG(tmp, tHat, 0, rHat, rHatG, K);
        nttInverse(tmp, 0);
        sampleCBD2(sponge, tplSeed, polyE, 0, 2 * K);
        for (let m = 0; m < N; m++)
          tmp[m] = tmp[m] + polyE[m] | 0;
        unpackDecompress1(polyE, msg, 0);
        for (let m = 0; m < N; m++)
          tmp[m] = barrettCanon(tmp[m] + polyE[m] | 0);
        cPackV(cipherText, K * duBytes, tmp);
        return cipherText;
      } finally {
        slab.fill(0);
      }
    };
    const decryptCore = (cipherText, privateKey) => {
      const slab = new Int32Array(3 * N);
      const tmp = slab.subarray(0, N);
      const polyU = slab.subarray(N, 2 * N);
      const polyS = slab.subarray(2 * N, 3 * N);
      try {
        for (let i = 0; i < K; i++) {
          uDecompU(polyU, cipherText, i * duBytes);
          nttForward(polyU, 0);
          unpack12(polyS, 0, privateKey, i * 384);
          baseMulAccum(tmp, polyS, 0, polyU, 0);
        }
        reducePolyForINTT(tmp);
        nttInverse(tmp, 0);
        uDecompV(polyU, cipherText, K * duBytes);
        for (let m = 0; m < N; m++)
          polyU[m] = barrettCanon(polyU[m] - tmp[m] | 0);
        const msg = new Uint8Array(msgLen);
        compressPack1(msg, 0, polyU);
        return msg;
      } finally {
        slab.fill(0);
      }
    };
    const decapsCore = (cipherText, secretKey, tHat, A, rho, pkHash, sponge) => {
      const z = secretKey.subarray(skLen - 32, skLen);
      const kr = new Uint8Array(64);
      const Kbar = new Uint8Array(32);
      let msg;
      let cipherText2;
      try {
        msg = decryptCore(cipherText, secretKey);
        hashG64(sponge, msg, pkHash, kr);
        cipherText2 = encryptCore(tHat, A, rho, msg, kr.subarray(32, 64), sponge);
        hashJ(sponge, z, cipherText, Kbar);
        return selectKey(cipherText, cipherText2, kr.subarray(0, 32), Kbar);
      } finally {
        cleanBytes(kr, Kbar, msg, cipherText2);
      }
    };
    const kemLengths = Object.freeze({
      secretKey: skLen,
      publicKey: pkLen,
      cipherText: ctLen,
      seed: seedLen,
      msg: msgLen,
      msgRand: msgLen
    });
    return Object.freeze({
      info: Object.freeze({ type: "ml-kem" }),
      lengths: kemLengths,
      keygen: (seed) => {
        const ownSeed = seed === void 0;
        const s = ownSeed ? randomBytes3(seedLen) : seed;
        const sponge = newSponge();
        const seedHash = new Uint8Array(64);
        const sHatLen = K * N;
        const sHatGLen = K * 128;
        const slab = new Int32Array(sHatLen + sHatGLen + 3 * N + 100);
        const sHat = slab.subarray(0, sHatLen);
        const sHatG = slab.subarray(sHatLen, sHatLen + sHatGLen);
        const polyE = slab.subarray(sHatLen + sHatGLen, sHatLen + sHatGLen + N);
        const polyA = slab.subarray(sHatLen + sHatGLen + N, sHatLen + sHatGLen + 2 * N);
        const acc = slab.subarray(sHatLen + sHatGLen + 2 * N, sHatLen + sHatGLen + 3 * N);
        const tplSigma = slab.subarray(sHatLen + sHatGLen + 3 * N, sHatLen + sHatGLen + 3 * N + 50);
        const tplRho = slab.subarray(sHatLen + sHatGLen + 3 * N + 50);
        const publicKeyHash = new Uint8Array(32);
        try {
          abytesDoc(s, seedLen, "seed");
          hashG33(sponge, s.subarray(0, 32), K, seedHash);
          const rho = seedHash.subarray(0, 32);
          const sigma = seedHash.subarray(32, 64);
          initTpl32(tplSigma, sigma, 33);
          initTpl32(tplRho, rho, 41);
          const publicKey = new Uint8Array(pkLen);
          const secretKey = new Uint8Array(skLen);
          for (let i = 0; i < K; i++) {
            cbd1(sponge, tplSigma, sHat, i * N, i);
            nttForward(sHat, i * N);
            const base = i * N;
            for (let m = 0; m < N; m++)
              sHat[base + m] = barrettCanon(sHat[base + m]);
            pack12(secretKey, i * 384, sHat, base);
          }
          precomputeBaseMulG(sHat, sHatG, K);
          for (let i = 0; i < K; i++) {
            cbd1(sponge, tplSigma, polyE, 0, K + i);
            nttForward(polyE, 0);
            acc.fill(0);
            for (let j = 0; j < K; j++) {
              sampleNTTFromTpl(sponge, tplRho, polyA, 0, j, i);
              baseMulAccumG(acc, polyA, sHat, j * N, sHatG, j * 128);
            }
            for (let m = 0; m < N; m++)
              acc[m] = canonModQ(acc[m] + polyE[m] | 0);
            pack12(publicKey, i * 384, acc, 0);
          }
          publicKey.set(rho, dkPkeLen);
          hashH(sponge, publicKey, publicKeyHash);
          secretKey.set(publicKey, dkPkeLen);
          secretKey.set(publicKeyHash, dkPkeLen + pkLen);
          secretKey.set(s.subarray(32, 64), skLen - 32);
          return { publicKey, secretKey };
        } finally {
          cleanSponge(sponge);
          cleanBytes(seedHash, slab, publicKeyHash);
          if (ownSeed)
            s.fill(0);
        }
      },
      getPublicKey: (secretKey) => {
        abytesDoc(secretKey, skLen, "secretKey");
        return Uint8Array.from(secretKey.subarray(dkPkeLen, dkPkeLen + pkLen));
      },
      encapsulate: (publicKey, msg) => {
        const ownMsg = msg === void 0;
        const m = ownMsg ? randomBytes3(msgLen) : msg;
        const sponge = newSponge();
        const kr = new Uint8Array(64);
        const pkHash = new Uint8Array(32);
        const tHat = new Int32Array(K * N);
        try {
          publicKey = copyBytes2(abytesDoc(publicKey, pkLen, "publicKey"));
          abytesDoc(m, msgLen, "message");
          for (let i = 0; i < K; i++)
            unpack12Checked(tHat, i * N, publicKey, i * 384, "encapsulate");
          hashH(sponge, publicKey, pkHash);
          hashG64(sponge, m, pkHash, kr);
          const cipherText = encryptCore(tHat, null, publicKey.subarray(dkPkeLen), m, kr.subarray(32, 64), sponge);
          return {
            cipherText,
            sharedSecret: copyBytes2(kr.subarray(0, 32))
          };
        } finally {
          cleanSponge(sponge);
          cleanBytes(kr, pkHash, tHat);
          if (ownMsg)
            m.fill(0);
        }
      },
      decapsulate: (cipherText, secretKey) => {
        abytesDoc(secretKey, skLen, "secretKey");
        cipherText = copyBytes2(abytesDoc(cipherText, ctLen, "cipherText"));
        const ek = secretKey.subarray(dkPkeLen, dkPkeLen + pkLen);
        const storedHash = secretKey.subarray(dkPkeLen + pkLen, skLen - 32);
        const sponge = newSponge();
        const ekHash = new Uint8Array(32);
        const tHat = new Int32Array(K * N);
        try {
          hashH(sponge, ek, ekHash);
          if (!equalBytes2(ekHash, storedHash))
            throw new Error("invalid secretKey: hash check failed");
          for (let i = 0; i < K; i++)
            unpack12(tHat, i * N, ek, i * 384);
          return decapsCore(cipherText, secretKey, tHat, null, ek.subarray(dkPkeLen), storedHash, sponge);
        } finally {
          cleanSponge(sponge);
          cleanBytes(ekHash, tHat);
        }
      },
      /**
       * Experimental prototype: pre-expand a public key so repeated encapsulate/decapsulate
       * against the same key skip re-validation, H(ek), t̂ decoding and the K² SampleNTT
       * XOF expansions of Â. Only public data is cached; see {@link KEMPrepared}.
       */
      prepare: (publicKey) => {
        abytesDoc(publicKey, pkLen, "publicKey");
        const ek = copyBytes2(publicKey);
        const tHat = new Int32Array(K * N);
        for (let i = 0; i < K; i++)
          unpack12Checked(tHat, i * N, ek, i * 384, "prepare");
        const publicKeyHash = new Uint8Array(32);
        const A = new Int32Array(K * K * N);
        const rho = ek.subarray(dkPkeLen);
        const prepSponge = newSponge();
        try {
          hashH(prepSponge, ek, publicKeyHash);
          initTpl32(prepSponge.tpl, rho, 41);
          for (let i = 0; i < K; i++)
            for (let j = 0; j < K; j++)
              sampleNTTFromTpl(prepSponge, prepSponge.tpl, A, (i * K + j) * N, i, j);
        } finally {
          cleanSponge(prepSponge);
        }
        let cleaned = false;
        return Object.freeze({
          publicKey: ek,
          encapsulate: (msg) => {
            if (cleaned)
              throw new Error("ML-KEM.encapsulate: prepared key used after clean()");
            const ownMsg = msg === void 0;
            const m = ownMsg ? randomBytes3(msgLen) : msg;
            const sponge = newSponge();
            const kr = new Uint8Array(64);
            try {
              abytesDoc(m, msgLen, "message");
              hashG64(sponge, m, publicKeyHash, kr);
              const cipherText = encryptCore(tHat, A, null, m, kr.subarray(32, 64), sponge);
              return {
                cipherText,
                sharedSecret: copyBytes2(kr.subarray(0, 32))
              };
            } finally {
              cleanSponge(sponge);
              kr.fill(0);
              if (ownMsg)
                m.fill(0);
            }
          },
          decapsulate: (cipherText, secretKey) => {
            if (cleaned)
              throw new Error("ML-KEM.decapsulate: prepared key used after clean()");
            abytesDoc(secretKey, skLen, "secretKey");
            cipherText = copyBytes2(abytesDoc(cipherText, ctLen, "cipherText"));
            const ekEmbedded = secretKey.subarray(dkPkeLen, dkPkeLen + pkLen);
            const storedHash = secretKey.subarray(dkPkeLen + pkLen, skLen - 32);
            if (!equalBytes2(ekEmbedded, ek) || !equalBytes2(storedHash, publicKeyHash))
              throw new Error("ML-KEM.decapsulate: secretKey does not match prepared publicKey");
            const sponge = newSponge();
            try {
              return decapsCore(cipherText, secretKey, tHat, A, null, publicKeyHash, sponge);
            } finally {
              cleanSponge(sponge);
            }
          },
          clean: () => {
            if (!cleaned) {
              cleanBytes(tHat, A);
              cleaned = true;
            }
          }
        });
      }
    });
  }
  var ml_kem768 = /* @__PURE__ */ (() => createKyber(PARAMS[768], {
    cPackU: compressPack10,
    uDecompU: unpackDecompress10,
    cPackV: compressPack4,
    uDecompV: unpackDecompress4,
    cbd1: sampleCBD2
  }))();
  var ml_kem1024 = /* @__PURE__ */ (() => createKyber(PARAMS[1024], {
    cPackU: compressPack11,
    uDecompU: unpackDecompress11,
    cPackV: compressPack5,
    uDecompV: unpackDecompress5,
    cbd1: sampleCBD2
  }))();

  // packages/pqc-overlay/src/kem.ts
  function kem(name) {
    return name === "ML-KEM-1024" ? ml_kem1024 : ml_kem768;
  }
  function kemKeygen(name = "ML-KEM-768") {
    const keys = kem(name).keygen();
    return { name, publicKey: keys.publicKey, secretKey: keys.secretKey };
  }
  function kemEncapsulate(name, publicKey) {
    const result = kem(name).encapsulate(publicKey);
    return { ciphertext: result.cipherText, sharedSecret: result.sharedSecret };
  }
  function kemDecapsulate(name, secretKey, ciphertext) {
    return kem(name).decapsulate(ciphertext, secretKey);
  }

  // node_modules/@noble/post-quantum/ml-dsa.js
  var INTERNAL_SIG_OPT_KEYS = /* @__PURE__ */ Object.freeze([
    "extraEntropy",
    "externalMu"
  ]);
  var INTERNAL_VER_OPT_KEYS = /* @__PURE__ */ Object.freeze(["externalMu"]);
  function validateInternalOpts(opts, allowed) {
    const normalized = checkOptKeys(opts, allowed);
    if (normalized.externalMu !== void 0)
      abool(normalized.externalMu, "opts.externalMu");
    return normalized;
  }
  var N2 = 256;
  var Q2 = 8380417;
  var Q_HALF2 = 4190208;
  var ROOT_OF_UNITY2 = 1753;
  var F2 = 8347681;
  var F_S = -32736;
  var D = 13;
  var T0_BIAS = 4096;
  var GAMMA1_17 = 131072;
  var GAMMA1_19 = 524288;
  var GAMMA2_1 = Math.floor((Q2 - 1) / 88) | 0;
  var GAMMA2_2 = Math.floor((Q2 - 1) / 32) | 0;
  var PARAMS2 = /* @__PURE__ */ (() => Object.freeze({
    2: Object.freeze({
      K: 4,
      L: 4,
      D,
      GAMMA1: 2 ** 17,
      GAMMA2: GAMMA2_1,
      TAU: 39,
      ETA: 2,
      OMEGA: 80
    }),
    3: Object.freeze({
      K: 6,
      L: 5,
      D,
      GAMMA1: 2 ** 19,
      GAMMA2: GAMMA2_2,
      TAU: 49,
      ETA: 4,
      OMEGA: 55
    }),
    5: Object.freeze({
      K: 8,
      L: 7,
      D,
      GAMMA1: 2 ** 19,
      GAMMA2: GAMMA2_2,
      TAU: 60,
      ETA: 2,
      OMEGA: 75
    })
  }))();
  var NTT_TABLES2 = /* @__PURE__ */ (() => {
    const pows = new Int32Array(N2);
    pows[0] = 1;
    for (let i = 1; i < N2; i++)
      pows[i] = pows[i - 1] * ROOT_OF_UNITY2 % Q2;
    const zetasS = new Int32Array(N2);
    const zetasF = new Float64Array(N2);
    for (let i = 0; i < N2; i++) {
      let brv = 0;
      for (let b = 0, x = i; b < 8; b++, x >>= 1)
        brv = brv << 1 | x & 1;
      const z = pows[brv];
      const zs = z > Q_HALF2 ? z - Q2 : z;
      zetasS[i] = zs;
      zetasF[i] = zs / Q2;
    }
    const z1Raw = pows[128];
    const z1fRaw = z1Raw * F2 % Q2;
    const z1fS = z1fRaw > Q_HALF2 ? z1fRaw - Q2 : z1fRaw;
    return { zetasS, zetasF, z1fS, z1fF: z1fS / Q2, invQ: 1 / Q2, fF: F_S / Q2 };
  })();
  function nttForward2(a, off) {
    const { zetasS, zetasF } = NTT_TABLES2;
    let k = 0;
    for (let len = 128; len >= 2; len >>= 2) {
      const half = len >> 1, step = len << 1;
      for (let start = 0; start < N2; start += step) {
        const z0 = zetasS[++k], z0F = zetasF[k], k1 = k << 1;
        const z1 = zetasS[k1], z1F = zetasF[k1], z2 = zetasS[k1 + 1], z2F = zetasF[k1 + 1];
        for (let j = off + start, end = off + start + half; j < end; j++) {
          const j1 = j + half, j2 = j + len, j3 = j2 + half;
          const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
          const t2 = Math.imul(x2, z0) - Math.imul(x2 * z0F | 0, Q2) | 0;
          const t3 = Math.imul(x3, z0) - Math.imul(x3 * z0F | 0, Q2) | 0;
          const y0 = x0 + t2 | 0, y2 = x0 - t2 | 0, y1 = x1 + t3 | 0, y3 = x1 - t3 | 0;
          const u1 = Math.imul(y1, z1) - Math.imul(y1 * z1F | 0, Q2) | 0;
          const u3 = Math.imul(y3, z2) - Math.imul(y3 * z2F | 0, Q2) | 0;
          a[j] = y0 + u1 | 0;
          a[j1] = y0 - u1 | 0;
          a[j2] = y2 + u3 | 0;
          a[j3] = y2 - u3 | 0;
        }
      }
      k += N2 / len;
    }
  }
  function nttInverse2(a, off) {
    const { zetasS, zetasF, z1fS, z1fF, fF } = NTT_TABLES2;
    for (let len = 1; len < 64; len <<= 2) {
      const dbl = len << 1, step = len << 2;
      for (let start = 0, kp = 128 / len - 1; start < N2; start += step, kp--) {
        const kR = kp << 1, kL = kR + 1;
        const zL2 = zetasS[kL], zLF2 = zetasF[kL], zR2 = zetasS[kR], zRF2 = zetasF[kR];
        const zP = zetasS[kp], zPF = zetasF[kp];
        for (let j = off + start, end = off + start + len; j < end; j++) {
          const j1 = j + len, j2 = j + dbl, j3 = j2 + len;
          const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
          const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0;
          const y1 = Math.imul(d0, zL2) - Math.imul(d0 * zLF2 | 0, Q2) | 0;
          const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0;
          const y3 = Math.imul(d1, zR2) - Math.imul(d1 * zRF2 | 0, Q2) | 0;
          a[j] = y0 + y2 | 0;
          const d2 = y2 - y0 | 0;
          a[j2] = Math.imul(d2, zP) - Math.imul(d2 * zPF | 0, Q2) | 0;
          a[j1] = y1 + y3 | 0;
          const d3 = y3 - y1 | 0;
          a[j3] = Math.imul(d3, zP) - Math.imul(d3 * zPF | 0, Q2) | 0;
        }
      }
    }
    const zL = zetasS[3], zLF = zetasF[3], zR = zetasS[2], zRF = zetasF[2];
    for (let j = off, end = off + 64; j < end; j++) {
      const j1 = j + 64, j2 = j + 128, j3 = j + 192;
      const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
      const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0;
      const y1 = Math.imul(d0, zL) - Math.imul(d0 * zLF | 0, Q2) | 0;
      const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0;
      const y3 = Math.imul(d1, zR) - Math.imul(d1 * zRF | 0, Q2) | 0;
      const s0 = y0 + y2 | 0, d2 = y2 - y0 | 0;
      a[j] = Math.imul(s0, F_S) - Math.imul(s0 * fF | 0, Q2) | 0;
      a[j2] = Math.imul(d2, z1fS) - Math.imul(d2 * z1fF | 0, Q2) | 0;
      const s1 = y1 + y3 | 0, d3 = y3 - y1 | 0;
      a[j1] = Math.imul(s1, F_S) - Math.imul(s1 * fF | 0, Q2) | 0;
      a[j3] = Math.imul(d3, z1fS) - Math.imul(d3 * z1fF | 0, Q2) | 0;
    }
  }
  function mulNTTInto(dst, a, aOff, b) {
    const { invQ } = NTT_TABLES2;
    for (let i = 0; i < N2; i++) {
      const ai = a[aOff + i];
      const bi = b[i];
      const q = ai * bi * invQ | 0;
      dst[i] = Math.imul(ai, bi) - Math.imul(q, Q2) | 0;
    }
  }
  function polyChknormCentered(p, off, B) {
    let bad = 0;
    for (let i = off; i < off + N2; i++) {
      const v = p[i];
      const m = v >> 31;
      const abs = (v ^ m) - m;
      bad |= B - 1 - abs >> 31;
    }
    return bad !== 0;
  }
  function centerQ(v) {
    v = v + (v >> 31 & Q2) | 0;
    return v - (Q_HALF2 - v >> 31 & Q2) | 0;
  }
  function power2RoundInto(t1, t0, t, s2, s2Off) {
    for (let c = 0; c < N2; c++) {
      let v = t[c] + s2[s2Off + c] | 0;
      v = v + (v >> 31 & Q2) | 0;
      v = v + (v >> 31 & Q2) | 0;
      v = v - (Q2 - 1 - v >> 31 & Q2) | 0;
      const r1 = v + 4095 >> D;
      t1[c] = r1;
      t0[c] = v - (r1 << D);
    }
  }
  function packT1(out, outOff, p) {
    for (let i = 0; i < 64; i++) {
      const j = i << 2, o = outOff + i * 5;
      const t0 = p[j], t1 = p[j + 1], t2 = p[j + 2], t3 = p[j + 3];
      out[o] = t0;
      out[o + 1] = t0 >> 8 | t1 << 2;
      out[o + 2] = t1 >> 6 | t2 << 4;
      out[o + 3] = t2 >> 4 | t3 << 6;
      out[o + 4] = t3 >> 2;
    }
  }
  function unpackT1(out, src, srcOff) {
    for (let i = 0; i < 64; i++) {
      const j = i << 2, o = srcOff + i * 5;
      const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
      out[j] = b0 | (b1 & 3) << 8;
      out[j + 1] = b1 >> 2 | (b2 & 15) << 6;
      out[j + 2] = b2 >> 4 | (b3 & 63) << 4;
      out[j + 3] = b3 >> 6 | b4 << 2;
    }
  }
  function packT0(out, outOff, p) {
    for (let i = 0; i < 32; i++) {
      const j = i << 3, o = outOff + i * 13;
      const t0 = T0_BIAS - p[j], t1 = T0_BIAS - p[j + 1], t2 = T0_BIAS - p[j + 2], t3 = T0_BIAS - p[j + 3], t4 = T0_BIAS - p[j + 4], t5 = T0_BIAS - p[j + 5], t6 = T0_BIAS - p[j + 6], t7 = T0_BIAS - p[j + 7];
      out[o] = t0;
      out[o + 1] = t0 >> 8 | t1 << 5;
      out[o + 2] = t1 >> 3;
      out[o + 3] = t1 >> 11 | t2 << 2;
      out[o + 4] = t2 >> 6 | t3 << 7;
      out[o + 5] = t3 >> 1;
      out[o + 6] = t3 >> 9 | t4 << 4;
      out[o + 7] = t4 >> 4;
      out[o + 8] = t4 >> 12 | t5 << 1;
      out[o + 9] = t5 >> 7 | t6 << 6;
      out[o + 10] = t6 >> 2;
      out[o + 11] = t6 >> 10 | t7 << 3;
      out[o + 12] = t7 >> 5;
    }
  }
  function unpackT0(out, outOff, src, srcOff) {
    for (let i = 0; i < 32; i++) {
      const j = outOff + (i << 3), o = srcOff + i * 13;
      const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4], b5 = src[o + 5], b6 = src[o + 6], b7 = src[o + 7], b8 = src[o + 8], b9 = src[o + 9], b10 = src[o + 10], b11 = src[o + 11], b12 = src[o + 12];
      out[j] = T0_BIAS - (b0 | (b1 & 31) << 8);
      out[j + 1] = T0_BIAS - (b1 >> 5 | b2 << 3 | (b3 & 3) << 11);
      out[j + 2] = T0_BIAS - (b3 >> 2 | (b4 & 127) << 6);
      out[j + 3] = T0_BIAS - (b4 >> 7 | b5 << 1 | (b6 & 15) << 9);
      out[j + 4] = T0_BIAS - (b6 >> 4 | b7 << 4 | (b8 & 1) << 12);
      out[j + 5] = T0_BIAS - (b8 >> 1 | (b9 & 63) << 7);
      out[j + 6] = T0_BIAS - (b9 >> 6 | b10 << 2 | (b11 & 7) << 10);
      out[j + 7] = T0_BIAS - (b11 >> 3 | b12 << 5);
    }
  }
  function packEta4(out, outOff, p, pOff) {
    for (let i = 0; i < 128; i++) {
      const j = pOff + (i << 1), o = outOff + i;
      const t0 = 4 - p[j], t1 = 4 - p[j + 1];
      out[o] = t0 | t1 << 4;
    }
  }
  function unpackEta4(out, outOff, src, srcOff) {
    for (let i = 0; i < 128; i++) {
      const j = outOff + (i << 1), o = srcOff + i;
      const b0 = src[o];
      const t0 = b0 & 15, t1 = b0 >> 4;
      if (t0 > 8 || t1 > 8)
        throw new Error("malformed key s1/s2 outside of ETA range [-4, 4]");
      out[j] = 4 - t0;
      out[j + 1] = 4 - t1;
    }
  }
  function packZ20(out, outOff, p, pOff) {
    for (let i = 0; i < 128; i++) {
      const j = pOff + (i << 1), o = outOff + i * 5;
      const t0 = GAMMA1_19 - p[j], t1 = GAMMA1_19 - p[j + 1];
      out[o] = t0;
      out[o + 1] = t0 >> 8;
      out[o + 2] = t0 >> 16 | t1 << 4;
      out[o + 3] = t1 >> 4;
      out[o + 4] = t1 >> 12;
    }
  }
  function unpackZ20(out, outOff, src, srcOff) {
    for (let i = 0; i < 128; i++) {
      const j = outOff + (i << 1), o = srcOff + i * 5;
      const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
      out[j] = GAMMA1_19 - (b0 | b1 << 8 | (b2 & 15) << 16);
      out[j + 1] = GAMMA1_19 - (b2 >> 4 | b3 << 4 | b4 << 12);
    }
  }
  function newSponge2() {
    return {
      s: new Int32Array(50),
      t: new Int32Array(50),
      tpl: new Int32Array(50),
      buf: new Uint8Array(136)
    };
  }
  function cleanSponge2(sp) {
    cleanBytes(sp.s, sp.t, sp.tpl, sp.buf);
  }
  function shake256Fixed(sp, in1, in2, in3, out) {
    keccakAbsorbBI(sp.s, sp.t, sp.buf, 136, 31, in1, in2, in3);
    keccakSqueezeBytesBI(sp.s, sp.t, 17, out);
  }
  function initRhoTpl(tpl, rho) {
    initLCState(tpl);
    xorBytesBI(tpl, 0, rho, 0, 4);
    tpl[41] ^= 2147483648 | 0;
  }
  function initRhoPrimeTpl(tpl, rhoPrime) {
    initLCState(tpl);
    xorBytesBI(tpl, 0, rhoPrime, 0, 8);
    tpl[33] ^= 2147483648 | 0;
  }
  function expandPolyA(sp, tpl, j, i, out, outOff) {
    const { s, t } = sp;
    s.set(tpl);
    const lo4 = unshuffle322(j | i << 8 | 2031616);
    s[8] ^= lo4 & 65535;
    s[9] ^= lo4 >>> 16;
    let cnt = 0;
    while (cnt < N2) {
      _keccakP1600BI(s, t);
      for (let lane = 0; lane < 21 && cnt < N2; lane += 3) {
        const i0 = lane << 1;
        const m0 = KECCAK_LC_MASK >>> lane & 1 ? -1 : 0;
        const e0 = s[i0] ^ m0, o0 = s[i0 + 1] ^ m0;
        const w0 = shuffle322(e0 & 65535 | o0 << 16);
        const w1 = shuffle322(e0 >>> 16 | o0 & 4294901760);
        const m1 = KECCAK_LC_MASK >>> lane + 1 & 1 ? -1 : 0;
        const e1 = s[i0 + 2] ^ m1, o1 = s[i0 + 3] ^ m1;
        const w2 = shuffle322(e1 & 65535 | o1 << 16);
        const w3 = shuffle322(e1 >>> 16 | o1 & 4294901760);
        const m2 = KECCAK_LC_MASK >>> lane + 2 & 1 ? -1 : 0;
        const e2 = s[i0 + 4] ^ m2, o2 = s[i0 + 5] ^ m2;
        const w4 = shuffle322(e2 & 65535 | o2 << 16);
        const w5 = shuffle322(e2 >>> 16 | o2 & 4294901760);
        let v;
        v = w0 & 8388607;
        if (v < Q2)
          out[outOff + cnt++] = v;
        if (cnt >= N2)
          break;
        v = (w0 >>> 24 | w1 << 8) & 8388607;
        if (v < Q2)
          out[outOff + cnt++] = v;
        if (cnt >= N2)
          break;
        v = (w1 >>> 16 | w2 << 16) & 8388607;
        if (v < Q2)
          out[outOff + cnt++] = v;
        if (cnt >= N2)
          break;
        v = w2 >>> 8 & 8388607;
        if (v < Q2)
          out[outOff + cnt++] = v;
        if (cnt >= N2)
          break;
        v = w3 & 8388607;
        if (v < Q2)
          out[outOff + cnt++] = v;
        if (cnt >= N2)
          break;
        v = (w3 >>> 24 | w4 << 8) & 8388607;
        if (v < Q2)
          out[outOff + cnt++] = v;
        if (cnt >= N2)
          break;
        v = (w4 >>> 16 | w5 << 16) & 8388607;
        if (v < Q2)
          out[outOff + cnt++] = v;
        if (cnt >= N2)
          break;
        v = w5 >>> 8 & 8388607;
        if (v < Q2)
          out[outOff + cnt++] = v;
      }
    }
  }
  function expandPolyAMAC(sp, tpl, j, i, acc, sHat, sOff) {
    const { s, t } = sp;
    s.set(tpl);
    const lo4 = unshuffle322(j | i << 8 | 2031616);
    s[8] ^= lo4 & 65535;
    s[9] ^= lo4 >>> 16;
    let cnt = 0;
    while (cnt < N2) {
      _keccakP1600BI(s, t);
      for (let lane = 0; lane < 21 && cnt < N2; lane += 3) {
        const i0 = lane << 1;
        const m0 = KECCAK_LC_MASK >>> lane & 1 ? -1 : 0;
        const e0 = s[i0] ^ m0, o0 = s[i0 + 1] ^ m0;
        const w0 = shuffle322(e0 & 65535 | o0 << 16);
        const w1 = shuffle322(e0 >>> 16 | o0 & 4294901760);
        const m1 = KECCAK_LC_MASK >>> lane + 1 & 1 ? -1 : 0;
        const e1 = s[i0 + 2] ^ m1, o1 = s[i0 + 3] ^ m1;
        const w2 = shuffle322(e1 & 65535 | o1 << 16);
        const w3 = shuffle322(e1 >>> 16 | o1 & 4294901760);
        const m2 = KECCAK_LC_MASK >>> lane + 2 & 1 ? -1 : 0;
        const e2 = s[i0 + 4] ^ m2, o2 = s[i0 + 5] ^ m2;
        const w4 = shuffle322(e2 & 65535 | o2 << 16);
        const w5 = shuffle322(e2 >>> 16 | o2 & 4294901760);
        let v;
        v = w0 & 8388607;
        if (v < Q2) {
          acc[cnt] += v * sHat[sOff + cnt];
          cnt++;
        }
        if (cnt >= N2)
          break;
        v = (w0 >>> 24 | w1 << 8) & 8388607;
        if (v < Q2) {
          acc[cnt] += v * sHat[sOff + cnt];
          cnt++;
        }
        if (cnt >= N2)
          break;
        v = (w1 >>> 16 | w2 << 16) & 8388607;
        if (v < Q2) {
          acc[cnt] += v * sHat[sOff + cnt];
          cnt++;
        }
        if (cnt >= N2)
          break;
        v = w2 >>> 8 & 8388607;
        if (v < Q2) {
          acc[cnt] += v * sHat[sOff + cnt];
          cnt++;
        }
        if (cnt >= N2)
          break;
        v = w3 & 8388607;
        if (v < Q2) {
          acc[cnt] += v * sHat[sOff + cnt];
          cnt++;
        }
        if (cnt >= N2)
          break;
        v = (w3 >>> 24 | w4 << 8) & 8388607;
        if (v < Q2) {
          acc[cnt] += v * sHat[sOff + cnt];
          cnt++;
        }
        if (cnt >= N2)
          break;
        v = (w4 >>> 16 | w5 << 16) & 8388607;
        if (v < Q2) {
          acc[cnt] += v * sHat[sOff + cnt];
          cnt++;
        }
        if (cnt >= N2)
          break;
        v = w5 >>> 8 & 8388607;
        if (v < Q2) {
          acc[cnt] += v * sHat[sOff + cnt];
          cnt++;
        }
      }
    }
  }
  function expandEta4(sp, tpl, nonce, out, outOff) {
    const { s, t } = sp;
    s.set(tpl);
    const lo8 = unshuffle322(nonce & 65535 | 2031616);
    s[16] ^= lo8 & 65535;
    s[17] ^= lo8 >>> 16;
    let cnt = 0;
    while (cnt < N2) {
      _keccakP1600BI(s, t);
      for (let lane = 0; lane < 17 && cnt < N2; lane++) {
        const m = KECCAK_LC_MASK >>> lane & 1 ? -1 : 0;
        const ev = s[lane << 1] ^ m;
        const od = s[(lane << 1) + 1] ^ m;
        let w = shuffle322(ev & 65535 | od << 16);
        for (let k = 0; k < 8 && cnt < N2; k++, w >>>= 4) {
          const nib = w & 15;
          if (nib < 9)
            out[outOff + cnt++] = 4 - nib;
        }
        if (cnt >= N2)
          break;
        w = shuffle322(ev >>> 16 | od & 4294901760);
        for (let k = 0; k < 8 && cnt < N2; k++, w >>>= 4) {
          const nib = w & 15;
          if (nib < 9)
            out[outOff + cnt++] = 4 - nib;
        }
      }
    }
  }
  function sampleInBall(sp, seed, tau, out) {
    out.fill(0);
    const { s, t, buf } = sp;
    keccakAbsorbBI(s, t, buf, 136, 31, seed);
    unpackBILanes(buf, 0, s, 17);
    let signsLo = (buf[0] | buf[1] << 8 | buf[2] << 16 | buf[3] << 24) >>> 0;
    let signsHi = (buf[4] | buf[5] << 8 | buf[6] << 16 | buf[7] << 24) >>> 0;
    let pos = 8;
    const start = N2 - tau;
    for (let i = start; i < N2; i++) {
      let b;
      do {
        if (pos >= 136) {
          _keccakP1600BI(s, t);
          unpackBILanes(buf, 0, s, 17);
          pos = 0;
        }
        b = buf[pos++];
      } while (b > i);
      out[i] = out[b];
      const bit = i - start < 32 ? signsLo & 1 : signsHi & 1;
      if (i - start < 32)
        signsLo >>>= 1;
      else
        signsHi >>>= 1;
      out[b] = 1 - (bit << 1);
    }
  }
  var ALPHA_1 = 2 * GAMMA2_1;
  var ALPHA_2 = 2 * GAMMA2_2;
  var ROUNDING_2 = /* @__PURE__ */ (() => ({
    highBitsAndPackW1(w, wOff, w1, w1Out, w1PackOff) {
      for (let c = 0; c < N2; c += 2) {
        let v0 = w[wOff + c];
        v0 = v0 + (v0 >> 31 & Q2) | 0;
        v0 = v0 - (Q2 - 1 - v0 >> 31 & Q2) | 0;
        w[wOff + c] = v0;
        const h0 = Math.imul(v0 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        w1[wOff + c] = h0;
        let v1 = w[wOff + c + 1];
        v1 = v1 + (v1 >> 31 & Q2) | 0;
        v1 = v1 - (Q2 - 1 - v1 >> 31 & Q2) | 0;
        w[wOff + c + 1] = v1;
        const h1 = Math.imul(v1 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        w1[wOff + c + 1] = h1;
        w1Out[w1PackOff++] = h0 | h1 << 4;
      }
    },
    useHintAndPackW1(wApprox, hRow, w1Out, w1PackOff) {
      for (let c = 0; c < N2; c += 2) {
        let v0 = wApprox[c];
        v0 = v0 + (v0 >> 31 & Q2) | 0;
        v0 = v0 - (Q2 - 1 - v0 >> 31 & Q2) | 0;
        let a10 = Math.imul(v0 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        if (hRow[c]) {
          let a00 = v0 - Math.imul(a10, ALPHA_2) | 0;
          a00 = a00 - (Q_HALF2 - a00 >> 31 & Q2) | 0;
          a10 = a00 > 0 ? a10 + 1 & 15 : a10 - 1 & 15;
        }
        let v1 = wApprox[c + 1];
        v1 = v1 + (v1 >> 31 & Q2) | 0;
        v1 = v1 - (Q2 - 1 - v1 >> 31 & Q2) | 0;
        let a11 = Math.imul(v1 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        if (hRow[c + 1]) {
          let a01 = v1 - Math.imul(a11, ALPHA_2) | 0;
          a01 = a01 - (Q_HALF2 - a01 >> 31 & Q2) | 0;
          a11 = a01 > 0 ? a11 + 1 & 15 : a11 - 1 & 15;
        }
        w1Out[w1PackOff++] = a10 | a11 << 4;
      }
    },
    lowBitsSubCheck(r0All, rOff, w, cs2, bound) {
      const b1 = bound - 1;
      let bad = 0;
      for (let c = 0; c < N2; c++) {
        let v = w[rOff + c] - centerQ(cs2[c]) | 0;
        v = v + (v >> 31 & Q2) | 0;
        v = v - (Q2 - 1 - v >> 31 & Q2) | 0;
        const a1 = Math.imul(v + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        let a0 = v - Math.imul(a1, ALPHA_2) | 0;
        a0 = a0 - (Q_HALF2 - a0 >> 31 & Q2) | 0;
        bad |= b1 - a0 | b1 + a0;
        r0All[rOff + c] = a0;
      }
      return bad < 0;
    }
  }))();
  var INV_Q = 1 / Q2;
  function matRowMul5(w, wOff, A, aRow, z) {
    const a0 = aRow, a1 = aRow + 256, a2 = aRow + 512, a3 = aRow + 768, a4 = aRow + 1024;
    for (let c = 0; c < N2; c++) {
      const sum = A[a0 + c] * z[c] + A[a1 + c] * z[256 + c] + A[a2 + c] * z[512 + c] + A[a3 + c] * z[768 + c] + A[a4 + c] * z[1024 + c];
      w[wOff + c] = sum - (sum * INV_Q | 0) * Q2 | 0;
    }
  }
  function getDilithium(opts_, coders) {
    const opts = opts_;
    const { K, L, GAMMA1, GAMMA2, TAU, ETA, OMEGA } = opts;
    const { CRH_BYTES, TR_BYTES, C_TILDE_BYTES, securityLevel } = opts;
    const { packEta, unpackEta, expandEta, packZ, unpackZ, rounding, matRowMul } = coders;
    const { highBitsAndPackW1, lowBitsSubCheck, useHintAndPackW1 } = rounding;
    const BETA = TAU * ETA;
    const ETA_POLY_BYTES = ETA === 2 ? 96 : 128;
    const Z_POLY_BYTES = GAMMA1 === GAMMA1_17 ? 576 : 640;
    const W1_POLY_BYTES = GAMMA2 === GAMMA2_2 ? 128 : 192;
    const PK_LEN = 32 + K * 320;
    const SK_LEN = 32 + 32 + TR_BYTES + (L + K) * ETA_POLY_BYTES + K * 416;
    const SIG_LEN = C_TILDE_BYTES + L * Z_POLY_BYTES + OMEGA + K;
    const tailMaskLanes = Z_POLY_BYTES - 544 >>> 3;
    const expandMask = (sp, tpl, kappa, maskBuf, out, outOff) => {
      const { s, t } = sp;
      s.set(tpl);
      const lo8 = unshuffle322(kappa & 65535 | 2031616);
      s[16] ^= lo8 & 65535;
      s[17] ^= lo8 >>> 16;
      let off = 0;
      for (let b = 0; b < 5; b++) {
        _keccakP1600BI(s, t);
        const nLanes = b < 4 ? 17 : tailMaskLanes;
        unpackBILanes(maskBuf, off, s, nLanes);
        off += nLanes << 3;
      }
      unpackZ(out, outOff, maskBuf, 0);
    };
    const signRandBytes = 32;
    const internal = Object.freeze({
      info: Object.freeze({ type: "internal-ml-dsa" }),
      lengths: Object.freeze({
        secretKey: SK_LEN,
        publicKey: PK_LEN,
        seed: 32,
        signature: SIG_LEN,
        signRand: signRandBytes
      }),
      keygen: (seed) => {
        const seedDst = new Uint8Array(32 + 2);
        const randSeed = seed === void 0;
        if (randSeed)
          seed = randomBytes3(32);
        abytesDoc(seed, 32, "seed");
        seedDst.set(seed);
        if (randSeed)
          cleanBytes(seed);
        seedDst[32] = K;
        seedDst[33] = L;
        const sp = newSponge2();
        const seedExpanded = new Uint8Array(128);
        const s1 = new Int32Array(L * N2);
        const s2 = new Int32Array(K * N2);
        const s1Hat = new Int32Array(L * N2);
        const acc = new Float64Array(N2);
        const t = new Int32Array(N2);
        const t0 = new Int32Array(N2);
        const t1 = new Int32Array(N2);
        try {
          shake256Fixed(sp, seedDst, null, null, seedExpanded);
          const rho = seedExpanded.subarray(0, 32);
          const rhoPrime = seedExpanded.subarray(32, 96);
          const K_ = seedExpanded.subarray(96, 128);
          initRhoPrimeTpl(sp.tpl, rhoPrime);
          for (let i = 0; i < L; i++)
            expandEta(sp, sp.tpl, i, s1, i * N2);
          for (let i = 0; i < K; i++)
            expandEta(sp, sp.tpl, L + i, s2, i * N2);
          s1Hat.set(s1);
          for (let i = 0; i < L; i++)
            nttForward2(s1Hat, i * N2);
          const publicKey = new Uint8Array(PK_LEN);
          publicKey.set(rho, 0);
          const secretKey = new Uint8Array(SK_LEN);
          secretKey.set(rho, 0);
          secretKey.set(K_, 32);
          let skOff = 64 + TR_BYTES;
          for (let i = 0; i < L; i++, skOff += ETA_POLY_BYTES)
            packEta(secretKey, skOff, s1, i * N2);
          for (let i = 0; i < K; i++, skOff += ETA_POLY_BYTES)
            packEta(secretKey, skOff, s2, i * N2);
          initRhoTpl(sp.tpl, rho);
          for (let i = 0, pkOff = 32; i < K; i++, pkOff += 320, skOff += 416) {
            acc.fill(0);
            for (let j = 0; j < L; j++)
              expandPolyAMAC(sp, sp.tpl, j, i, acc, s1Hat, j * N2);
            for (let c = 0; c < N2; c++) {
              const s = acc[c];
              t[c] = s - (s * INV_Q | 0) * Q2 | 0;
            }
            nttInverse2(t, 0);
            power2RoundInto(t1, t0, t, s2, i * N2);
            packT1(publicKey, pkOff, t1);
            packT0(secretKey, skOff, t0);
          }
          shake256Fixed(sp, publicKey, null, null, secretKey.subarray(64, 64 + TR_BYTES));
          return { publicKey, secretKey };
        } finally {
          cleanSponge2(sp);
          cleanBytes(seedDst, seedExpanded, s1, s2, s1Hat, t, t0, t1, acc);
        }
      },
      getPublicKey: (secretKey) => {
        abytesDoc(secretKey, SK_LEN, "secretKey");
        const rho = secretKey.subarray(0, 32);
        const sp = newSponge2();
        const s1Hat = new Int32Array(L * N2);
        const s2 = new Int32Array(K * N2);
        const acc = new Float64Array(N2);
        const tmp = new Int32Array(N2);
        const t1 = new Int32Array(N2);
        try {
          let off = 64 + TR_BYTES;
          for (let i = 0; i < L; i++, off += ETA_POLY_BYTES) {
            unpackEta(s1Hat, i * N2, secretKey, off);
            nttForward2(s1Hat, i * N2);
          }
          for (let i = 0; i < K; i++, off += ETA_POLY_BYTES) {
            unpackEta(s2, i * N2, secretKey, off);
          }
          const publicKey = new Uint8Array(PK_LEN);
          publicKey.set(rho, 0);
          initRhoTpl(sp.tpl, rho);
          for (let i = 0, pkOff = 32; i < K; i++, pkOff += 320) {
            acc.fill(0);
            for (let j = 0; j < L; j++)
              expandPolyAMAC(sp, sp.tpl, j, i, acc, s1Hat, j * N2);
            for (let c = 0; c < N2; c++) {
              const s = acc[c];
              tmp[c] = s - (s * INV_Q | 0) * Q2 | 0;
            }
            nttInverse2(tmp, 0);
            power2RoundInto(t1, tmp, tmp, s2, i * N2);
            packT1(publicKey, pkOff, t1);
          }
          return publicKey;
        } finally {
          cleanSponge2(sp);
          cleanBytes(s1Hat, s2, tmp, t1, acc);
        }
      },
      // NOTE: random is optional.
      sign: (msg, secretKey, opts2 = {}) => {
        opts2 = validateSigOpts(opts2, INTERNAL_SIG_OPT_KEYS);
        opts2 = validateInternalOpts(opts2, INTERNAL_SIG_OPT_KEYS);
        const { extraEntropy: random2, externalMu = false } = opts2;
        if (externalMu)
          abytesDoc(msg, CRH_BYTES, "mu");
        else
          abytesDoc(msg, void 0, "msg");
        const ownRnd = random2 === false || random2 === void 0;
        const rnd = random2 === false ? new Uint8Array(32) : random2 === void 0 ? randomBytes3(signRandBytes) : random2;
        abytesDoc(rnd, 32, "extraEntropy");
        const s1Hat = new Int32Array(L * N2);
        const s2Hat = new Int32Array(K * N2);
        const t0Hat = new Int32Array(K * N2);
        try {
          abytesDoc(secretKey, SK_LEN, "secretKey");
          let off = 64 + TR_BYTES;
          for (let i = 0; i < L; i++, off += ETA_POLY_BYTES) {
            unpackEta(s1Hat, i * N2, secretKey, off);
            nttForward2(s1Hat, i * N2);
          }
          for (let i = 0; i < K; i++, off += ETA_POLY_BYTES) {
            unpackEta(s2Hat, i * N2, secretKey, off);
            nttForward2(s2Hat, i * N2);
          }
          for (let i = 0; i < K; i++, off += 416) {
            unpackT0(t0Hat, i * N2, secretKey, off);
            nttForward2(t0Hat, i * N2);
          }
        } catch (error) {
          cleanBytes(s1Hat, s2Hat, t0Hat);
          if (ownRnd)
            cleanBytes(rnd);
          throw error;
        }
        const rho = secretKey.subarray(0, 32);
        const _K = secretKey.subarray(32, 64);
        const tr = secretKey.subarray(64, 64 + TR_BYTES);
        const sp = newSponge2();
        const aLen = K * L * N2;
        const lLen = L * N2;
        const kLen = K * N2;
        const slab = new Int32Array(aLen + 3 * lLen + 2 * kLen + 2 * N2);
        let sOff = 0;
        const A = slab.subarray(sOff, sOff += aLen);
        const y = slab.subarray(sOff, sOff += lLen);
        const zNtt = slab.subarray(sOff, sOff += lLen);
        const w = slab.subarray(sOff, sOff += kLen);
        const cHat = slab.subarray(sOff, sOff += N2);
        const zOut = slab.subarray(sOff, sOff += lLen);
        const tmp = slab.subarray(sOff, sOff += N2);
        const r0All = slab.subarray(sOff, sOff += kLen);
        const mu = externalMu ? msg : new Uint8Array(CRH_BYTES);
        const rhoprime = new Uint8Array(CRH_BYTES);
        const maskBuf = new Uint8Array(Z_POLY_BYTES);
        const w1 = new Uint8Array(kLen);
        const cTildeIn = new Uint8Array(CRH_BYTES + K * W1_POLY_BYTES);
        const cTilde = new Uint8Array(C_TILDE_BYTES);
        const hintBuf = new Uint8Array(OMEGA + K);
        const zBound1 = GAMMA1 - BETA - 1;
        const r0Bound = GAMMA2 - BETA;
        const gamma2_1 = GAMMA2 - 1;
        try {
          initRhoTpl(sp.tpl, rho);
          for (let i = 0; i < K; i++) {
            for (let j = 0; j < L; j++)
              expandPolyA(sp, sp.tpl, j, i, A, (i * L + j) * N2);
          }
          if (!externalMu)
            shake256Fixed(sp, tr, msg, null, mu);
          shake256Fixed(sp, _K, rnd, mu, rhoprime);
          if (ownRnd)
            cleanBytes(rnd);
          cTildeIn.set(mu, 0);
          initRhoPrimeTpl(sp.tpl, rhoprime);
          main_loop: for (let kappa = 0; ; ) {
            for (let i = 0; i < L; i++, kappa++) {
              expandMask(sp, sp.tpl, kappa, maskBuf, y, i * N2);
            }
            zNtt.set(y);
            for (let i = 0; i < L; i++)
              nttForward2(zNtt, i * N2);
            for (let i = 0, w1PackOff = CRH_BYTES; i < K; i++, w1PackOff += W1_POLY_BYTES) {
              const wOff = i * N2;
              matRowMul(w, wOff, A, i * L * N2, zNtt);
              nttInverse2(w, wOff);
              highBitsAndPackW1(w, wOff, w1, cTildeIn, w1PackOff);
            }
            shake256Fixed(sp, cTildeIn, null, null, cTilde);
            sampleInBall(sp, cTilde, TAU, cHat);
            nttForward2(cHat, 0);
            for (let i = 0; i < L; i++) {
              const zOff = i * N2;
              mulNTTInto(tmp, s1Hat, zOff, cHat);
              nttInverse2(tmp, 0);
              let bad = 0;
              for (let c = 0; c < N2; c++) {
                const zc = centerQ(tmp[c]) + y[zOff + c] | 0;
                bad |= zBound1 - zc | zBound1 + zc;
                zOut[zOff + c] = zc;
              }
              if (bad < 0)
                continue main_loop;
            }
            for (let i = 0; i < K; i++) {
              const rOff = i * N2;
              mulNTTInto(tmp, s2Hat, rOff, cHat);
              nttInverse2(tmp, 0);
              if (lowBitsSubCheck(r0All, rOff, w, tmp, r0Bound))
                continue main_loop;
            }
            let cnt = 0;
            hintBuf.fill(0);
            for (let i = 0; i < K; i++) {
              const hOff = i * N2;
              mulNTTInto(tmp, t0Hat, hOff, cHat);
              nttInverse2(tmp, 0);
              let bad = 0;
              for (let c = 0; c < N2; c++) {
                const v = centerQ(tmp[c]);
                bad |= gamma2_1 - v | gamma2_1 + v;
                const zSigned = r0All[hOff + c] + v | 0;
                if (zSigned > GAMMA2 || zSigned < -GAMMA2 || zSigned === -GAMMA2 && w1[hOff + c] !== 0) {
                  if (cnt >= OMEGA)
                    bad = -1;
                  else
                    hintBuf[cnt++] = c;
                }
              }
              if (bad < 0)
                continue main_loop;
              hintBuf[OMEGA + i] = cnt;
            }
            const res = new Uint8Array(SIG_LEN);
            res.set(cTilde, 0);
            let sigOff = C_TILDE_BYTES;
            for (let i = 0; i < L; i++, sigOff += Z_POLY_BYTES)
              packZ(res, sigOff, zOut, i * N2);
            res.set(hintBuf, sigOff);
            return res;
          }
        } finally {
          cleanSponge2(sp);
          cleanBytes(slab, s1Hat, s2Hat, t0Hat, rhoprime, maskBuf, w1, cTildeIn, cTilde, hintBuf);
          if (ownRnd)
            cleanBytes(rnd);
          if (!externalMu)
            cleanBytes(mu);
        }
      },
      verify: (sig, msg, publicKey, opts2 = {}) => {
        opts2 = validateInternalOpts(opts2, INTERNAL_VER_OPT_KEYS);
        const { externalMu = false } = opts2;
        if (externalMu)
          abytesDoc(msg, CRH_BYTES, "mu");
        else
          abytesDoc(msg, void 0, "msg");
        abytesDoc(publicKey, PK_LEN, "publicKey");
        abytesDoc(sig, SIG_LEN, "signature");
        const sigCopy = copyBytes2(sig);
        const cTilde = sigCopy.subarray(0, C_TILDE_BYTES);
        const hintOff = C_TILDE_BYTES + L * Z_POLY_BYTES;
        let prevK = 0;
        for (let i = 0; i < K; i++) {
          const ki = sigCopy[hintOff + OMEGA + i];
          if (ki < prevK || ki > OMEGA)
            return false;
          for (let j = prevK + 1; j < ki; j++) {
            if (sigCopy[hintOff + j] <= sigCopy[hintOff + j - 1])
              return false;
          }
          prevK = ki;
        }
        for (let j = prevK; j < OMEGA; j++)
          if (sigCopy[hintOff + j] !== 0)
            return false;
        const z = new Int32Array(L * N2);
        for (let i = 0; i < L; i++) {
          unpackZ(z, i * N2, sigCopy, C_TILDE_BYTES + i * Z_POLY_BYTES);
          if (polyChknormCentered(z, i * N2, GAMMA1 - BETA))
            return false;
          nttForward2(z, i * N2);
        }
        const sp = newSponge2();
        const rho = publicKey.subarray(0, 32);
        const tr = new Uint8Array(TR_BYTES);
        shake256Fixed(sp, publicKey, null, null, tr);
        const mu = externalMu ? msg : new Uint8Array(CRH_BYTES);
        if (!externalMu)
          shake256Fixed(sp, tr, msg, null, mu);
        const cHat = new Int32Array(N2);
        sampleInBall(sp, cTilde, TAU, cHat);
        nttForward2(cHat, 0);
        const c2In = new Uint8Array(CRH_BYTES + K * W1_POLY_BYTES);
        c2In.set(mu, 0);
        const acc = new Float64Array(N2);
        const wApprox = new Int32Array(N2);
        const t1Poly = new Int32Array(N2);
        const hRow = new Uint8Array(N2);
        initRhoTpl(sp.tpl, rho);
        for (let i = 0, hStart = 0, w1PackOff = CRH_BYTES; i < K; i++, w1PackOff += W1_POLY_BYTES) {
          unpackT1(t1Poly, publicKey, 32 + i * 320);
          for (let c = 0; c < N2; c++)
            t1Poly[c] <<= D;
          nttForward2(t1Poly, 0);
          acc.fill(0);
          for (let j = 0; j < L; j++)
            expandPolyAMAC(sp, sp.tpl, j, i, acc, z, j * N2);
          for (let c = 0; c < N2; c++) {
            const ti = t1Poly[c];
            const ci = cHat[c];
            const ct = Math.imul(ti, ci) - Math.imul(ti * ci * INV_Q | 0, Q2) | 0;
            const sum = acc[c] - ct;
            wApprox[c] = sum - (sum * INV_Q | 0) * Q2 | 0;
          }
          nttInverse2(wApprox, 0);
          const hEnd = sigCopy[hintOff + OMEGA + i];
          for (let j = hStart; j < hEnd; j++)
            hRow[sigCopy[hintOff + j]] = 1;
          useHintAndPackW1(wApprox, hRow, c2In, w1PackOff);
          for (let j = hStart; j < hEnd; j++)
            hRow[sigCopy[hintOff + j]] = 0;
          hStart = hEnd;
        }
        const c2 = new Uint8Array(C_TILDE_BYTES);
        shake256Fixed(sp, c2In, null, null, c2);
        return equalBytes2(cTilde, c2);
      }
    });
    return Object.freeze({
      info: Object.freeze({ type: "ml-dsa" }),
      internal,
      securityLevel,
      keygen: internal.keygen,
      lengths: internal.lengths,
      getPublicKey: internal.getPublicKey,
      sign: (msg, secretKey, opts2 = {}) => {
        opts2 = validateSigOpts(opts2);
        const M = getMessage(msg, opts2.context);
        const res = internal.sign(M, secretKey, {
          extraEntropy: opts2.extraEntropy,
          externalMu: false
        });
        cleanBytes(M);
        return res;
      },
      verify: (sig, msg, publicKey, opts2 = {}) => {
        opts2 = validateVerOpts(opts2);
        abytesDoc(sig, void 0, "signature");
        return internal.verify(sig, getMessage(msg, opts2.context), publicKey, { externalMu: false });
      },
      prehash: (hash) => {
        checkHash(hash, securityLevel);
        const rawHash = hash;
        return Object.freeze({
          info: Object.freeze({ type: "hashml-dsa" }),
          securityLevel,
          lengths: internal.lengths,
          keygen: internal.keygen,
          getPublicKey: internal.getPublicKey,
          sign: (msg, secretKey, opts2 = {}) => {
            opts2 = validateSigOpts(opts2);
            const M = getMessagePrehash(rawHash, msg, opts2.context);
            const res = internal.sign(M, secretKey, {
              extraEntropy: opts2.extraEntropy,
              externalMu: false
            });
            cleanBytes(M);
            return res;
          },
          verify: (sig, msg, publicKey, opts2 = {}) => {
            opts2 = validateVerOpts(opts2);
            abytesDoc(sig, void 0, "signature");
            return internal.verify(sig, getMessagePrehash(rawHash, msg, opts2.context), publicKey, {
              externalMu: false
            });
          }
        });
      }
    });
  }
  var ml_dsa65 = /* @__PURE__ */ (() => getDilithium({
    ...PARAMS2[3],
    CRH_BYTES: 64,
    TR_BYTES: 64,
    C_TILDE_BYTES: 48,
    securityLevel: 192
  }, {
    packEta: packEta4,
    unpackEta: unpackEta4,
    expandEta: expandEta4,
    packZ: packZ20,
    unpackZ: unpackZ20,
    rounding: ROUNDING_2,
    matRowMul: matRowMul5
  }))();

  // node_modules/@noble/post-quantum/slh-dsa.js
  var INTERNAL_SIG_OPT_KEYS2 = /* @__PURE__ */ Object.freeze(["extraEntropy"]);
  var INTERNAL_VER_OPT_KEYS2 = /* @__PURE__ */ Object.freeze([]);
  var PARAMS3 = /* @__PURE__ */ (() => Object.freeze({
    "128f": Object.freeze({ W: 16, N: 16, H: 66, D: 22, K: 33, A: 6, securityLevel: 128 }),
    "128s": Object.freeze({ W: 16, N: 16, H: 63, D: 7, K: 14, A: 12, securityLevel: 128 }),
    "192f": Object.freeze({ W: 16, N: 24, H: 66, D: 22, K: 33, A: 8, securityLevel: 192 }),
    "192s": Object.freeze({ W: 16, N: 24, H: 63, D: 7, K: 17, A: 14, securityLevel: 192 }),
    "256f": Object.freeze({ W: 16, N: 32, H: 68, D: 17, K: 35, A: 9, securityLevel: 256 }),
    "256s": Object.freeze({ W: 16, N: 32, H: 64, D: 8, K: 22, A: 14, securityLevel: 256 })
  }))();
  var AddressType = /* @__PURE__ */ Object.freeze({
    WOTS: 0,
    WOTSPK: 1,
    HASHTREE: 2,
    FORSTREE: 3,
    FORSPK: 4,
    WOTSPRF: 5,
    FORSPRF: 6
  });
  var base2b = (outLen, b) => {
    if (b < 1 || b > 25)
      throw new Error(`base2b: expected 1 <= b <= 25, got ${b}`);
    const mask = getMask(b);
    return (bytes, baseB = new Uint32Array(outLen)) => {
      for (let out = 0, pos = 0, bits = 0, total = 0; out < outLen; out++) {
        while (bits < b) {
          total = total << 8 | bytes[pos++];
          bits += 8;
        }
        bits -= b;
        baseB[out] = total >>> bits & mask;
      }
      return baseB;
    };
  };
  var _1n = /* @__PURE__ */ BigInt(1);
  var _8n = /* @__PURE__ */ BigInt(8);
  var _0xffn = /* @__PURE__ */ BigInt(255);
  function getMaskBig(bits) {
    return (_1n << BigInt(bits)) - _1n;
  }
  function bytesToBigIntBE(bytes, off, len) {
    let n = BigInt(0);
    for (let i = 0; i < len; i++)
      n = n << _8n | BigInt(bytes[off + i]);
    return n;
  }
  function gen(opts, hashOpts_) {
    const hashOpts = hashOpts_;
    const { N: N3, W, H, D: D2, K, A, securityLevel } = opts;
    const getContext = hashOpts.getContext(opts);
    if (W !== 16 && W !== 4 && W !== 8)
      throw new Error("Unsupported Winternitz parameter");
    const WOTS_LOGW = Math.log2(W);
    const WOTS_LEN1 = Math.ceil(8 * N3 / WOTS_LOGW);
    const WOTS_LEN2 = Math.ceil((32 - Math.clz32(WOTS_LEN1 * (W - 1))) / WOTS_LOGW);
    const TREE_HEIGHT = Math.floor(H / D2);
    const WOTS_LEN = WOTS_LEN1 + WOTS_LEN2;
    const WOTS_BYTES = WOTS_LEN * N3;
    const AUTH_BYTES = TREE_HEIGHT * N3;
    const FORS_TREE_BYTES = (A + 1) * N3;
    const FORS_BYTES = K * FORS_TREE_BYTES;
    const HT_LAYER_BYTES = WOTS_BYTES + AUTH_BYTES;
    const SIG_LEN = N3 + FORS_BYTES + D2 * HT_LAYER_BYTES;
    const PK_LEN = 2 * N3;
    const SK_LEN = 4 * N3;
    const SEED_LEN = 3 * N3;
    const isComp = hashOpts.isCompressed;
    const ADDR_BYTES = isComp ? 22 : 32;
    const OFFSET_LAYER = isComp ? 0 : 3;
    const OFFSET_TREE = isComp ? 1 : 8;
    const OFFSET_TYPE = isComp ? 9 : 19;
    const OFFSET_KP = isComp ? 10 : 20;
    const OFFSET_CHAIN_ADDR = isComp ? 17 : 27;
    const OFFSET_TREE_INDEX = isComp ? 18 : 28;
    const SUBTREE_LEN = OFFSET_TREE + 8;
    const setTree = (addr, tree) => {
      let t = tree;
      for (let i = 7; i >= 0; i--, t >>= _8n)
        addr[OFFSET_TREE + i] = Number(t & _0xffn);
    };
    const setIndex = (addr, index) => writeWordBE(addr, OFFSET_TREE_INDEX, index);
    const setKeypair = (addr, kp) => writeWordBE(addr, OFFSET_KP, kp);
    const copySubtree = (dst, src) => {
      for (let i = 0; i < SUBTREE_LEN; i++)
        dst[i] = src[i];
    };
    const copyKeypairAddr = (dst, src) => {
      copySubtree(dst, src);
      setKeypair(dst, readWordBE(src, OFFSET_KP));
    };
    const messageDigits = base2b(WOTS_LEN1, WOTS_LOGW);
    const chainLengthsInto = (msg, out) => {
      messageDigits(msg, out);
      let csum = 0;
      for (let i = 0; i < WOTS_LEN1; i++)
        csum += W - 1 - out[i];
      for (let i = WOTS_LEN - 1; i >= WOTS_LEN1; i--, csum >>>= WOTS_LOGW)
        out[i] = csum & W - 1;
    };
    const messageToIndices = base2b(K, A);
    const TREE_BITS = TREE_HEIGHT * (D2 - 1);
    const LEAF_BITS = TREE_HEIGHT;
    const MD_BYTES = Math.ceil(A * K / 8);
    const TREE_BYTES = Math.ceil(TREE_BITS / 8);
    const LEAF_BYTES = Math.ceil(TREE_HEIGHT / 8);
    const HASH_MSG_LEN = MD_BYTES + TREE_BYTES + LEAF_BYTES;
    const TREE_MASK = getMaskBig(TREE_BITS);
    const LEAF_MASK = getMask(LEAF_BITS);
    const TREE_HEIGHT_BIG = BigInt(TREE_HEIGHT);
    const hashMessage = (R, pk, msg, context) => {
      const digest = context.Hmsg(R, pk, msg, HASH_MSG_LEN);
      const md = digest.subarray(0, MD_BYTES);
      const tree = bytesToBigIntBE(digest, MD_BYTES, TREE_BYTES) & TREE_MASK;
      const leafIdx = Number(bytesToBigIntBE(digest, MD_BYTES + TREE_BYTES, LEAF_BYTES)) & LEAF_MASK;
      return { tree, leafIdx, md };
    };
    const forsTreehash = (context, leafIdx, idxOffset, treeAddr, leafAddr, stack, current, authOut, authOff, rootOut, rootOff, prfOut, prfOff) => {
      const maxIdx = (1 << A) - 1;
      const { forsLeafInto, thash2Into } = context;
      for (let idx = 0; ; idx++) {
        const addrOffset = idx + idxOffset;
        setIndex(leafAddr, addrOffset);
        forsLeafInto(current, N3, leafAddr, idx === leafIdx ? prfOut : null, prfOff);
        let h = 0;
        for (let i = idx, o = idxOffset, l = leafIdx; ; h++, i >>>= 1, l >>>= 1, o >>>= 1) {
          if (h === A) {
            copyN(rootOut, rootOff, current, N3, N3);
            return;
          }
          if ((i ^ l) === 1)
            copyN(authOut, authOff + h * N3, current, N3, N3);
          if ((i & 1) === 0 && idx < maxIdx)
            break;
          treeAddr[OFFSET_CHAIN_ADDR] = h + 1;
          setIndex(treeAddr, (i >> 1) + (o >> 1));
          copyN(current, 0, stack, h * N3, N3);
          thash2Into(current, N3, current, treeAddr);
        }
        copyN(stack, h * N3, current, N3, N3);
      }
    };
    const merkleSign = (context, wotsAddr, treeAddr, leafIdx, wotsSteps, wotsPk, stack, current, leafAddr, pkAddr, sigWotsOut, sigWotsOff, authOut, authOff, rootOut, rootOff, skipRoot = false) => {
      treeAddr[OFFSET_TYPE] = AddressType.HASHTREE;
      leafAddr.fill(0);
      copySubtree(leafAddr, wotsAddr);
      pkAddr.fill(0);
      copySubtree(pkAddr, wotsAddr);
      pkAddr[OFFSET_TYPE] = AddressType.WOTSPK;
      const maxIdx = (1 << TREE_HEIGHT) - 1;
      const { wotsChainGen, wotsChainSigOnly, thash2Into } = context;
      for (let idx = 0; ; idx++) {
        const isTarget = idx === leafIdx && sigWotsOut !== null && wotsSteps !== null;
        setKeypair(leafAddr, idx);
        setKeypair(pkAddr, idx);
        if (isTarget && skipRoot) {
          for (let i = 0; i < WOTS_LEN; i++) {
            leafAddr[OFFSET_CHAIN_ADDR] = i;
            wotsChainSigOnly(sigWotsOut, sigWotsOff + i * N3, leafAddr, wotsSteps[i]);
          }
        } else {
          for (let i = 0; i < WOTS_LEN; i++) {
            leafAddr[OFFSET_CHAIN_ADDR] = i;
            wotsChainGen(wotsPk, i * N3, isTarget ? sigWotsOut : null, sigWotsOff + i * N3, leafAddr, isTarget ? wotsSteps[i] : -1);
          }
          copyN(current, N3, context.thashN(WOTS_LEN, wotsPk, pkAddr), 0, N3);
        }
        let h = 0;
        for (let i = idx, l = leafIdx; ; h++, i >>>= 1, l >>>= 1) {
          if (h === TREE_HEIGHT) {
            if (!skipRoot)
              copyN(rootOut, rootOff, current, N3, N3);
            return;
          }
          if (authOut !== null && (i ^ l) === 1)
            copyN(authOut, authOff + h * N3, current, N3, N3);
          if ((i & 1) === 0 && idx < maxIdx)
            break;
          if (skipRoot && i >> 1 === l >> 1)
            continue;
          treeAddr[OFFSET_CHAIN_ADDR] = h + 1;
          setIndex(treeAddr, i >> 1);
          copyN(current, 0, stack, h * N3, N3);
          thash2Into(current, N3, current, treeAddr);
        }
        copyN(stack, h * N3, current, N3, N3);
      }
    };
    const computeRootInto = (leaf, leafOff, leafIdx, idxOffset, authSrc, authOff, treeHeight, context, addr, buffer, out, outOff) => {
      const { thash2Into } = context;
      if ((leafIdx & 1) !== 0) {
        copyN(buffer, N3, leaf, leafOff, N3);
        copyN(buffer, 0, authSrc, authOff, N3);
      } else {
        copyN(buffer, 0, leaf, leafOff, N3);
        copyN(buffer, N3, authSrc, authOff, N3);
      }
      leafIdx >>>= 1;
      idxOffset >>>= 1;
      for (let i = 0; i < treeHeight - 1; i++, leafIdx >>>= 1, idxOffset >>>= 1) {
        addr[OFFSET_CHAIN_ADDR] = i + 1;
        setIndex(addr, leafIdx + idxOffset);
        const aOff = authOff + (i + 1) * N3;
        if ((leafIdx & 1) !== 0) {
          thash2Into(buffer, N3, buffer, addr);
          copyN(buffer, 0, authSrc, aOff, N3);
        } else {
          thash2Into(buffer, 0, buffer, addr);
          copyN(buffer, N3, authSrc, aOff, N3);
        }
      }
      addr[OFFSET_CHAIN_ADDR] = treeHeight;
      setIndex(addr, leafIdx + idxOffset);
      thash2Into(out, outOff, buffer, addr);
    };
    const signCore = (msg, sk, opts2) => {
      opts2 = validateSigOpts(opts2, INTERNAL_SIG_OPT_KEYS2);
      abytesDoc(sk, SK_LEN, "secretKey");
      const skSeed = sk.subarray(0, N3);
      const skPRF = sk.subarray(N3, 2 * N3);
      const pk = sk.subarray(2 * N3, SK_LEN);
      const pkSeed = pk.subarray(0, N3);
      const { extraEntropy } = opts2;
      const ownRand = extraEntropy === void 0;
      const random2 = extraEntropy === false ? pkSeed : ownRand ? randomBytes3(N3) : abytesDoc(extraEntropy, N3);
      const context = getContext(pkSeed, skSeed);
      const wotsAddr = new Uint8Array(ADDR_BYTES);
      const forsLeaf = new Uint8Array(ADDR_BYTES);
      const forsTreeAddr = new Uint8Array(ADDR_BYTES);
      const forsPkAddr = new Uint8Array(ADDR_BYTES);
      const treeAddr = new Uint8Array(ADDR_BYTES);
      const leafAddr = new Uint8Array(ADDR_BYTES);
      const pkAddr = new Uint8Array(ADDR_BYTES);
      const forsRoots = new Uint8Array(K * N3);
      const forsStack = new Uint8Array(A * N3);
      const htStack = new Uint8Array(AUTH_BYTES);
      const current = new Uint8Array(2 * N3);
      const wotsPk = new Uint8Array(WOTS_BYTES);
      const wotsSteps = new Uint32Array(WOTS_LEN);
      const root = new Uint8Array(N3);
      let indices;
      let R;
      try {
        const SIG = new Uint8Array(SIG_LEN);
        R = context.PRFmsg(skPRF, random2, msg);
        SIG.set(R, 0);
        let { tree, leafIdx, md } = hashMessage(R, pk, msg, context);
        wotsAddr[OFFSET_TYPE] = AddressType.WOTS;
        setTree(wotsAddr, tree);
        setKeypair(wotsAddr, leafIdx);
        copyKeypairAddr(forsLeaf, wotsAddr);
        copyKeypairAddr(forsTreeAddr, wotsAddr);
        indices = messageToIndices(md);
        let sigOff = N3;
        forsTreeAddr[OFFSET_TYPE] = AddressType.FORSTREE;
        for (let i = 0; i < K; i++) {
          const idxOffset = i << A;
          const prfOff = sigOff;
          sigOff += N3;
          forsTreehash(context, indices[i], idxOffset, forsTreeAddr, forsLeaf, forsStack, current, SIG, sigOff, forsRoots, i * N3, SIG, prfOff);
          sigOff += A * N3;
        }
        copyKeypairAddr(forsPkAddr, wotsAddr);
        forsPkAddr[OFFSET_TYPE] = AddressType.FORSPK;
        root.set(context.thashN(K, forsRoots, forsPkAddr));
        treeAddr[OFFSET_TYPE] = AddressType.HASHTREE;
        for (let i = 0; i < D2; i++, tree >>= TREE_HEIGHT_BIG) {
          treeAddr[OFFSET_LAYER] = i;
          setTree(treeAddr, tree);
          copySubtree(wotsAddr, treeAddr);
          setKeypair(wotsAddr, leafIdx);
          chainLengthsInto(root, wotsSteps);
          merkleSign(context, wotsAddr, treeAddr, leafIdx, wotsSteps, wotsPk, htStack, current, leafAddr, pkAddr, SIG, sigOff, SIG, sigOff + WOTS_BYTES, root, 0, i === D2 - 1);
          sigOff += HT_LAYER_BYTES;
          leafIdx = Number(tree & BigInt(LEAF_MASK));
        }
        return SIG;
      } finally {
        context.clean();
        if (ownRand)
          random2.fill(0);
        cleanBytes(R, indices, wotsAddr, forsLeaf, forsTreeAddr, forsPkAddr, treeAddr, leafAddr, pkAddr, forsRoots, forsStack, htStack, current, wotsPk, wotsSteps, root);
      }
    };
    const internal = Object.freeze({
      info: Object.freeze({ type: "internal-slh-dsa" }),
      lengths: Object.freeze({
        publicKey: PK_LEN,
        secretKey: SK_LEN,
        signature: SIG_LEN,
        seed: SEED_LEN,
        signRand: N3
      }),
      keygen(seed) {
        const ownSeed = seed === void 0;
        if (!ownSeed)
          abytesDoc(seed, SEED_LEN, "seed");
        const s = ownSeed ? randomBytes3(SEED_LEN) : seed;
        const secretSeed = s.subarray(0, N3);
        const secretPRF = s.subarray(N3, 2 * N3);
        const publicSeed = s.subarray(2 * N3, SEED_LEN);
        const context = getContext(publicSeed, secretSeed);
        const topTreeAddr = new Uint8Array(ADDR_BYTES);
        const wotsAddr = new Uint8Array(ADDR_BYTES);
        const leafAddr = new Uint8Array(ADDR_BYTES);
        const pkAddr = new Uint8Array(ADDR_BYTES);
        const wotsPk = new Uint8Array(WOTS_BYTES);
        const stack = new Uint8Array(AUTH_BYTES);
        const current = new Uint8Array(2 * N3);
        try {
          topTreeAddr[OFFSET_LAYER] = D2 - 1;
          wotsAddr[OFFSET_LAYER] = D2 - 1;
          const publicKey = new Uint8Array(PK_LEN);
          publicKey.set(publicSeed, 0);
          merkleSign(context, wotsAddr, topTreeAddr, ~0 >>> 0, null, wotsPk, stack, current, leafAddr, pkAddr, null, 0, null, 0, publicKey, N3);
          const secretKey = new Uint8Array(SK_LEN);
          secretKey.set(secretSeed, 0);
          secretKey.set(secretPRF, N3);
          secretKey.set(publicKey, 2 * N3);
          return { publicKey, secretKey };
        } finally {
          context.clean();
          cleanBytes(topTreeAddr, wotsAddr, leafAddr, pkAddr, wotsPk, stack, current);
          if (ownSeed)
            s.fill(0);
        }
      },
      getPublicKey: (secretKey) => {
        abytesDoc(secretKey, SK_LEN, "secretKey");
        return Uint8Array.from(secretKey.subarray(2 * N3, SK_LEN));
      },
      sign: (msg, sk, opts2 = {}) => signCore(msg, sk, opts2),
      verify: (sig, msg, publicKey, opts2 = {}) => {
        validateVerOpts(opts2, INTERNAL_VER_OPT_KEYS2);
        abytesDoc(publicKey, PK_LEN, "publicKey");
        abytesDoc(sig, SIG_LEN, "signature");
        const pkSeed = publicKey.subarray(0, N3);
        const pubRoot = publicKey.subarray(N3, PK_LEN);
        const context = getContext(pkSeed);
        const wotsAddr = new Uint8Array(ADDR_BYTES);
        const forsTreeAddr = new Uint8Array(ADDR_BYTES);
        const forsPkAddr = new Uint8Array(ADDR_BYTES);
        const treeAddr = new Uint8Array(ADDR_BYTES);
        const wotsPkAddr = new Uint8Array(ADDR_BYTES);
        const forsRoots = new Uint8Array(K * N3);
        const wotsPk = new Uint8Array(WOTS_BYTES);
        const wotsSteps = new Uint32Array(WOTS_LEN);
        const buffer = new Uint8Array(2 * N3);
        const leafBuf = new Uint8Array(N3);
        const root = new Uint8Array(N3);
        try {
          const random2 = sig.subarray(0, N3);
          let { tree, leafIdx, md } = hashMessage(random2, publicKey, msg, context);
          wotsAddr[OFFSET_TYPE] = AddressType.WOTS;
          setTree(wotsAddr, tree);
          setKeypair(wotsAddr, leafIdx);
          copyKeypairAddr(forsTreeAddr, wotsAddr);
          forsTreeAddr[OFFSET_TYPE] = AddressType.FORSTREE;
          const indices = messageToIndices(md);
          const { thash1Into, wotsChainVer } = context;
          let sigOff = N3;
          for (let i = 0; i < K; i++) {
            const idxOffset = i << A;
            forsTreeAddr[OFFSET_CHAIN_ADDR] = 0;
            setIndex(forsTreeAddr, indices[i] + idxOffset);
            thash1Into(leafBuf, 0, sig, sigOff, forsTreeAddr);
            sigOff += N3;
            computeRootInto(leafBuf, 0, indices[i], idxOffset, sig, sigOff, A, context, forsTreeAddr, buffer, forsRoots, i * N3);
            sigOff += A * N3;
          }
          copyKeypairAddr(forsPkAddr, wotsAddr);
          forsPkAddr[OFFSET_TYPE] = AddressType.FORSPK;
          root.set(context.thashN(K, forsRoots, forsPkAddr));
          treeAddr[OFFSET_TYPE] = AddressType.HASHTREE;
          wotsPkAddr[OFFSET_TYPE] = AddressType.WOTSPK;
          for (let i = 0; i < D2; i++, tree >>= TREE_HEIGHT_BIG) {
            treeAddr[OFFSET_LAYER] = i;
            setTree(treeAddr, tree);
            copySubtree(wotsAddr, treeAddr);
            setKeypair(wotsAddr, leafIdx);
            copyKeypairAddr(wotsPkAddr, wotsAddr);
            chainLengthsInto(root, wotsSteps);
            for (let j = 0; j < WOTS_LEN; j++) {
              wotsAddr[OFFSET_CHAIN_ADDR] = j;
              wotsChainVer(wotsPk, j * N3, sig, sigOff + j * N3, wotsAddr, wotsSteps[j]);
            }
            sigOff += WOTS_BYTES;
            leafBuf.set(context.thashN(WOTS_LEN, wotsPk, wotsPkAddr));
            computeRootInto(leafBuf, 0, leafIdx, 0, sig, sigOff, TREE_HEIGHT, context, treeAddr, buffer, root, 0);
            sigOff += AUTH_BYTES;
            leafIdx = Number(tree & BigInt(LEAF_MASK));
          }
          return equalBytes2(root, pubRoot);
        } finally {
          context.clean();
        }
      }
    });
    return Object.freeze({
      info: Object.freeze({ type: "slh-dsa" }),
      internal,
      securityLevel,
      lengths: internal.lengths,
      keygen: internal.keygen,
      getPublicKey: internal.getPublicKey,
      sign: (msg, secretKey, opts2 = {}) => {
        opts2 = validateSigOpts(opts2);
        const M = getMessage(msg, opts2.context);
        const res = internal.sign(M, secretKey, { extraEntropy: opts2.extraEntropy });
        cleanBytes(M);
        return res;
      },
      verify: (sig, msg, publicKey, opts2 = {}) => {
        opts2 = validateVerOpts(opts2);
        return internal.verify(sig, getMessage(msg, opts2.context), publicKey);
      },
      prehash: (hash) => {
        checkHash(hash, securityLevel);
        const rawHash = hash;
        return Object.freeze({
          info: Object.freeze({ type: "hashslh-dsa" }),
          lengths: internal.lengths,
          keygen: internal.keygen,
          getPublicKey: internal.getPublicKey,
          sign: (msg, secretKey, opts2 = {}) => {
            opts2 = validateSigOpts(opts2);
            const M = getMessagePrehash(rawHash, msg, opts2.context);
            const res = internal.sign(M, secretKey, { extraEntropy: opts2.extraEntropy });
            cleanBytes(M);
            return res;
          },
          verify: (sig, msg, publicKey, opts2 = {}) => {
            opts2 = validateVerOpts(opts2);
            return internal.verify(sig, getMessagePrehash(rawHash, msg, opts2.context), publicKey);
          }
        });
      }
    });
  }
  var genShake2 = () => (opts) => (pubSeed, skSeed) => {
    const { N: N3 } = opts;
    const chainEnd = opts.W - 1;
    const nLanes = N3 >>> 3;
    const nWords = N3 >>> 2;
    const inpWord = nWords + 8;
    const h0 = shake256.create({}).update(pubSeed);
    const h0tmp = h0.clone();
    const s = new Int32Array(50);
    const t = new Int32Array(50);
    const thashOut = new Uint8Array(N3);
    const prfOut = new Uint8Array(N3);
    const tpl1 = new Int32Array(50);
    initLCState(tpl1);
    xorBytesBI(tpl1, 0, pubSeed, 0, nLanes);
    const pad1Word = inpWord + nWords;
    tpl1[pad1Word] ^= 7;
    tpl1[pad1Word + 1] ^= 3;
    tpl1[33] ^= 2147483648 | 0;
    const tplPrf = tpl1.slice();
    if (skSeed)
      xorBytesBI(tplPrf, inpWord, skSeed, 0, nLanes);
    const tpl2 = new Int32Array(50);
    initLCState(tpl2);
    xorBytesBI(tpl2, 0, pubSeed, 0, nLanes);
    const pad2Word = inpWord + (nWords << 1);
    tpl2[pad2Word] ^= 7;
    tpl2[pad2Word + 1] ^= 3;
    tpl2[33] ^= 2147483648 | 0;
    const chainTpl = new Int32Array(50);
    const run1 = (tpl, addr, inp, inpOff = 0, lanes = nLanes) => {
      s.set(tpl);
      xorBytesBI(s, nWords, addr, 0, 4);
      if (inp)
        xorBytesBI(s, inpWord, inp, inpOff, lanes);
      _keccakP1600BI(s, t);
    };
    const thash = (blocks, input, addr) => {
      const len = blocks * N3;
      if (blocks === 1) {
        run1(tpl1, addr, input, 0, nLanes);
        writeBIState(thashOut, 0, s, nLanes);
        return thashOut;
      }
      if (blocks === 2) {
        run1(tpl2, addr, input, 0, nLanes << 1);
        writeBIState(thashOut, 0, s, nLanes);
        return thashOut;
      }
      h0._cloneInto(h0tmp).update(addr).update(input.length === len ? input : input.subarray(0, len)).xofInto(thashOut);
      return thashOut;
    };
    const runWotsChainBI = (pkOut, pkOff, sigOut, sigOff, addr, start, end, sigStep, sigIn, sigInOff) => {
      let c0, c1, c2, c3;
      let c4 = 0, c5 = 0, c6 = 0, c7 = 0;
      if (sigIn !== null) {
        if (start >= end) {
          copyN(pkOut, pkOff, sigIn, sigInOff, N3);
          return;
        }
        addr[31] = 0;
        s.fill(0);
        xorBytesBI(s, 0, sigIn, sigInOff, nLanes);
        c0 = s[0];
        c1 = s[1];
        c2 = s[2];
        c3 = s[3];
        if (nLanes >= 3) {
          c4 = s[4];
          c5 = s[5];
        }
        if (nLanes === 4) {
          c6 = s[6];
          c7 = s[7];
        }
      } else {
        if (!skSeed)
          throw new Error("no sk seed");
        addr[31] = 0;
        addr[19] = AddressType.WOTSPRF;
        run1(tplPrf, addr);
        c0 = s[0];
        c1 = s[1];
        c2 = ~s[2];
        c3 = ~s[3];
        if (nLanes >= 3) {
          c4 = s[4];
          c5 = s[5];
        }
        if (nLanes === 4) {
          c6 = s[6];
          c7 = s[7];
        }
        if (sigStep === 0 && sigOut !== null)
          writeBIState(sigOut, sigOff, s, nLanes);
        addr[19] = AddressType.WOTS;
      }
      if (start < end) {
        chainTpl.set(tpl1);
        xorBytesBI(chainTpl, nWords, addr, 0, 4);
        const kWord = nWords + 6;
        for (let k = start; k < end; k++) {
          s.set(chainTpl);
          s[kWord] ^= (k & 1) << 28 | (k & 4) << 27;
          s[kWord + 1] ^= (k & 2) << 27 | (k & 8) << 26;
          s[inpWord] ^= c0;
          s[inpWord + 1] ^= c1;
          s[inpWord + 2] ^= c2;
          s[inpWord + 3] ^= c3;
          if (nLanes >= 3) {
            s[inpWord + 4] ^= c4;
            s[inpWord + 5] ^= c5;
          }
          if (nLanes === 4) {
            s[inpWord + 6] ^= c6;
            s[inpWord + 7] ^= c7;
          }
          _keccakP1600BI(s, t);
          c0 = s[0];
          c1 = s[1];
          c2 = ~s[2];
          c3 = ~s[3];
          if (nLanes >= 3) {
            c4 = s[4];
            c5 = s[5];
          }
          if (nLanes === 4) {
            c6 = s[6];
            c7 = s[7];
          }
          if (k + 1 === sigStep && sigOut !== null)
            writeBIState(sigOut, sigOff, s, nLanes);
        }
      }
      if (pkOut !== null)
        writeBIState(pkOut, pkOff, s, nLanes);
    };
    return {
      PRFaddr: (addr) => {
        if (!skSeed)
          throw new Error("no sk seed");
        run1(tplPrf, addr);
        writeBIState(prfOut, 0, s, nLanes);
        return prfOut;
      },
      prfInto: (out, outOff, addr) => {
        if (!skSeed)
          throw new Error("no sk seed");
        run1(tplPrf, addr);
        writeBIState(out, outOff, s, nLanes);
      },
      PRFmsg: (skPRF, random2, msg) => {
        return shake256.create({}).update(skPRF).update(random2).update(msg).digest().subarray(0, N3);
      },
      Hmsg: (R, pk, m, outLen) => {
        return shake256.create({}).update(R.subarray(0, N3)).update(pk).update(m).xof(outLen);
      },
      thash1: thash.bind(null, 1),
      thashN: thash,
      thash1Into: (out, outOff, inp, inpOff, addr) => {
        run1(tpl1, addr, inp, inpOff, nLanes);
        writeBIState(out, outOff, s, nLanes);
      },
      thash2Into: (out, outOff, inp, addr) => {
        run1(tpl2, addr, inp, 0, nLanes << 1);
        writeBIState(out, outOff, s, nLanes);
      },
      forsLeafInto: (out, outOff, addr, prfOutTarget = null, prfOff = 0) => {
        if (!skSeed)
          throw new Error("no sk seed");
        addr[19] = AddressType.FORSPRF;
        run1(tplPrf, addr);
        const c0 = s[0];
        const c1 = s[1];
        const c2 = ~s[2];
        const c3 = ~s[3];
        const c4 = nLanes >= 3 ? s[4] : 0;
        const c5 = nLanes >= 3 ? s[5] : 0;
        const c6 = nLanes === 4 ? s[6] : 0;
        const c7 = nLanes === 4 ? s[7] : 0;
        if (prfOutTarget !== null)
          writeBIState(prfOutTarget, prfOff, s, nLanes);
        addr[19] = AddressType.FORSTREE;
        s.set(tpl1);
        xorBytesBI(s, nWords, addr, 0, 4);
        s[inpWord] ^= c0;
        s[inpWord + 1] ^= c1;
        s[inpWord + 2] ^= c2;
        s[inpWord + 3] ^= c3;
        if (nLanes >= 3) {
          s[inpWord + 4] ^= c4;
          s[inpWord + 5] ^= c5;
        }
        if (nLanes === 4) {
          s[inpWord + 6] ^= c6;
          s[inpWord + 7] ^= c7;
        }
        _keccakP1600BI(s, t);
        writeBIState(out, outOff, s, nLanes);
      },
      wotsChainGen: (pkOut, pkOff, sigOut, sigOff, addr, sigStep) => runWotsChainBI(pkOut, pkOff, sigOut, sigOff, addr, 0, chainEnd, sigStep, null, 0),
      wotsChainSigOnly: (sigOut, sigOff, addr, steps) => runWotsChainBI(sigOut, sigOff, null, 0, addr, 0, steps, -1, null, 0),
      wotsChainVer: (pkOut, pkOff, sigIn, sigOff, addr, start) => runWotsChainBI(pkOut, pkOff, null, 0, addr, start, chainEnd, -1, sigIn, sigOff),
      clean: () => {
        h0.destroy();
        h0tmp.destroy();
        cleanBytes(s, t, tpl1, tplPrf, tpl2, chainTpl, thashOut, prfOut);
      }
    };
  };
  var SHAKE_SIMPLE = /* @__PURE__ */ (() => Object.freeze({ isCompressed: false, getContext: genShake2() }))();
  var slh_dsa_shake_128s = /* @__PURE__ */ (() => gen(PARAMS3["128s"], SHAKE_SIMPLE))();

  // packages/pqc-overlay/src/keyring.ts
  function createKeyring(kemName = "ML-KEM-768") {
    const dsa = ml_dsa65.keygen();
    const slh = slh_dsa_shake_128s.keygen();
    const kem2 = kemKeygen(kemName);
    return {
      mlDsaPublic: dsa.publicKey,
      mlDsaSecret: dsa.secretKey,
      slhPublic: slh.publicKey,
      slhSecret: slh.secretKey,
      kem: kem2,
      fingerprint: hex(sha3(dsa.publicKey)).slice(0, 32)
    };
  }
  function bindingDigest(pkTls, sid) {
    return sha3(concat(pkTls, sid));
  }
  function signBinding(keyring2, pkTls, sid) {
    return ml_dsa65.sign(bindingDigest(pkTls, sid), keyring2.mlDsaSecret);
  }
  function verifyBinding(publicKey, pkTls, sid, signature) {
    if (signature.length !== 3309) return false;
    return ml_dsa65.verify(signature, bindingDigest(pkTls, sid), publicKey);
  }
  function signBackup(keyring2, pkTls, sid) {
    return slh_dsa_shake_128s.sign(bindingDigest(pkTls, sid), keyring2.slhSecret);
  }
  function verifyBackup(publicKey, pkTls, sid, signature) {
    return slh_dsa_shake_128s.verify(signature, bindingDigest(pkTls, sid), publicKey);
  }
  function keyringStatus(keyring2) {
    return {
      fingerprint: keyring2.fingerprint,
      mlDsa: "ML-DSA-65",
      mlDsaPublicBytes: keyring2.mlDsaPublic.length,
      slhDsa: "SLH-DSA-SHAKE-128s",
      slhPublicBytes: keyring2.slhPublic.length,
      kem: keyring2.kem.name,
      kemPublicBytes: keyring2.kem.publicKey.length,
      certificateFingerprint: fingerprint(keyring2.mlDsaPublic)
    };
  }
  function zeroizeKeyring(keyring2) {
    zeroize(keyring2.mlDsaSecret, keyring2.slhSecret, keyring2.kem.secretKey);
  }

  // packages/pqc-overlay/src/sync.ts
  var SyncMachine = class {
    state = "INIT";
    nTx = 0;
    nRx = 0;
    window;
    tMaxMs;
    dropStartedAt = null;
    diskWritesHeld = false;
    failReason = null;
    constructor(window = 64, tMaxMs = 15e3) {
      this.window = window;
      this.tMaxMs = tMaxMs;
    }
    snapshot() {
      return {
        state: this.state,
        nTx: this.nTx,
        nRx: this.nRx,
        window: this.window,
        dropStartedAt: this.dropStartedAt,
        diskWritesHeld: this.diskWritesHeld
      };
    }
    handshakeOk() {
      this.assertOpen();
      if (this.state !== "INIT") throw new Error("handshake is only valid from INIT");
      this.nTx = 0;
      this.nRx = 0;
      this.state = "ACTIVE";
    }
    nextTx() {
      this.assertOpen();
      if (this.state !== "ACTIVE") throw new Error("cannot send outside ACTIVE");
      this.nTx += 1;
      return this.nTx;
    }
    /** Accept(n_i) iff n_i > n_rx and n_i <= n_rx + W and the AEAD tag verified. */
    accept(n, tagValid, now = Date.now()) {
      if (this.state === "FAIL_CLOSED") return "fail";
      if (!tagValid) {
        this.failClosed("invalid MAC");
        return "fail";
      }
      if (n <= this.nRx) {
        this.failClosed("replay");
        return "fail";
      }
      if (this.state === "DROP_DETECTED") this.tick(now);
      if (this.snapshot().state === "FAIL_CLOSED") return "fail";
      if (n > this.nRx + this.window) {
        this.detectDrop(now);
        return "drop";
      }
      if (this.state === "INIT") {
        this.failClosed("envelope before handshake");
        return "fail";
      }
      this.nRx = n;
      this.state = "ACTIVE";
      this.dropStartedAt = null;
      this.diskWritesHeld = false;
      return "accepted";
    }
    detectDrop(now = Date.now()) {
      this.assertOpen();
      this.state = "DROP_DETECTED";
      this.diskWritesHeld = true;
      if (this.dropStartedAt == null) this.dropStartedAt = now;
    }
    linkRestored(now = Date.now()) {
      this.assertOpen();
      this.tick(now);
      if (this.state === "FAIL_CLOSED") return;
      if (this.state !== "DROP_DETECTED") throw new Error("link restore is only valid from DROP_DETECTED");
      this.state = "RESYNC";
    }
    resync(nLast, macValid, now = Date.now()) {
      this.assertOpen();
      this.tick(now);
      if (this.state === "FAIL_CLOSED") return false;
      if (this.state !== "RESYNC" && this.state !== "DROP_DETECTED") {
        this.failClosed("resync outside recovery");
        return false;
      }
      if (!macValid || nLast < this.nRx) {
        this.failClosed(!macValid ? "invalid MAC" : "replay");
        return false;
      }
      this.nRx = nLast;
      this.nTx = Math.max(this.nTx, nLast);
      this.state = "ACTIVE";
      this.dropStartedAt = null;
      this.diskWritesHeld = false;
      return true;
    }
    certMismatch() {
      this.failClosed("certificate mismatch");
    }
    tick(now = Date.now()) {
      if (this.state === "FAIL_CLOSED") return;
      if ((this.state === "DROP_DETECTED" || this.state === "RESYNC") && this.dropStartedAt != null && now - this.dropStartedAt >= this.tMaxMs) {
        this.failClosed("timeout");
      }
    }
    failClosed(reason) {
      this.state = "FAIL_CLOSED";
      this.failReason = reason;
      this.diskWritesHeld = true;
    }
    assertOpen() {
      if (this.state === "FAIL_CLOSED") throw new Error("session is fail-closed");
    }
  };

  // packages/pqc-overlay/src/vault.ts
  var CookieVault = class {
    constructor(kCookie, pkTls, sid, alg = "AES-256-GCM") {
      this.alg = alg;
      this.kCookie = kCookie.slice();
      this.pkTls = pkTls.slice();
      this.sid = sid.slice();
    }
    alg;
    records = /* @__PURE__ */ new Map();
    kCookie;
    pkTls;
    sid;
    next = 0;
    sealedCount = 0;
    lastFailure = null;
    get size() {
      return this.records.size;
    }
    get closed() {
      return this.kCookie == null;
    }
    seal(origin, name, cookie) {
      if (!this.kCookie || !this.pkTls || !this.sid) throw new Error("cookie vault is zeroized");
      this.next += 1;
      const n = this.next;
      const nonce = cookieNonce(this.kCookie, n);
      const aad = cookieAad(this.pkTls, this.sid, n);
      const sealed = aeadSeal(this.alg, this.kCookie, nonce, new TextEncoder().encode(cookie), aad);
      const record = {
        origin,
        name,
        n,
        sealed,
        pkTlsHash: Buffer.from(sha3(this.pkTls)).toString("hex")
      };
      this.records.set(origin + "\n" + name, record);
      this.sealedCount += 1;
      return record;
    }
    /**
     * Recall succeeds only when pk'_TLS and sid' match the binding.
     * A certificate or session mismatch returns null so the caller can fail closed.
     */
    open(origin, name, pkTls, sid) {
      if (!this.kCookie || !this.pkTls || !this.sid) return null;
      const record = this.records.get(origin + "\n" + name);
      if (!record) return null;
      if (!equal(pkTls, this.pkTls) || !equal(sid, this.sid)) {
        this.lastFailure = "certificate or session mismatch";
        return null;
      }
      const nonce = cookieNonce(this.kCookie, record.n);
      const aad = cookieAad(pkTls, sid, record.n);
      const plain = aeadOpen(this.alg, this.kCookie, nonce, record.sealed, aad);
      if (!plain) {
        this.lastFailure = "cookie authentication failed";
        return null;
      }
      return new TextDecoder().decode(plain);
    }
    zeroize() {
      zeroize(this.kCookie, this.pkTls, this.sid);
      this.kCookie = null;
      this.pkTls = null;
      this.sid = null;
      this.records.clear();
    }
  };

  // packages/pqc-overlay/src/session.ts
  var OverlaySession = class {
    keyring;
    sync;
    alg;
    binding = null;
    vault = null;
    secrets = null;
    sigmaBr = null;
    slhSignature = null;
    ssPqc = null;
    kemCiphertext = null;
    constructor(options) {
      this.keyring = options?.keyring ?? createKeyring();
      this.alg = options?.alg ?? "AES-256-GCM";
      this.sync = new SyncMachine(options?.window ?? 64, options?.tMaxMs ?? 15e3);
    }
    get state() {
      return this.sync.state;
    }
    /**
     * Bind the dynamic keyring to any origin leaf certificate.
     * PQC relays supply the peer ML-KEM public key. Standard and legacy TLS sites
     * use browser-side ephemeral encapsulation against this session keyring.
     */
    bind(input) {
      if (this.sync.state === "FAIL_CLOSED") throw new Error("session is fail-closed");
      const sid = input.sid ?? random(32);
      const kemName = input.peerKem ?? this.keyring.kem.name;
      const mode = input.peerKemPublic ? "pqc-relay" : "standard-tls";
      const target = input.peerKemPublic ?? this.keyring.kem.publicKey;
      const encapsulated = kemEncapsulate(kemName, target);
      const ssPqc = input.peerKemPublic ? encapsulated.sharedSecret : kemDecapsulate(this.keyring.kem.name, this.keyring.kem.secretKey, encapsulated.ciphertext);
      if (!input.peerKemPublic && !equal(ssPqc, encapsulated.sharedSecret)) {
        throw new Error("local ML-KEM decapsulation mismatch");
      }
      const sigma = signBinding(this.keyring, input.pkTls, sid);
      if (!verifyBinding(this.keyring.mlDsaPublic, input.pkTls, sid, sigma)) {
        throw new Error("ML-DSA-65 binding signature failed to verify");
      }
      const slh = signBackup(this.keyring, input.pkTls, sid);
      if (!verifyBackup(this.keyring.slhPublic, input.pkTls, sid, slh)) {
        throw new Error("SLH-DSA backup signature failed to verify");
      }
      const secrets = deriveHybridKeys({
        sid,
        ssPqc,
        ssTls: input.ssTls,
        pkTls: input.pkTls,
        sigmaBr: sigma
      });
      this.binding = {
        host: input.host,
        tlsVersion: input.tlsVersion,
        pkTls: input.pkTls,
        pkTlsFingerprint: fingerprint(input.pkTls),
        sid,
        mode,
        kem: kemName
      };
      this.secrets = secrets;
      this.sigmaBr = sigma;
      this.slhSignature = slh;
      this.ssPqc = ssPqc;
      this.kemCiphertext = encapsulated.ciphertext;
      this.vault = new CookieVault(secrets.kCookie, input.pkTls, sid, this.alg);
      this.sync.handshakeOk();
      return this.binding;
    }
    /** Re-check the live leaf certificate. A changed pk_TLS fails closed and zeroizes keys. */
    observeCertificate(pkTls) {
      if (!this.binding || this.sync.state === "FAIL_CLOSED") return false;
      if (equal(pkTls, this.binding.pkTls)) return true;
      this.failClosed("certificate mismatch");
      return false;
    }
    sealCookie(origin, name, value) {
      if (!this.vault || this.sync.state === "FAIL_CLOSED" || this.sync.diskWritesHeld) {
        throw new Error("cookie vault refused a write");
      }
      return this.vault.seal(origin, name, value);
    }
    openCookie(origin, name, pkTls, sid) {
      if (!this.vault || !this.binding) return null;
      const opened = this.vault.open(origin, name, pkTls, sid);
      if (opened == null && (this.vault.lastFailure === "certificate or session mismatch" || !equal(pkTls, this.binding.pkTls))) {
        this.failClosed("certificate mismatch");
      }
      return opened;
    }
    sealEnvelope(message, cookieCipher = new Uint8Array()) {
      if (!this.secrets || !this.binding) throw new Error("session is not bound");
      const n = this.sync.nextTx();
      const nonce = envelopeNonce(this.secrets.kSess, n);
      const aad = concat(uint64be(n), cookieAad(this.binding.pkTls, this.binding.sid, n));
      const sealed = aeadSeal(this.alg, this.secrets.kSess, nonce, concat(message, cookieCipher), aad);
      return { n, ciphertext: sealed.ciphertext, tag: sealed.tag };
    }
    openEnvelope(envelope) {
      if (!this.secrets || !this.binding || this.sync.state === "FAIL_CLOSED") return null;
      const nonce = envelopeNonce(this.secrets.kSess, envelope.n);
      const aad = concat(uint64be(envelope.n), cookieAad(this.binding.pkTls, this.binding.sid, envelope.n));
      const plain = aeadOpen(this.alg, this.secrets.kSess, nonce, envelope, aad);
      const verdict = this.sync.accept(envelope.n, plain != null);
      if (verdict !== "accepted" || !plain) {
        if (this.sync.snapshot().state === "FAIL_CLOSED") this.zeroizeSessionKeys();
        return null;
      }
      return plain;
    }
    resyncToken(nLast) {
      if (!this.secrets || !this.binding) throw new Error("session is not bound");
      return syncMac(this.secrets.kSync, this.binding.sid, nLast, this.binding.pkTls);
    }
    applyResync(nLast, mac, now = Date.now()) {
      if (!this.secrets || !this.binding) return false;
      const expected = this.resyncToken(nLast);
      const ok = equal(expected, mac);
      const accepted = this.sync.resync(nLast, ok, now);
      if (!accepted) this.zeroizeSessionKeys();
      return accepted;
    }
    failClosed(reason) {
      this.sync.failClosed(reason);
      this.zeroizeSessionKeys();
    }
    zeroizeSessionKeys() {
      if (this.secrets) zeroize(this.secrets.prk, this.secrets.kSess, this.secrets.kCookie, this.secrets.kSync);
      zeroize(this.ssPqc);
      this.vault?.zeroize();
      this.vault = null;
      this.secrets = null;
      this.ssPqc = null;
    }
    destroy() {
      this.zeroizeSessionKeys();
      zeroizeKeyring(this.keyring);
    }
    status() {
      return {
        state: this.sync.state,
        failReason: this.sync.failReason,
        nTx: this.sync.nTx,
        nRx: this.sync.nRx,
        window: this.sync.window,
        diskWritesHeld: this.sync.diskWritesHeld,
        host: this.binding?.host ?? null,
        tlsVersion: this.binding?.tlsVersion ?? null,
        pkTlsFingerprint: this.binding?.pkTlsFingerprint ?? null,
        mode: this.binding?.mode ?? null,
        kem: this.binding?.kem ?? this.keyring.kem.name,
        mlDsa: "ML-DSA-65",
        slhDsa: "SLH-DSA-SHAKE-128s",
        keyringFingerprint: this.keyring.fingerprint,
        mlDsaSignatureBytes: this.sigmaBr?.length ?? 0,
        slhSignatureBytes: this.slhSignature?.length ?? 0,
        vaultSealed: this.vault?.sealedCount ?? 0,
        vaultOpen: this.vault != null && !this.vault.closed,
        keysZeroized: this.secrets == null && this.sync.state === "FAIL_CLOSED",
        pkTlsHash: this.binding ? Buffer.from(sha3(this.binding.pkTls)).toString("hex") : null
      };
    }
  };

  // packages/pqc-overlay/src/bridge.ts
  var keyring = createKeyring();
  var sessions = /* @__PURE__ */ new Map();
  var ElysiumPqcBridge = {
    status() {
      return {
        keyring: keyringStatus(keyring),
        origins: [...sessions.values()].map((session) => session.status())
      };
    },
    bind(input) {
      const session = new OverlaySession({ keyring });
      session.bind({
        host: input.host,
        tlsVersion: input.tlsVersion,
        pkTls: fromHex(input.pkTlsHex),
        ssTls: fromHex(input.ssTlsHex),
        sid: input.sidHex ? fromHex(input.sidHex) : void 0
      });
      sessions.set(input.host, session);
      return session.status();
    },
    observe(host, pkTlsHex) {
      const session = sessions.get(host);
      if (!session) return { ok: false, state: "INIT" };
      const ok = session.observeCertificate(fromHex(pkTlsHex));
      return { ok, state: session.state, zeroized: session.secrets == null };
    },
    sealCookie(host, name, value) {
      const session = sessions.get(host);
      if (!session) throw new Error("origin is not bound");
      const sealed = session.sealCookie("https://" + host, name, value);
      return { n: sealed.n, ciphertext: hex(sealed.sealed.ciphertext), tag: hex(sealed.sealed.tag) };
    },
    openCookie(host, name, pkTlsHex, sidHex) {
      const session = sessions.get(host);
      if (!session) return null;
      return session.openCookie("https://" + host, name, fromHex(pkTlsHex), fromHex(sidHex));
    }
  };
  globalThis.ElysiumPqcBridge = ElysiumPqcBridge;
})();
/*! Bundled license information:

@noble/ciphers/utils.js:
  (*! noble-ciphers - MIT License (c) 2023 Paul Miller (paulmillr.com) *)

@noble/post-quantum/_hashes.js:
@noble/post-quantum/utils.js:
@noble/post-quantum/ml-kem.js:
@noble/post-quantum/ml-dsa.js:
@noble/post-quantum/slh-dsa.js:
  (*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) *)
*/
