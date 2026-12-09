-- Crypto for LuaJIT over FFI: random bytes, hashes, HMAC, constant-time compare and Ed25519.
-- Hashes and HMAC use CommonCrypto on macOS (libSystem) and libcrypto (OpenSSL) elsewhere.
-- Ed25519 uses libsodium if it loads, else OpenSSL 3 libcrypto, else a pure LuaJIT implementation.
--   local crypto = require("crypto")
--   crypto.random(32)                          -> 32 random bytes
--   crypto.sha512("abc"), crypto.sha384(s), crypto.sha256(s), crypto.sha1(s), crypto.md5(s)   -> raw bytes
--   crypto.hex(raw) / crypto.unhex("a9f0")     -> hex string / raw bytes (nil, err on bad hex)
--   crypto.hmac("sha256", key, msg)            -> raw MAC ("sha1" | "sha256" | "sha384" | "sha512")
--   crypto.hmac_hex("sha256", key, msg)        -> hex MAC
--   crypto.equal(a, b)                         -> constant-time string compare
--   local seed, pub = crypto.ed25519_keypair()  -- or ed25519_keypair(seed32)
--   local sig = crypto.ed25519_sign(seed, msg)  -- seed32, or 64-byte seed||pub (libsodium / old Sparkle keys)
--   crypto.ed25519_verify(pub, msg, sig)        -> true | false
--   crypto.ed25519_public(seed)                 -> 32-byte public key
--   crypto.ed25519_pkcs8(seed) / crypto.ed25519_seed_from_pkcs8(der)   -- 48-byte PKCS#8 DER private key
--   crypto.ed25519_spki(pub) / crypto.ed25519_pub_from_spki(der)       -- 44-byte SubjectPublicKeyInfo DER
--   crypto.ed25519_backend                      -> "sodium" | "openssl" | "lua"
--   crypto.ed25519_use("lua")                   -- force a backend (nil or "auto" picks the best again)
local ffi = require("ffi")
local bit = require("bit")
local band, bor, bxor, rshift, lshift = bit.band, bit.bor, bit.bxor, bit.rshift, bit.lshift
local floor, byte, char, concat = math.floor, string.byte, string.char, table.concat

local M = {}

-- Declare C functions one at a time, so a prototype another module already declared is not an error.
local function decl(block)
  for d in block:gmatch("[^;]+;") do
    if d:find("%S") then pcall(ffi.cdef, d) end
  end
end

local function tryload(names)
  for _, n in ipairs(names) do
    local ok, lib = pcall(ffi.load, n)
    if ok then return lib, n end
  end
end

local u8p = ffi.typeof("const uint8_t *")
local u8a = ffi.typeof("uint8_t[?]")

---------------------------------------------------------------------------------------------------------------
-- Random bytes, hashes, HMAC

local IS_MAC = ffi.os == "OSX"
local random_into, hashfn, hmacfn

if IS_MAC then
  decl [[
  unsigned char *CC_MD5(const void *data, uint32_t len, unsigned char *md);
  unsigned char *CC_SHA1(const void *data, uint32_t len, unsigned char *md);
  unsigned char *CC_SHA256(const void *data, uint32_t len, unsigned char *md);
  unsigned char *CC_SHA384(const void *data, uint32_t len, unsigned char *md);
  unsigned char *CC_SHA512(const void *data, uint32_t len, unsigned char *md);
  void CCHmac(uint32_t algorithm, const void *key, size_t keyLength, const void *data, size_t dataLength, void *macOut);
  void arc4random_buf(void *buf, size_t nbytes);
  ]]
  local C = ffi.C
  random_into = function(buf, n) C.arc4random_buf(buf, n) end
  local fns = { md5 = C.CC_MD5, sha1 = C.CC_SHA1, sha256 = C.CC_SHA256, sha384 = C.CC_SHA384, sha512 = C.CC_SHA512 }
  hashfn = function(alg, s, md)
    if #s >= 2 ^ 32 then error("crypto: input over 4 GiB", 3) end
    fns[alg](s, #s, md)
  end
  local algs = { sha1 = 0, md5 = 1, sha256 = 2, sha384 = 3, sha512 = 4 }
  hmacfn = function(alg, key, msg, md) C.CCHmac(algs[alg], key, #key, msg, #msg, md) end
else
  decl [[
  typedef struct evp_md_st EVP_MD;
  unsigned char *MD5(const unsigned char *d, size_t n, unsigned char *md);
  unsigned char *SHA1(const unsigned char *d, size_t n, unsigned char *md);
  unsigned char *SHA256(const unsigned char *d, size_t n, unsigned char *md);
  unsigned char *SHA384(const unsigned char *d, size_t n, unsigned char *md);
  unsigned char *SHA512(const unsigned char *d, size_t n, unsigned char *md);
  const EVP_MD *EVP_md5(void);
  const EVP_MD *EVP_sha1(void);
  const EVP_MD *EVP_sha256(void);
  const EVP_MD *EVP_sha384(void);
  const EVP_MD *EVP_sha512(void);
  unsigned char *HMAC(const EVP_MD *evp_md, const void *key, int key_len, const unsigned char *d, size_t n, unsigned char *md, unsigned int *md_len);
  intptr_t getrandom(void *buf, size_t buflen, unsigned int flags);
  ]]
  local lib = tryload({ "crypto", "libcrypto.so.3", "libcrypto.so.1.1" })
  if not lib then error("crypto: libcrypto (OpenSSL) not found") end
  M._libcrypto = lib
  local fns = { md5 = lib.MD5, sha1 = lib.SHA1, sha256 = lib.SHA256, sha384 = lib.SHA384, sha512 = lib.SHA512 }
  hashfn = function(alg, s, md) fns[alg](s, #s, md) end
  local mds = { md5 = lib.EVP_md5, sha1 = lib.EVP_sha1, sha256 = lib.EVP_sha256, sha384 = lib.EVP_sha384,
    sha512 = lib.EVP_sha512 }
  local mdlen = ffi.new("unsigned int[1]")
  hmacfn = function(alg, key, msg, md) lib.HMAC(mds[alg](), key, #key, msg, #msg, md, mdlen) end
  local has_getrandom = pcall(function() return ffi.C.getrandom end)
  random_into = function(buf, n)
    local off = 0
    if has_getrandom then
      while off < n do
        local got = tonumber(ffi.C.getrandom(buf + off, n - off, 0))
        if got <= 0 then break end
        off = off + got
      end
    end
    if off < n then
      local f = assert(io.open("/dev/urandom", "rb"))
      local s = f:read(n - off)
      f:close()
      assert(s and #s == n - off, "crypto: short read from /dev/urandom")
      ffi.copy(buf + off, s, n - off)
    end
  end
end

function M.random(n)
  n = n or 32
  if n <= 0 then return "" end
  local buf = u8a(n)
  random_into(buf, n)
  return ffi.string(buf, n)
end

local DLEN = { md5 = 16, sha1 = 20, sha256 = 32, sha384 = 48, sha512 = 64 }
local mdbuf = u8a(64)
local function digest(alg, s)
  hashfn(alg, s, mdbuf)
  return ffi.string(mdbuf, DLEN[alg])
end
function M.md5(s) return digest("md5", s) end
function M.sha1(s) return digest("sha1", s) end
function M.sha256(s) return digest("sha256", s) end
function M.sha384(s) return digest("sha384", s) end
function M.sha512(s) return digest("sha512", s) end

local macbuf = u8a(64)
function M.hmac(alg, key, msg)
  if not DLEN[alg] or alg == "md5" then error("crypto.hmac: unknown algorithm " .. tostring(alg), 2) end
  hmacfn(alg, key, msg, macbuf)
  return ffi.string(macbuf, DLEN[alg])
end

local HEX, UNHEX = {}, {}
for i = 0, 255 do
  local c, h = char(i), string.format("%02x", i)
  HEX[c] = h
  UNHEX[h], UNHEX[h:upper()] = c, c
  UNHEX[h:sub(1, 1):upper() .. h:sub(2)], UNHEX[h:sub(1, 1) .. h:sub(2):upper()] = c, c
end
function M.hex(s) return (s:gsub(".", HEX)) end
function M.unhex(h)
  if #h % 2 == 1 or h:find("[^%x]") then return nil, "invalid hex" end
  return (h:gsub("..", UNHEX))
end
function M.hmac_hex(alg, key, msg) return M.hex(M.hmac(alg, key, msg)) end

-- Constant time for equal-length strings; the length itself is not secret.
function M.equal(a, b)
  if type(a) ~= "string" or type(b) ~= "string" or #a ~= #b then return false end
  local pa, pb, d = ffi.cast(u8p, a), ffi.cast(u8p, b), 0
  for i = 0, #a - 1 do d = bor(d, bxor(pa[i], pb[i])) end
  return d == 0
end

---------------------------------------------------------------------------------------------------------------
-- Ed25519, pure LuaJIT. Field GF(2^255-19) as 16 limbs of 16 bits held in doubles (TweetNaCl layout).
-- Bounds: field inputs to mul/sq stay under 2^18 per limb, so each product is under 2^36, a column of 16 under
-- 2^40 and after the 38x fold under 2^46: exact in a double (2^53). mul/sq are generated straight-line code.

local fe_t = ffi.typeof("double[16]")
local function fe() return fe_t() end
local load_src = loadstring or load
local INV16 = "1.52587890625e-05" -- 2^-16, exact

local function gen_carry(L)
  for i = 0, 14 do
    L[#L + 1] = ("c=floor(o%d*%s) o%d=o%d-c*65536 o%d=o%d+c"):format(i, INV16, i, i, i + 1, i + 1)
  end
  L[#L + 1] = ("c=floor(o15*%s) o15=o15-c*65536 o0=o0+38*c"):format(INV16)
end

local function gen_mulsq(square)
  local L = { "local floor=math.floor return function(o,a" .. (square and "" or ",b") .. ") local c" }
  for i = 0, 15 do
    if square then
      L[#L + 1] = ("local a%d=a[%d] local d%d=a%d+a%d"):format(i, i, i, i, i)
    else
      L[#L + 1] = ("local a%d,b%d=a[%d],b[%d]"):format(i, i, i, i)
    end
  end
  local function terms(k)
    local t = {}
    for i = 0, 15 do
      local j = k - i
      if j >= 0 and j <= 15 then
        if not square then
          t[#t + 1] = ("a%d*b%d"):format(i, j)
        elseif i < j then
          t[#t + 1] = ("a%d*d%d"):format(i, j)
        elseif i == j then
          t[#t + 1] = ("a%d*a%d"):format(i, i)
        end
      end
    end
    return t
  end
  for k = 0, 15 do
    local e = concat(terms(k), "+")
    local hi = terms(k + 16)
    if #hi > 0 then e = e .. "+38*(" .. concat(hi, "+") .. ")" end
    L[#L + 1] = ("local o%d=%s"):format(k, e)
  end
  gen_carry(L)
  gen_carry(L)
  for k = 0, 15 do L[#L + 1] = ("o[%d]=o%d"):format(k, k) end
  L[#L + 1] = "end"
  return assert(load_src(concat(L, "\n"), "=crypto.fe"))()
end

local function gen_elementwise(op)
  local L = { "return function(o,a,b)" }
  for i = 0, 15 do L[#L + 1] = ("o[%d]=a[%d]%sb[%d]"):format(i, i, op, i) end
  L[#L + 1] = "end"
  return assert(load_src(concat(L, "\n"), "=crypto.fe"))()
end

local mul, sq = gen_mulsq(false), gen_mulsq(true)
local add, sub = gen_elementwise("+"), gen_elementwise("-")
local function fcopy(o, a) ffi.copy(o, a, 128) end
local function fset(o, v)
  ffi.fill(o, 128)
  o[0] = v
end

local function fe_hex(h) -- big-endian hex constant
  local o = fe()
  for i = 0, 15 do
    local p = 64 - 4 * i
    o[i] = tonumber(h:sub(p - 3, p), 16)
  end
  return o
end
local D = fe_hex("52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3")
local SQRTM1 = fe_hex("2b8324804fc1df0b2b4d00993dfbd7a72f431806ad2fe478c4ee1b274a0ea0b0")
local BX = fe_hex("216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a")
local BY = fe_hex("6666666666666666666666666666666666666666666666666666666666666658")
local D2 = fe()
add(D2, D, D)
local ZERO, ONE = fe(), fe()
ONE[0] = 1

local function car(o)
  for i = 0, 15 do
    local c = floor(o[i] * 1.52587890625e-05)
    o[i] = o[i] - c * 65536
    if i < 15 then o[i + 1] = o[i + 1] + c else o[0] = o[0] + 38 * c end
  end
end

local pk_t, pk_m = fe(), fe()
local function pack(out, n) -- canonical 32 little-endian bytes
  local t, m = pk_t, pk_m
  fcopy(t, n)
  car(t); car(t); car(t)
  for _ = 1, 2 do
    m[0] = t[0] - 0xffed
    for i = 1, 14 do
      m[i] = t[i] - 0xffff - band(rshift(m[i - 1], 16), 1)
      m[i - 1] = band(m[i - 1], 0xffff)
    end
    m[15] = t[15] - 0x7fff - band(rshift(m[14], 16), 1)
    local s = 1 - band(rshift(m[15], 16), 1)
    m[14] = band(m[14], 0xffff)
    for i = 0, 15 do t[i] = t[i] + s * (m[i] - t[i]) end
  end
  for i = 0, 15 do
    out[2 * i] = band(t[i], 0xff)
    out[2 * i + 1] = rshift(t[i], 8)
  end
end

local function unpack(o, p)
  for i = 0, 15 do o[i] = p[2 * i] + p[2 * i + 1] * 256 end
  o[15] = band(o[15], 0x7fff)
end

decl "int memcmp(const void *a, const void *b, size_t n);"
local pb1, pb2 = u8a(32), u8a(32)
local function iszero(a)
  pack(pb1, a)
  local d = 0
  for i = 0, 31 do d = bor(d, pb1[i]) end
  return d == 0
end
local function feq(a, b)
  pack(pb1, a); pack(pb2, b)
  return ffi.C.memcmp(pb1, pb2, 32) == 0
end
local function parity(a)
  pack(pb1, a)
  return band(pb1[0], 1)
end

local function sqn(o, a, n)
  sq(o, a)
  for _ = 2, n do sq(o, o) end
end

local i0, i1, i2, i3 = fe(), fe(), fe(), fe()
local function inv(o, z) -- z^(p-2)
  sq(i0, z); sqn(i1, i0, 2); mul(i1, z, i1); mul(i0, i0, i1); sq(i2, i0); mul(i1, i1, i2)
  sqn(i2, i1, 5); mul(i1, i2, i1)
  sqn(i2, i1, 10); mul(i2, i2, i1)
  sqn(i3, i2, 20); mul(i2, i3, i2)
  sqn(i2, i2, 10); mul(i1, i2, i1)
  sqn(i2, i1, 50); mul(i2, i2, i1)
  sqn(i3, i2, 100); mul(i2, i3, i2)
  sqn(i2, i2, 50); mul(i1, i2, i1)
  sqn(i1, i1, 5); mul(o, i1, i0)
end

local function pow2523(o, z) -- z^((p-5)/8)
  sq(i0, z); sqn(i1, i0, 2); mul(i1, z, i1); mul(i0, i0, i1); sq(i0, i0); mul(i0, i1, i0)
  sqn(i1, i0, 5); mul(i0, i1, i0)
  sqn(i1, i0, 10); mul(i1, i1, i0)
  sqn(i2, i1, 20); mul(i1, i2, i1)
  sqn(i1, i1, 10); mul(i0, i1, i0)
  sqn(i1, i0, 50); mul(i1, i1, i0)
  sqn(i2, i1, 100); mul(i1, i2, i1)
  sqn(i1, i1, 50); mul(i0, i1, i0)
  sqn(i0, i0, 2); mul(o, i0, z)
end

-- Points: extended {X, Y, Z, T}; "completed" r = {X, Y, Z, T} before the final 4 muls; cached {Y+X, Y-X, Z, 2dT};
-- precomputed affine (base table) {y+x, y-x, 2dxy}.
local function ge() return { fe(), fe(), fe(), fe() } end
local function ge_identity(p) fset(p[1], 0); fset(p[2], 1); fset(p[3], 1); fset(p[4], 0) end
local function ge_copy(o, p) for k = 1, 4 do fcopy(o[k], p[k]) end end

local tA, tB, tC, tD, t0, t1 = fe(), fe(), fe(), fe(), fe(), fe()

local function to_p3(p, r) mul(p[1], r[1], r[4]); mul(p[2], r[2], r[3]); mul(p[3], r[3], r[4]); mul(p[4], r[1], r[2]) end
local function to_p2(p, r) mul(p[1], r[1], r[4]); mul(p[2], r[2], r[3]); mul(p[3], r[3], r[4]) end

local function dbl(r, p)
  sq(tA, p[1]); sq(tB, p[2]); sq(tC, p[3]); add(tC, tC, tC); add(t0, p[1], p[2]); sq(t0, t0)
  add(r[2], tB, tA); sub(r[3], tB, tA); sub(r[1], t0, r[2]); sub(r[4], tC, r[3])
end

local function add_cached(r, p, q)
  add(t0, p[2], p[1]); sub(t1, p[2], p[1])
  mul(tA, t0, q[1]); mul(tB, t1, q[2]); mul(tC, q[4], p[4]); mul(tD, p[3], q[3]); add(tD, tD, tD)
  sub(r[1], tA, tB); add(r[2], tA, tB); add(r[3], tD, tC); sub(r[4], tD, tC)
end

local function to_cached(q, p) add(q[1], p[2], p[1]); sub(q[2], p[2], p[1]); fcopy(q[3], p[3]); mul(q[4], p[4], D2) end

local sel = { fe(), fe(), fe() }
local function madd(r, p) -- p + sel
  add(t0, p[2], p[1]); sub(t1, p[2], p[1])
  mul(tA, t0, sel[1]); mul(tB, t1, sel[2]); mul(tC, sel[3], p[4]); add(tD, p[3], p[3])
  sub(r[1], tA, tB); add(r[2], tA, tB); add(r[3], tD, tC); sub(r[4], tD, tC)
end

local rc = ge()
local BT -- base table: 64 positions x multiples 1..8 of 16^i*B, 48 doubles each

local function build_base_table()
  local tab = ffi.new("double[?]", 64 * 8 * 48)
  local P, cur, Pc = ge(), ge(), ge()
  fcopy(P[1], BX); fcopy(P[2], BY); fset(P[3], 1); mul(P[4], BX, BY)
  local pts = {}
  for i = 0, 63 do
    to_cached(Pc, P)
    ge_copy(cur, P)
    for j = 1, 8 do
      local q = ge()
      ge_copy(q, cur)
      pts[i * 8 + j] = q
      if j < 8 then add_cached(rc, cur, Pc); to_p3(cur, rc) end
    end
    for _ = 1, 4 do dbl(rc, P); to_p3(P, rc) end
  end
  local n, acc = #pts, {}
  acc[1] = fe(); fcopy(acc[1], pts[1][3])
  for k = 2, n do acc[k] = fe(); mul(acc[k], acc[k - 1], pts[k][3]) end
  local iv, zi, x, y, tmp = fe(), fe(), fe(), fe(), fe()
  inv(iv, acc[n])
  for k = n, 1, -1 do
    if k > 1 then mul(zi, iv, acc[k - 1]); mul(iv, iv, pts[k][3]) else fcopy(zi, iv) end
    mul(x, pts[k][1], zi); mul(y, pts[k][2], zi)
    local off = (k - 1) * 48
    add(tmp, y, x); ffi.copy(tab + off, tmp, 128)
    sub(tmp, y, x); ffi.copy(tab + off + 16, tmp, 128)
    mul(tmp, x, y); mul(tmp, tmp, D2); ffi.copy(tab + off + 32, tmp, 128)
  end
  BT = tab
end

-- Constant-time pick of b*16^pos*B (b in -8..8) into sel: reads all 8 entries, no secret-dependent branch.
local function select_base(pos, b)
  local neg = rshift(b, 31)
  local babs = b - 2 * neg * b
  local e1, e2 = rshift(bxor(babs, 1) - 1, 31), rshift(bxor(babs, 2) - 1, 31)
  local e3, e4 = rshift(bxor(babs, 3) - 1, 31), rshift(bxor(babs, 4) - 1, 31)
  local e5, e6 = rshift(bxor(babs, 5) - 1, 31), rshift(bxor(babs, 6) - 1, 31)
  local e7, e8 = rshift(bxor(babs, 7) - 1, 31), rshift(bxor(babs, 8) - 1, 31)
  local z = rshift(babs - 1, 31)
  local s1, s2, s3, T = sel[1], sel[2], sel[3], BT
  local base = pos * 384
  for k = 0, 47 do
    local o = base + k
    local v = e1 * T[o] + e2 * T[o + 48] + e3 * T[o + 96] + e4 * T[o + 144]
      + e5 * T[o + 192] + e6 * T[o + 240] + e7 * T[o + 288] + e8 * T[o + 336]
    if k < 16 then s1[k] = v elseif k < 32 then s2[k - 16] = v else s3[k - 32] = v end
  end
  s1[0] = s1[0] + z
  s2[0] = s2[0] + z
  for k = 0, 15 do
    local p, m = s1[k], s2[k]
    s1[k] = p + neg * (m - p)
    s2[k] = m + neg * (p - m)
    s3[k] = s3[k] - 2 * neg * s3[k]
  end
end

local dig = ffi.new("int32_t[64]")
local function radix16(s) -- signed digits in -8..8; s < 2^255
  for i = 0, 31 do
    dig[2 * i] = band(s[i], 15)
    dig[2 * i + 1] = rshift(s[i], 4)
  end
  local carry = 0
  for i = 0, 62 do
    local v = dig[i] + carry
    carry = rshift(v + 8, 4)
    dig[i] = v - lshift(carry, 4)
  end
  dig[63] = dig[63] + carry
end

local function scalarmult_base(P, s)
  if not BT then build_base_table() end
  radix16(s)
  ge_identity(P)
  for i = 0, 63 do
    select_base(i, dig[i])
    madd(rc, P)
    to_p3(P, rc)
  end
end

local ezi, ex, ey = fe(), fe(), fe()
local function encode(out, P)
  inv(ezi, P[3]); mul(ex, P[1], ezi); mul(ey, P[2], ezi)
  pack(out, ey)
  out[31] = bxor(out[31], lshift(parity(ex), 7))
end

local du, dv, dv3, dx, dchk = fe(), fe(), fe(), fe(), fe()
local function decode(P, s) -- s: 32-byte pointer; false if not a canonical point encoding
  local hi = band(s[31], 0x7f)
  if hi == 0x7f and s[0] >= 0xed then -- reject y >= p
    local all = true
    for i = 1, 30 do if s[i] ~= 0xff then all = false; break end end
    if all then return false end
  end
  local y = P[2]
  unpack(y, s)
  fset(P[3], 1)
  sq(du, y); mul(dv, du, D); sub(du, du, ONE); add(dv, dv, ONE)
  sq(dv3, dv); mul(dv3, dv3, dv)
  sq(dx, dv3); mul(dx, dx, dv); mul(dx, dx, du)
  pow2523(dx, dx); mul(dx, dx, dv3); mul(dx, dx, du)
  sq(dchk, dx); mul(dchk, dchk, dv)
  if not feq(dchk, du) then
    add(dchk, dchk, du)
    if not iszero(dchk) then return false end
    mul(dx, dx, SQRTM1)
  end
  if parity(dx) ~= rshift(s[31], 7) then
    if iszero(dx) then return false end
    sub(dx, ZERO, dx)
  end
  fcopy(P[1], dx)
  mul(P[4], dx, y)
  return true
end

-- Scalars mod L = 2^252 + 27742317777372353535851937790883648493 (TweetNaCl modL, in doubles).
local Lc = ffi.new("double[32]", { 0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
  0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10 })
local X64 = ffi.new("double[65]")
local function modL(r, x)
  for i = 63, 32, -1 do
    local carry, xi = 0, x[i]
    for j = i - 32, i - 13 do
      local v = x[j] + carry - 16 * xi * Lc[j - (i - 32)]
      carry = floor((v + 128) * 0.00390625)
      x[j] = v - carry * 256
    end
    x[i - 12] = x[i - 12] + carry
    x[i] = 0
  end
  local carry = 0
  for j = 0, 31 do
    local v = x[j] + carry - floor(x[31] * 0.0625) * Lc[j]
    carry = floor(v * 0.00390625)
    x[j] = v - carry * 256
  end
  for j = 0, 31 do x[j] = x[j] - carry * Lc[j] end
  for i = 0, 31 do
    local c = floor(x[i] * 0.00390625)
    x[i + 1] = x[i + 1] + c
    r[i] = x[i] - c * 256
  end
end

local function reduce64(r, h)
  local p = ffi.cast(u8p, h)
  for i = 0, 63 do X64[i] = p[i] end
  X64[64] = 0
  modL(r, X64)
end

local function lt_L(s) -- s (pointer to 32 bytes) < L
  for i = 31, 0, -1 do
    if s[i] < Lc[i] then return true end
    if s[i] > Lc[i] then return false end
  end
  return false
end

local Pk, Pa = ge(), ge()
local obuf, rbuf, hbuf, sbuf = u8a(32), u8a(32), u8a(32), u8a(32)

local function lua_derive(seed)
  local h = M.sha512(seed)
  local a = u8a(32)
  ffi.copy(a, h, 32)
  a[0] = band(a[0], 248)
  a[31] = bor(band(a[31], 127), 64)
  scalarmult_base(Pk, a)
  encode(obuf, Pk)
  return { a = a, prefix = h:sub(33, 64), pub = ffi.string(obuf, 32) }
end

local function lua_sign(k, msg)
  reduce64(rbuf, M.sha512(k.prefix .. msg))
  scalarmult_base(Pk, rbuf)
  encode(obuf, Pk)
  local R = ffi.string(obuf, 32)
  reduce64(hbuf, M.sha512(R .. k.pub .. msg))
  local x, a = X64, k.a
  for i = 0, 64 do x[i] = 0 end
  for i = 0, 31 do x[i] = rbuf[i] end
  for i = 0, 31 do
    local hi = hbuf[i]
    for j = 0, 31 do x[i + j] = x[i + j] + hi * a[j] end
  end
  modL(sbuf, x)
  return R .. ffi.string(sbuf, 32)
end

local Acache = {}
for j = 1, 15 do Acache[j] = ge() end
local Pv, Pcur = ge(), ge()

local function lua_verify(pub, msg, sig)
  local sp = ffi.cast(u8p, sig)
  if not lt_L(sp + 32) then return false end
  if not decode(Pa, ffi.cast(u8p, pub)) then return false end
  -- reject small-order public keys: 8A == identity (X == 0)
  ge_copy(Pv, Pa)
  for _ = 1, 3 do dbl(rc, Pv); to_p2(Pv, rc) end
  if iszero(Pv[1]) then return false end
  -- -A
  sub(Pa[1], ZERO, Pa[1]); sub(Pa[4], ZERO, Pa[4])
  reduce64(hbuf, M.sha512(sig:sub(1, 32) .. pub .. msg))
  -- h*(-A), 4-bit fixed window (public data, variable time)
  to_cached(Acache[1], Pa)
  ge_copy(Pcur, Pa)
  for j = 2, 15 do add_cached(rc, Pcur, Acache[1]); to_p3(Pcur, rc); to_cached(Acache[j], Pcur) end
  ge_identity(Pv)
  for i = 63, 0, -1 do
    local b = hbuf[rshift(i, 1)]
    local nib = band(b, 15)
    if band(i, 1) == 1 then nib = rshift(b, 4) end
    if i ~= 63 then
      for _ = 1, 3 do dbl(rc, Pv); to_p2(Pv, rc) end
      dbl(rc, Pv); to_p3(Pv, rc)
    end
    if nib ~= 0 then add_cached(rc, Pv, Acache[nib]); to_p3(Pv, rc) end
  end
  -- + S*B
  if not BT then build_base_table() end
  radix16(sp + 32)
  for i = 0, 63 do
    if dig[i] ~= 0 then
      select_base(i, dig[i])
      madd(rc, Pv)
      to_p3(Pv, rc)
    end
  end
  encode(obuf, Pv)
  return ffi.C.memcmp(obuf, sp, 32) == 0
end

---------------------------------------------------------------------------------------------------------------
-- Ed25519 backends

local backends, order = {}, {}

-- Each backend: derive(seed) -> key object with .pub; sign(key, msg) -> sig; verify(pub, msg, sig) -> bool.
backends.lua = { derive = lua_derive, sign = lua_sign, verify = lua_verify }

do -- libsodium
  decl [[
  int sodium_init(void);
  int crypto_sign_seed_keypair(unsigned char *pk, unsigned char *sk, const unsigned char *seed);
  int crypto_sign_detached(unsigned char *sig, unsigned long long *siglen_p, const unsigned char *m, unsigned long long mlen, const unsigned char *sk);
  int crypto_sign_verify_detached(const unsigned char *sig, const unsigned char *m, unsigned long long mlen, const unsigned char *pk);
  ]]
  local na = tryload({ "sodium", "/opt/homebrew/opt/libsodium/lib/libsodium.dylib",
    "/usr/local/opt/libsodium/lib/libsodium.dylib", "libsodium.so.26", "libsodium.so.23" })
  if na and pcall(function() return na.crypto_sign_detached end) and na.sodium_init() >= 0 then
    local sigbuf = u8a(64)
    backends.sodium = {
      derive = function(seed)
        local pk, sk = u8a(32), u8a(64)
        na.crypto_sign_seed_keypair(pk, sk, seed)
        return { sk = sk, pub = ffi.string(pk, 32) }
      end,
      sign = function(k, msg)
        na.crypto_sign_detached(sigbuf, nil, msg, #msg, k.sk)
        return ffi.string(sigbuf, 64)
      end,
      verify = function(pub, msg, sig) return na.crypto_sign_verify_detached(sig, msg, #msg, pub) == 0 end,
    }
    order[#order + 1] = "sodium"
  end
end

do -- OpenSSL libcrypto (never the macOS system /usr/lib/libcrypto: it aborts the process when loaded)
  decl [[
  typedef struct evp_pkey_st EVP_PKEY;
  typedef struct evp_md_ctx_st EVP_MD_CTX;
  EVP_PKEY *EVP_PKEY_new_raw_private_key(int type, void *e, const unsigned char *priv, size_t len);
  EVP_PKEY *EVP_PKEY_new_raw_public_key(int type, void *e, const unsigned char *pub, size_t len);
  int EVP_PKEY_get_raw_public_key(const EVP_PKEY *pkey, unsigned char *pub, size_t *len);
  void EVP_PKEY_free(EVP_PKEY *key);
  EVP_MD_CTX *EVP_MD_CTX_new(void);
  void EVP_MD_CTX_free(EVP_MD_CTX *ctx);
  int EVP_MD_CTX_reset(EVP_MD_CTX *ctx);
  int EVP_DigestSignInit(EVP_MD_CTX *ctx, void **pctx, const void *type, void *e, EVP_PKEY *pkey);
  int EVP_DigestSign(EVP_MD_CTX *ctx, unsigned char *sigret, size_t *siglen, const unsigned char *tbs, size_t tbslen);
  int EVP_DigestVerifyInit(EVP_MD_CTX *ctx, void **pctx, const void *type, void *e, EVP_PKEY *pkey);
  int EVP_DigestVerify(EVP_MD_CTX *ctx, const unsigned char *sigret, size_t siglen, const unsigned char *tbs, size_t tbslen);
  ]]
  local ssl
  if IS_MAC then
    ssl = tryload({ "/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib", "/usr/local/opt/openssl@3/lib/libcrypto.3.dylib" })
  else
    ssl = M._libcrypto or tryload({ "libcrypto.so.3", "libcrypto.so.1.1" })
  end
  if ssl and pcall(function() return ssl.EVP_PKEY_new_raw_private_key, ssl.EVP_DigestSign end) then
    local ED25519 = 1087
    local ctx = ffi.gc(ssl.EVP_MD_CTX_new(), ssl.EVP_MD_CTX_free)
    local sigbuf, len = u8a(64), ffi.new("size_t[1]")
    local lastpub, lastpkey
    backends.openssl = {
      derive = function(seed)
        local pkey = ssl.EVP_PKEY_new_raw_private_key(ED25519, nil, seed, 32)
        if pkey == nil then error("crypto: OpenSSL rejected the Ed25519 seed", 3) end
        pkey = ffi.gc(pkey, ssl.EVP_PKEY_free)
        local pk = u8a(32)
        len[0] = 32
        ssl.EVP_PKEY_get_raw_public_key(pkey, pk, len)
        return { pkey = pkey, pub = ffi.string(pk, 32) }
      end,
      sign = function(k, msg)
        ssl.EVP_MD_CTX_reset(ctx)
        assert(ssl.EVP_DigestSignInit(ctx, nil, nil, nil, k.pkey) == 1, "crypto: EVP_DigestSignInit failed")
        len[0] = 64
        assert(ssl.EVP_DigestSign(ctx, sigbuf, len, msg, #msg) == 1, "crypto: EVP_DigestSign failed")
        return ffi.string(sigbuf, 64)
      end,
      verify = function(pub, msg, sig)
        if pub ~= lastpub then
          local pkey = ssl.EVP_PKEY_new_raw_public_key(ED25519, nil, pub, 32)
          if pkey == nil then return false end
          lastpub, lastpkey = pub, ffi.gc(pkey, ssl.EVP_PKEY_free)
        end
        ssl.EVP_MD_CTX_reset(ctx)
        if ssl.EVP_DigestVerifyInit(ctx, nil, nil, nil, lastpkey) ~= 1 then return false end
        return ssl.EVP_DigestVerify(ctx, sig, 64, msg, #msg) == 1
      end,
    }
    order[#order + 1] = "openssl"
  end
end
order[#order + 1] = "lua"

local active
local cache_seed, cache_key -- derived key for the last seed used (per backend)

function M.ed25519_use(name)
  if name == nil or name == "auto" then name = order[1] end
  if not backends[name] then error("crypto.ed25519_use: backend not available: " .. tostring(name), 2) end
  active, M.ed25519_backend = backends[name], name
  cache_seed, cache_key = nil, nil
  return name
end
function M.ed25519_backends()
  local t = {}
  for i, n in ipairs(order) do t[i] = n end
  return t
end
M.ed25519_use()

local function key_for(seed, who)
  if type(seed) ~= "string" or (#seed ~= 32 and #seed ~= 64) then
    error(who .. ": secret key must be a 32-byte seed or 64-byte seed||pub", 3)
  end
  if #seed == 64 then seed = seed:sub(1, 32) end
  if seed ~= cache_seed then cache_key, cache_seed = active.derive(seed), seed end
  return cache_key
end

function M.ed25519_keypair(seed)
  seed = seed or M.random(32)
  if #seed ~= 32 then error("crypto.ed25519_keypair: seed must be 32 bytes", 2) end
  return seed, key_for(seed, "crypto.ed25519_keypair").pub
end
function M.ed25519_public(seed) return key_for(seed, "crypto.ed25519_public").pub end
function M.ed25519_sign(sk, msg)
  local k = key_for(sk, "crypto.ed25519_sign")
  return active.sign(k, msg)
end
function M.ed25519_verify(pub, msg, sig)
  if type(pub) ~= "string" or type(sig) ~= "string" or type(msg) ~= "string" or #pub ~= 32 or #sig ~= 64 then
    return false
  end
  return active.verify(pub, msg, sig) and true or false
end

local PKCS8 = M.unhex("302e020100300506032b657004220420")
local SPKI = M.unhex("302a300506032b6570032100")
function M.ed25519_pkcs8(seed)
  assert(#seed == 32, "crypto.ed25519_pkcs8: seed must be 32 bytes")
  return PKCS8 .. seed
end
function M.ed25519_seed_from_pkcs8(der)
  if #der ~= 48 or der:sub(1, 16) ~= PKCS8 then return nil, "not an Ed25519 PKCS#8 key" end
  return der:sub(17)
end
function M.ed25519_spki(pub)
  assert(#pub == 32, "crypto.ed25519_spki: public key must be 32 bytes")
  return SPKI .. pub
end
function M.ed25519_pub_from_spki(der)
  if #der ~= 44 or der:sub(1, 12) ~= SPKI then return nil, "not an Ed25519 SubjectPublicKeyInfo" end
  return der:sub(13)
end

return M
