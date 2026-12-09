-- luajit tests/test_crypto.lua          run the tests
-- luajit tests/test_crypto.lua bench    also time Ed25519 sign/verify per backend
package.path = "lib/?.lua;" .. package.path
local crypto = require("crypto")
local bit = require("bit")
local hex, unhex = crypto.hex, crypto.unhex
local n = 0
local function ok(v, msg) n = n + 1; if not v then error((msg or "assertion failed"), 2) end end
local function eq(a, b, msg)
  n = n + 1
  if a ~= b then error((msg or "") .. ": got " .. tostring(a) .. " want " .. tostring(b), 2) end
end

-- hashes of "abc"
eq(hex(crypto.sha512("abc")), "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
  .. "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f", "sha512")
eq(hex(crypto.sha384("abc")), "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded163"
  .. "1a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7", "sha384")
eq(hex(crypto.sha256("abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "sha256")
eq(hex(crypto.sha1("abc")), "a9993e364706816aba3e25717850c26c9cd0d89d", "sha1")
eq(hex(crypto.md5("abc")), "900150983cd24fb0d6963f7d28e17f72", "md5")
eq(hex(crypto.sha1("")), "da39a3ee5e6b4b0d3255bfef95601890afd80709", "sha1 empty")

-- hex
eq(unhex("00FFa0"), "\0\255\160"); eq(unhex("abc"), nil, "odd hex"); eq(unhex("zz"), nil, "bad hex")
eq(hex(""), ""); eq(unhex(""), "")

-- RFC 4231 HMAC-SHA256 / SHA512 (test cases 1, 2, 3, 4, 6, 7)
local rfc4231 = {
  { ("\11"):rep(20), "Hi There",
    "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
    "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854" },
  { "Jefe", "what do ya want for nothing?",
    "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
    "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737" },
  { ("\170"):rep(20), ("\221"):rep(50),
    "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
    "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb" },
  { unhex("0102030405060708090a0b0c0d0e0f10111213141516171819"), ("\205"):rep(50),
    "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
    "b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3dba91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd" },
  { ("\170"):rep(131), "Test Using Larger Than Block-Size Key - Hash Key First",
    "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
    "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598" },
  { ("\170"):rep(131),
    "This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.",
    "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
    "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58" },
}
for i, t in ipairs(rfc4231) do
  eq(crypto.hmac_hex("sha256", t[1], t[2]), t[3], "rfc4231 sha256 #" .. i)
  eq(crypto.hmac_hex("sha512", t[1], t[2]), t[4], "rfc4231 sha512 #" .. i)
end
eq(crypto.hmac_hex("sha384", "Jefe", "what do ya want for nothing?"),
  "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649", "rfc4231 sha384 #2")

-- RFC 2202 HMAC-SHA1
eq(crypto.hmac_hex("sha1", ("\11"):rep(20), "Hi There"), "b617318655057264e28bc0b6fb378c8ef146be00", "rfc2202 #1")
eq(crypto.hmac_hex("sha1", "Jefe", "what do ya want for nothing?"), "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79", "rfc2202 #2")
eq(crypto.hmac_hex("sha1", ("\170"):rep(20), ("\221"):rep(50)), "125d7342b9ac11cd91a39af48aa17b4f63f175d3", "rfc2202 #3")
eq(crypto.hmac_hex("sha1", ("\170"):rep(80), "Test Using Larger Than Block-Size Key - Hash Key First"),
  "aa4ae5e15272d00e95705637ce8a3b55ed402112", "rfc2202 #6")
ok(not pcall(crypto.hmac, "md4", "k", "m"), "unknown hmac alg")

-- equal / random
eq(crypto.equal("abc", "abc"), true); eq(crypto.equal("abc", "abd"), false); eq(crypto.equal("abc", "ab"), false)
eq(crypto.equal("", ""), true); eq(crypto.equal(nil, "a"), false)
eq(#crypto.random(32), 32); eq(#crypto.random(1000), 1000); eq(crypto.random(0), "")
ok(crypto.random(32) ~= crypto.random(32), "random repeats")

-- Ed25519: RFC 8032 section 7.1, tests 1-3, on every backend
local rfc8032 = {
  { "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b" },
  { "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
    "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00" },
  { "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
    "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
    "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a" },
}
local backends = crypto.ed25519_backends()
ok(backends[#backends] == "lua", "lua backend always present")
eq(crypto.ed25519_backend, backends[1], "best backend active by default")

local L = unhex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
local function add_le(a, b) -- little-endian 32-byte add, mod 2^256
  local out, c = {}, 0
  for i = 1, 32 do
    local s = a:byte(i) + b:byte(i) + c
    out[i], c = string.char(s % 256), math.floor(s / 256)
  end
  return table.concat(out)
end
local function flip(s, bitpos) -- flip one bit (0-based)
  local i = math.floor(bitpos / 8) + 1
  return s:sub(1, i - 1) .. string.char(bit.bxor(s:byte(i), 2 ^ (bitpos % 8))) .. s:sub(i + 1)
end

for _, b in ipairs(backends) do
  crypto.ed25519_use(b)
  eq(crypto.ed25519_backend, b)
  for i, t in ipairs(rfc8032) do
    local seed, msg = unhex(t[1]), unhex(t[3])
    local s, pub = crypto.ed25519_keypair(seed)
    eq(s, seed); eq(hex(pub), t[2], b .. " rfc8032 pub #" .. i)
    eq(hex(crypto.ed25519_public(seed)), t[2])
    eq(hex(crypto.ed25519_sign(seed, msg)), t[4], b .. " rfc8032 sig #" .. i)
    eq(hex(crypto.ed25519_sign(seed .. pub, msg)), t[4], b .. " 64-byte sk #" .. i)
    eq(crypto.ed25519_verify(pub, msg, unhex(t[4])), true, b .. " verify #" .. i)
  end
  -- negative tests
  local seed, pub = crypto.ed25519_keypair()
  local msg = "license:user@example.com:pro:2027-12-31"
  local sig = crypto.ed25519_sign(seed, msg)
  eq(crypto.ed25519_verify(pub, msg, sig), true, b .. " own sig")
  for _, bp in ipairs({ 0, 7, 100, 255, 256, 300, 500, 511 }) do
    eq(crypto.ed25519_verify(pub, msg, flip(sig, bp)), false, b .. " flipped sig bit " .. bp)
  end
  eq(crypto.ed25519_verify(pub, msg .. "x", sig), false, b .. " longer msg")
  eq(crypto.ed25519_verify(pub, flip(msg, 3), sig), false, b .. " flipped msg")
  for _, bp in ipairs({ 0, 9, 128, 254 }) do
    eq(crypto.ed25519_verify(flip(pub, bp), msg, sig), false, b .. " flipped pub bit " .. bp)
  end
  -- non-canonical S: S + L verifies on a lax implementation, must be rejected
  local S2 = add_le(sig:sub(33), L)
  eq(crypto.ed25519_verify(pub, msg, sig:sub(1, 32) .. S2), false, b .. " S+L rejected")
  eq(crypto.ed25519_verify(pub, msg, sig:sub(1, 32) .. ("\255"):rep(32)), false, b .. " S=2^256-1")
  -- small-order public key (identity) and non-canonical y
  eq(crypto.ed25519_verify(unhex("0100000000000000000000000000000000000000000000000000000000000000"), msg, sig), false,
    b .. " identity pub")
  eq(crypto.ed25519_verify(unhex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), msg, sig), false,
    b .. " y=p pub")
  eq(crypto.ed25519_verify(pub, msg, sig:sub(1, 63)), false, b .. " short sig")
  eq(crypto.ed25519_verify(pub:sub(1, 31), msg, sig), false, b .. " short pub")
  ok(not pcall(crypto.ed25519_sign, "short", msg), b .. " bad seed errors")
end

-- cross-backend: random keys and messages, sign with each, verify with every other
local nbk = #backends
if nbk > 1 then
  for it = 1, 100 do
    local seed = crypto.random(32)
    local msg = crypto.random(it * 7 % 300)
    local sigs, pubs = {}, {}
    for _, b in ipairs(backends) do
      crypto.ed25519_use(b)
      local _, pub = crypto.ed25519_keypair(seed)
      pubs[b], sigs[b] = pub, crypto.ed25519_sign(seed, msg)
    end
    for _, b in ipairs(backends) do
      eq(pubs[b], pubs.lua, "pub lua vs " .. b)
      eq(sigs[b], sigs.lua, "sig lua vs " .. b)
    end
    for _, v in ipairs(backends) do
      crypto.ed25519_use(v)
      for _, s in ipairs(backends) do eq(crypto.ed25519_verify(pubs[s], msg, sigs[s]), true, s .. " -> " .. v) end
      eq(crypto.ed25519_verify(pubs.lua, msg .. "!", sigs.lua), false, v .. " wrong msg")
    end
  end
else
  crypto.ed25519_use("lua")
  for it = 1, 100 do
    local seed, pub = crypto.ed25519_keypair()
    local msg = crypto.random(it * 7 % 300)
    eq(crypto.ed25519_verify(pub, msg, crypto.ed25519_sign(seed, msg)), true, "lua random #" .. it)
  end
end
crypto.ed25519_use()

-- key formats
local seed = unhex(rfc8032[1][1])
local der = crypto.ed25519_pkcs8(seed)
eq(#der, 48); eq(crypto.ed25519_seed_from_pkcs8(der), seed)
eq(crypto.ed25519_seed_from_pkcs8("nope"), nil)
local spki = crypto.ed25519_spki(unhex(rfc8032[1][2]))
eq(hex(spki), "302a300506032b6570032100" .. rfc8032[1][2])
eq(crypto.ed25519_pub_from_spki(spki), unhex(rfc8032[1][2])); eq(crypto.ed25519_pub_from_spki(der), nil)

-- OpenSSL CLI cross-check: genpkey DER -> our seed/pub; pkeyutl signatures equal ours on every backend.
local OPENSSL
for _, p in ipairs({ "/opt/homebrew/opt/openssl@3/bin/openssl", "/usr/local/opt/openssl@3/bin/openssl", "/usr/bin/openssl" }) do
  local f = io.open(p, "rb")
  if f then f:close(); OPENSSL = p; break end
end
local function readf(p) local f = assert(io.open(p, "rb")); local s = f:read("*a"); f:close(); return s end
local function writef(p, s) local f = assert(io.open(p, "wb")); f:write(s); f:close() end
local function sh(cmd) local r = os.execute(cmd .. " >/dev/null 2>&1"); return r == 0 or r == true end
local opened = 0
if OPENSSL and sh(OPENSSL .. " genpkey -algorithm ed25519 -out /dev/null") then
  local tmp = {}
  local function tf() local p = os.tmpname(); tmp[#tmp + 1] = p; return p end
  local ok2, err = pcall(function()
    for round = 1, 3 do
      local key, pubf, msgf, sigf, mykey = tf(), tf(), tf(), tf(), tf()
      assert(sh(OPENSSL .. " genpkey -algorithm ed25519 -outform DER -out " .. key))
      assert(sh(OPENSSL .. " pkey -inform DER -in " .. key .. " -pubout -outform DER -out " .. pubf))
      local kseed = assert(crypto.ed25519_seed_from_pkcs8(readf(key)))
      eq(crypto.ed25519_pkcs8(kseed), readf(key), "pkcs8 round trip")
      local kpub = assert(crypto.ed25519_pub_from_spki(readf(pubf)))
      eq(crypto.ed25519_spki(kpub), readf(pubf), "spki round trip")
      local msg = round == 1 and crypto.random(1023) or crypto.random(round * 50)
      writef(msgf, msg)
      assert(sh(OPENSSL .. " pkeyutl -sign -inkey " .. key .. " -keyform DER -rawin -in " .. msgf .. " -out " .. sigf))
      local osig = readf(sigf)
      for _, b in ipairs(backends) do
        crypto.ed25519_use(b)
        eq(crypto.ed25519_public(kseed), kpub, "openssl pub vs " .. b)
        eq(crypto.ed25519_sign(kseed, msg), osig, "openssl sig vs " .. b)
        eq(crypto.ed25519_verify(kpub, msg, osig), true, b .. " verifies openssl sig")
      end
      -- our PKCS#8 / SPKI files used by openssl; openssl verifies our signature
      local s2, p2 = crypto.ed25519_keypair()
      writef(mykey, crypto.ed25519_pkcs8(s2)); writef(pubf, crypto.ed25519_spki(p2))
      writef(sigf, crypto.ed25519_sign(s2, msg))
      ok(sh(OPENSSL .. " pkeyutl -verify -pubin -inkey " .. pubf .. " -keyform DER -rawin -in " .. msgf
        .. " -sigfile " .. sigf), "openssl verifies our sig")
      local sig2 = tf()
      assert(sh(OPENSSL .. " pkeyutl -sign -inkey " .. mykey .. " -keyform DER -rawin -in " .. msgf .. " -out " .. sig2))
      eq(readf(sig2), crypto.ed25519_sign(s2, msg), "openssl signs with our pkcs8")
      opened = opened + 1
    end
  end)
  for _, p in ipairs(tmp) do os.remove(p) end
  crypto.ed25519_use()
  if not ok2 then error(err, 0) end
else
  io.stderr:write("skip: openssl with Ed25519 not found\n")
end

if arg[1] == "bench" then
  local clock = os.clock
  local msg = ("x"):rep(256)
  for _, b in ipairs(backends) do
    crypto.ed25519_use(b)
    local s, pub = crypto.ed25519_keypair()
    crypto.ed25519_sign(s, msg)
    local iters = b == "lua" and 2000 or 20000
    local t = clock()
    local sig
    for _ = 1, iters do sig = crypto.ed25519_sign(s, msg) end
    local st = clock() - t
    t = clock()
    for _ = 1, iters do assert(crypto.ed25519_verify(pub, msg, sig)) end
    local vt = clock() - t
    t = clock()
    local kn = iters / 4
    for _ = 1, kn do crypto.ed25519_keypair() end
    local kt = clock() - t
    print(string.format("%-8s sign %8.0f/s  verify %8.0f/s  keypair %8.0f/s", b, iters / st, iters / vt, kn / kt))
  end
  crypto.ed25519_use()
end

print(("ok %d tests (ed25519 backends: %s%s)"):format(n, table.concat(backends, ","),
  opened > 0 and ", openssl cli checked" or ""))
