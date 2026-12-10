package.path = "lib/?.lua;" .. package.path
local jwt, proc, b64 = require("jwt"), require("proc"), require("base64")
local n = 0
local function eq(a, b, msg) n = n + 1; if a ~= b then error((msg or "") .. ": got " .. tostring(a) .. " want " .. tostring(b), 2) end end
local function ok(v, msg) n = n + 1; if not v then error(msg or "expected true", 2) end end

-- DER <-> raw, including integers with a leading zero byte and short integers.
local raw = string.rep("\255", 32) .. ("\0\1" .. string.rep("\2", 30))
local der = jwt.raw_to_der(raw)
eq(der:byte(1), 0x30, "sequence")
eq(jwt.der_to_raw(der, 32), raw, "round trip high bit + leading zero")
eq(#jwt.der_to_raw(jwt.raw_to_der(string.rep("\0", 64)), 32), 64, "zeros")

-- HS256 against RFC 7515 appendix-style known value (computed with the same input via openssl).
local h = jwt.hs256('{"sub":"1"}', "secret", nil)
ok(jwt.hs256_verify(h, "secret"), "hs256 verifies")
ok(not jwt.hs256_verify(h, "other"), "hs256 wrong secret")
local expect = proc.run({ "/bin/sh", "-c", "printf %s \"$1\" | openssl dgst -sha256 -hmac secret -binary", "sh",
  h:match("^(.-%..-)%.") }).stdout
eq(b64.decode_url(h:match("[^.]+$")), expect, "hs256 matches openssl")

-- ES256 with a fresh P-256 key in PKCS#8 (the .p8 shape).
local dir = os.tmpname(); os.remove(dir); proc.run({ "/bin/mkdir", "-p", dir })
local key = dir .. "/AuthKey_TEST.p8"
assert(proc.run({ "/bin/sh", "-c", "openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -out " .. key }).ok)
local pub = proc.run({ "openssl", "ec", "-in", key, "-pubout" }).stdout
for i = 1, 20 do -- many signatures, so short r/s values and leading zeros get exercised
  local t = jwt.es256({ iss = "issuer", iat = 1700000000 + i, aud = "appstoreconnect-v1" }, { kid = "TEST", key_file = key })
  local hdr, claims, sig = jwt.decode(t)
  eq(#sig, 64, "raw signature length")
  ok(jwt.es256_verify(t, pub), "es256 verifies " .. i)
  if type(hdr) == "table" then eq(hdr.alg, "ES256"); eq(hdr.kid, "TEST"); eq(claims.iss, "issuer") end
end
local f = io.open(key); local pem = f:read("*a"); f:close()
local t2 = jwt.es256('{"a":1}', { kid = "K", key_pem = pem })
ok(jwt.es256_verify(t2, pub), "key_pem path")
local tampered = t2:gsub("%.([^.]+)%.", ".eyJhIjoyfQ.")
ok(not jwt.es256_verify(tampered, pub), "tampered claims fail")
proc.run({ "/bin/rm", "-rf", dir })

print("jwt: " .. n .. " checks passed")
