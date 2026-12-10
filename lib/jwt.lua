-- JSON Web Tokens: ES256 (ECDSA P-256 + SHA-256, the App Store Connect / APNs kind) and HS256.
--
-- ES256 signs with the system `openssl` (LibreSSL on macOS reads a PKCS#8 `.p8` key as is), then turns the DER
-- signature openssl prints into the raw 64-byte r||s form JWS needs (RFC 7518 section 3.4). The key never passes
-- through argv: a PEM string is written to a 0600 temporary file that is removed right after.
--
--   local jwt = require("jwt")
--   local token = jwt.es256({ iss = issuer, iat = now, exp = now + 1200, aud = "appstoreconnect-v1" },
--                           { kid = "ABC123DEFG", key_file = "~/.appstoreconnect/private_keys/AuthKey_ABC123DEFG.p8" })
--   jwt.hs256({ sub = "x" }, "secret")
--   jwt.decode(token)            -- header, claims (no verification)
--   jwt.es256_verify(token, public_pem)   -- true/false
--
-- Claims and header are encoded with lua-cjson (or pass a JSON string instead of a table).
local proc = require("proc")
local b64 = require("base64")
local crypto = require("crypto")

local M = {}

local function json_encode(v)
  if type(v) == "string" then return v end
  local ok, cjson = pcall(require, "cjson")
  if not ok then error("jwt: lua-cjson is needed to encode tables (luarocks install lua-cjson), or pass JSON strings", 3) end
  return cjson.encode(v)
end

local function json_decode(s)
  local ok, cjson = pcall(require, "cjson")
  if not ok then return s end
  return cjson.decode(s)
end

local function expand(path) return (path:gsub("^~", os.getenv("HOME") or "~")) end

-- Writes `pem` to a private temporary file; returns its path.
local function temp_key(pem)
  local path = os.tmpname()
  proc.run({ "/bin/chmod", "600", path })
  local f = assert(io.open(path, "wb")); f:write(pem); f:close()
  return path
end

local function openssl()
  return proc.which("openssl") or "/usr/bin/openssl"
end

-- DER ECDSA-Sig-Value (SEQUENCE { INTEGER r, INTEGER s }) -> raw r||s, each `size` bytes (32 for P-256).
function M.der_to_raw(der, size)
  size = size or 32
  local pos = 1
  local function byte() local b = der:byte(pos); pos = pos + 1; return b end
  local function len()
    local l = byte()
    if l < 0x80 then return l end
    local n, v = l - 0x80, 0
    for _ = 1, n do v = v * 256 + byte() end
    return v
  end
  assert(byte() == 0x30, "jwt: signature is not a DER sequence")
  len()
  local parts = {}
  for i = 1, 2 do
    assert(byte() == 0x02, "jwt: signature part is not an INTEGER")
    local l = len()
    local v = der:sub(pos, pos + l - 1); pos = pos + l
    v = v:gsub("^%z+", "")
    assert(#v <= size, "jwt: signature integer too long")
    parts[i] = string.rep("\0", size - #v) .. v
  end
  return parts[1] .. parts[2]
end

-- Raw r||s -> DER, for verifying with openssl.
function M.raw_to_der(raw)
  local size = #raw / 2
  local function int(v)
    v = v:gsub("^%z+", "")
    if v == "" then v = "\0" end
    if v:byte(1) >= 0x80 then v = "\0" .. v end
    return "\2" .. string.char(#v) .. v
  end
  local body = int(raw:sub(1, size)) .. int(raw:sub(size + 1))
  return "\48" .. string.char(#body) .. body
end

local function signing_input(header, claims)
  return b64.encode_url(json_encode(header)) .. "." .. b64.encode_url(json_encode(claims))
end

--- ES256 token. opts: kid (key id), key_file (PEM/.p8 path) or key_pem (PEM string), header (extra fields).
function M.es256(claims, opts)
  opts = opts or {}
  local header = { alg = "ES256", typ = "JWT", kid = opts.kid }
  for k, v in pairs(opts.header or {}) do header[k] = v end
  local input = signing_input(header, claims)
  local key, temp = opts.key_file and expand(opts.key_file), nil
  if not key then
    assert(opts.key_pem, "jwt.es256: key_file or key_pem is required")
    temp = temp_key(opts.key_pem); key = temp
  end
  local r = proc.run({ openssl(), "dgst", "-sha256", "-sign", key }, { stdin = input })
  if temp then os.remove(temp) end
  if not r.ok then error("jwt.es256: openssl failed: " .. (r.stderr or ""):gsub("%s+$", ""), 2) end
  return input .. "." .. b64.encode_url(M.der_to_raw(r.stdout, 32))
end

--- HS256 token with a shared secret.
function M.hs256(claims, secret, header_extra)
  local header = { alg = "HS256", typ = "JWT" }
  for k, v in pairs(header_extra or {}) do header[k] = v end
  local input = signing_input(header, claims)
  return input .. "." .. b64.encode_url(crypto.hmac("sha256", secret, input))
end

--- Splits a token; returns header, claims (decoded with cjson when available), signature bytes.
function M.decode(token)
  local h, c, s = token:match("^([^.]+)%.([^.]+)%.([^.]*)$")
  if not h then return nil, "jwt: not a token" end
  return json_decode(b64.decode_url(h)), json_decode(b64.decode_url(c)), b64.decode_url(s)
end

--- Verifies an ES256 token against a public key PEM (SubjectPublicKeyInfo). Returns true or false.
function M.es256_verify(token, public_pem)
  local h, c, s = token:match("^([^.]+)%.([^.]+)%.([^.]*)$")
  if not h then return false end
  local raw = b64.decode_url(s)
  if not raw or #raw ~= 64 then return false end
  local pub, sig = temp_key(public_pem), os.tmpname()
  local f = assert(io.open(sig, "wb")); f:write(M.raw_to_der(raw)); f:close()
  local r = proc.run({ openssl(), "dgst", "-sha256", "-verify", pub, "-signature", sig }, { stdin = h .. "." .. c })
  os.remove(pub); os.remove(sig)
  return r.ok
end

--- Verifies an HS256 token.
function M.hs256_verify(token, secret)
  local h, c, s = token:match("^([^.]+)%.([^.]+)%.([^.]*)$")
  if not h then return false end
  return crypto.equal(b64.decode_url(s) or "", crypto.hmac("sha256", secret, h .. "." .. c))
end

return M
