-- Base64 and base64url for LuaJIT, using FFI buffers (no table of pieces, no string concatenation per byte).
--   local b64 = require("base64")
--   b64.encode("hello")                 -> "aGVsbG8="
--   b64.decode("aGVsbG8=")              -> "hello"   (whitespace and missing padding are fine)
--   b64.encode_url(bytes)               -> base64url without padding (JWT, `randomBytes(32).toString("base64url")`)
--   b64.decode_url(s)                   -> bytes (also accepts standard alphabet)
--   b64.encode(bytes, 76)               -> wrapped every 76 chars with "\n" (PEM uses 64)
-- decode returns nil, message on bad input instead of raising.
local ffi = require("ffi")
local band, bor, lshift, rshift = bit.band, bit.bor, bit.lshift, bit.rshift

local M = {}

local STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
local URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

local enc_std, enc_url = ffi.new("uint8_t[64]"), ffi.new("uint8_t[64]")
local dec = ffi.new("int16_t[256]")
for i = 0, 255 do dec[i] = -1 end
for i = 1, 64 do
  enc_std[i - 1] = STD:byte(i)
  enc_url[i - 1] = URL:byte(i)
  dec[STD:byte(i)] = i - 1
end
dec[("-"):byte()] = 62
dec[("_"):byte()] = 63
dec[9], dec[10], dec[13], dec[32] = -2, -2, -2, -2 -- whitespace: skipped
dec[61] = -3                                     -- "=": padding

local function encode(s, tbl, pad, wrap)
  local n = #s
  local outlen = pad and math.ceil(n / 3) * 4 or math.ceil(n * 4 / 3)
  if wrap and wrap > 0 then outlen = outlen + math.floor((outlen - 1) / wrap) end
  if n == 0 then return "" end
  local src = ffi.cast("const uint8_t *", s)
  local out = ffi.new("uint8_t[?]", outlen)
  local o, col = 0, 0
  local function put(c)
    if wrap and col == wrap then out[o] = 10; o = o + 1; col = 0 end
    out[o] = c; o = o + 1; col = col + 1
  end
  local i = 0
  while i + 2 < n do
    local v = bor(lshift(src[i], 16), lshift(src[i + 1], 8), src[i + 2])
    put(tbl[rshift(v, 18)]); put(tbl[band(rshift(v, 12), 63)])
    put(tbl[band(rshift(v, 6), 63)]); put(tbl[band(v, 63)])
    i = i + 3
  end
  local rest = n - i
  if rest == 1 then
    local v = lshift(src[i], 16)
    put(tbl[rshift(v, 18)]); put(tbl[band(rshift(v, 12), 63)])
    if pad then put(61); put(61) end
  elseif rest == 2 then
    local v = bor(lshift(src[i], 16), lshift(src[i + 1], 8))
    put(tbl[rshift(v, 18)]); put(tbl[band(rshift(v, 12), 63)]); put(tbl[band(rshift(v, 6), 63)])
    if pad then put(61) end
  end
  return ffi.string(out, o)
end

function M.encode(s, wrap) return encode(s, enc_std, true, wrap) end
function M.encode_url(s, pad) return encode(s, enc_url, pad == true, nil) end

function M.decode(s)
  local n = #s
  local src = ffi.cast("const uint8_t *", s)
  local out = ffi.new("uint8_t[?]", math.floor(n * 3 / 4) + 3)
  local o, acc, bits, seen_pad = 0, 0, 0, false
  for i = 0, n - 1 do
    local v = dec[src[i]]
    if v >= 0 and not seen_pad then
      acc = bor(lshift(band(acc, 0xFFFF), 6), v)
      bits = bits + 6
      if bits >= 8 then
        bits = bits - 8
        out[o] = band(rshift(acc, bits), 255)
        o = o + 1
      end
    elseif v == -3 then
      seen_pad = true
    elseif v ~= -2 then
      return nil, string.format("base64: bad character %q at %d", string.char(src[i]), i + 1)
    end
  end
  if bits >= 6 then return nil, "base64: truncated input" end
  return ffi.string(out, o)
end
M.decode_url = M.decode

return M
