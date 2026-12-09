-- Read and write Apple property lists (XML and binary bplist00) in pure LuaJIT. Replaces PlistBuddy/plutil/plistlib.
--   local plist = require("plist")
--   local info = plist.read("App.app/Contents/Info.plist")       -- XML or binary, auto-detected
--   print(plist.get(info, "CFBundleShortVersionString"))          -- PlistBuddy-style path, "Key:Sub:0"
--   plist.set(info, "CFBundleVersion", "42")                      -- creates missing dicts; nil deletes
--   plist.write("Info.plist", info)                               -- XML like plutil, atomic (temp + rename)
--   plist.write("Out.plist", info, { format = "binary" })
--   local v = plist.decode(bytes); local s = plist.encode(v, { format = "xml"|"binary", sort_keys = true })
-- Types: dict -> table tagged plist.dict_mt, array -> sequence tagged plist.array_mt, string -> string,
-- integer -> number (int64_t/uint64_t cdata beyond 2^53), real -> number, bool -> boolean,
-- date -> plist.date(unix_seconds) {time}, data -> plist.data(bytes) {bytes}, UID -> plist.uid(n) {value},
-- binary null -> plist.null. Encoding: integral numbers below 2^63 -> <integer>, others <real>; plist.real(x)
-- forces <real>. A plain table is an array if it is a non-empty sequence, else a dict (empty {} -> <dict/>).
-- plist.keys(dict) gives keys in document order for decoded dicts; encode with sort_keys = false keeps that order.
-- decode(bytes, { real_objects = true }) returns reals as plist.real objects so they stay reals when re-encoded.
local ffi = require("ffi")
local bit = require("bit")

local M = {}
local byte, char, sub, find, concat, floor = string.byte, string.char, string.sub, string.find, table.concat, math.floor
local band, bor, rshift, lshift = bit.band, bit.bor, bit.rshift, bit.lshift

M.dict_mt = { __name = "plist.dict" }
M.array_mt = { __name = "plist.array" }
M.date_mt = { __name = "plist.date" }
M.data_mt = { __name = "plist.data" }
M.uid_mt = { __name = "plist.uid" }
M.real_mt = { __name = "plist.real" }
M.null = setmetatable({}, { __name = "plist.null", __tostring = function() return "plist.null" end })

local order = setmetatable({}, { __mode = "k" }) -- dict -> keys in document order

function M.dict(t) return setmetatable(t or {}, M.dict_mt) end
function M.array(t) return setmetatable(t or {}, M.array_mt) end
function M.data(bytes) return setmetatable({ bytes = bytes }, M.data_mt) end
function M.uid(n) return setmetatable({ value = n }, M.uid_mt) end
function M.real(x) return setmetatable({ value = x }, M.real_mt) end
function M.date(t) return setmetatable({ time = t }, M.date_mt) end

M.data_mt.__eq = function(a, b) return a.bytes == b.bytes end
M.data_mt.__tostring = function(d) return "plist.data(" .. #d.bytes .. " bytes)" end
M.uid_mt.__eq = function(a, b) return a.value == b.value end
M.uid_mt.__tostring = function(u) return "plist.uid(" .. tostring(u.value) .. ")" end
M.real_mt.__eq = function(a, b) return a.value == b.value end
M.real_mt.__tostring = function(r) return tostring(r.value) end
M.date_mt.__eq = function(a, b) return a.time == b.time end
M.date_mt.__lt = function(a, b) return a.time < b.time end
M.date_mt.__le = function(a, b) return a.time <= b.time end

---------------------------------------------------------------------------------------------------- dates
-- Days since 1970-01-01 <-> civil date (proleptic Gregorian), no dependence on the local time zone.
local function days_from_civil(y, m, d)
  y = m <= 2 and y - 1 or y
  local era = floor(y / 400)
  local yoe = y - era * 400
  local doy = floor((153 * (m + (m > 2 and -3 or 9)) + 2) / 5) + d - 1
  local doe = yoe * 365 + floor(yoe / 4) - floor(yoe / 100) + doy
  return era * 146097 + doe - 719468
end

local function civil_from_days(z)
  z = z + 719468
  local era = floor(z / 146097)
  local doe = z - era * 146097
  local yoe = floor((doe - floor(doe / 1460) + floor(doe / 36524) - floor(doe / 146096)) / 365)
  local y = yoe + era * 400
  local doy = doe - (365 * yoe + floor(yoe / 4) - floor(yoe / 100))
  local mp = floor((5 * doy + 2) / 153)
  local d = doy - floor((153 * mp + 2) / 5) + 1
  local m = mp < 10 and mp + 3 or mp - 9
  return m <= 2 and y + 1 or y, m, d
end

local function iso8601(t)
  local s = floor(t)
  local days = floor(s / 86400)
  local rem = s - days * 86400
  local y, m, d = civil_from_days(days)
  return string.format("%04d-%02d-%02dT%02d:%02d:%02dZ", y, m, d, floor(rem / 3600), floor(rem % 3600 / 60), rem % 60)
end
M.date_mt.__tostring = function(d) return iso8601(d.time) end

local function parse_date(s)
  local y, mo, d, h, mi, se, rest = s:match("^%s*(%-?%d+)%-(%d%d)%-(%d%d)T(%d%d):(%d%d):(%d%d%.?%d*)(.-)%s*$")
  if not y then error("plist: bad date '" .. s .. "'", 0) end
  local t = days_from_civil(tonumber(y), tonumber(mo), tonumber(d)) * 86400 + tonumber(h) * 3600 + tonumber(mi) * 60 +
      tonumber(se)
  local sign, oh, om = rest:match("^([+-])(%d%d):?(%d%d)$")
  if sign then
    local off = tonumber(oh) * 3600 + tonumber(om) * 60
    t = sign == "+" and t - off or t + off
  elseif rest ~= "Z" and rest ~= "" then
    error("plist: bad date '" .. s .. "'", 0)
  end
  return t
end

---------------------------------------------------------------------------------------------------- base64
local b64chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
local enc12 = {} -- 12-bit value -> two base64 chars
for i = 0, 4095 do
  local a, b = rshift(i, 6) + 1, band(i, 63) + 1
  enc12[i] = sub(b64chars, a, a) .. sub(b64chars, b, b)
end
local dec = ffi.new("int16_t[256]", -1)
for i = 0, 255 do dec[i] = -1 end
for i = 1, 64 do dec[byte(b64chars, i)] = i - 1 end
dec[byte("-")] = 62; dec[byte("_")] = 63

local function b64encode(s)
  local out, n, len = {}, 0, #s
  local full = len - len % 3
  for i = 1, full, 3 do
    local a, b, c = byte(s, i, i + 2)
    local v = a * 65536 + b * 256 + c
    n = n + 1; out[n] = enc12[rshift(v, 12)] .. enc12[band(v, 4095)]
  end
  local r = len - full
  if r == 1 then
    local a = byte(s, len)
    n = n + 1; out[n] = sub(enc12[a * 16], 1, 2) .. "=="
  elseif r == 2 then
    local a, b = byte(s, len - 1, len)
    local v = a * 1024 + b * 4
    n = n + 1; out[n] = enc12[rshift(v, 6)] .. sub(b64chars, band(v, 63) + 1, band(v, 63) + 1) .. "="
  end
  return concat(out)
end
M.base64_encode = b64encode

local function b64decode(s)
  local len = #s
  local p = ffi.cast("const uint8_t *", s)
  local out = ffi.new("uint8_t[?]", floor(len * 3 / 4) + 3)
  local o, acc, bits = 0, 0, 0
  for i = 0, len - 1 do
    local v = dec[p[i]]
    if v >= 0 then
      acc = bor(lshift(band(acc, 0xffff), 6), v)
      bits = bits + 6
      if bits >= 8 then
        bits = bits - 8
        out[o] = band(rshift(acc, bits), 255)
        o = o + 1
      end
    else
      local c = p[i]
      if c == 61 then break end -- '='
      if c ~= 32 and c ~= 9 and c ~= 10 and c ~= 13 then error("plist: bad base64 in <data>", 0) end
    end
  end
  return ffi.string(out, o)
end
M.base64_decode = b64decode

---------------------------------------------------------------------------------------------------- UTF-8 / UTF-16
local function utf8_char(cp)
  if cp < 0x80 then return char(cp) end
  if cp < 0x800 then return char(0xC0 + rshift(cp, 6), 0x80 + band(cp, 63)) end
  if cp < 0x10000 then return char(0xE0 + rshift(cp, 12), 0x80 + band(rshift(cp, 6), 63), 0x80 + band(cp, 63)) end
  return char(0xF0 + rshift(cp, 18), 0x80 + band(rshift(cp, 12), 63), 0x80 + band(rshift(cp, 6), 63), 0x80 + band(cp, 63))
end

-- n UTF-16BE code units at p -> UTF-8 string
local function utf16be_to_utf8(p, n)
  local out, k, i = {}, 0, 0
  while i < n do
    local u = p[2 * i] * 256 + p[2 * i + 1]
    i = i + 1
    if u >= 0xD800 and u <= 0xDBFF and i < n then
      local l = p[2 * i] * 256 + p[2 * i + 1]
      if l >= 0xDC00 and l <= 0xDFFF then
        u = 0x10000 + (u - 0xD800) * 1024 + (l - 0xDC00)
        i = i + 1
      end
    end
    k = k + 1; out[k] = utf8_char(u)
  end
  return concat(out)
end

-- UTF-8 string -> UTF-16BE bytes, number of code units
local function utf8_to_utf16be(s)
  local out, k, i, len = {}, 0, 1, #s
  while i <= len do
    local c = byte(s, i)
    local cp, n
    if c < 0x80 then cp, n = c, 1
    elseif c >= 0xF0 then cp, n = band(c, 7), 4
    elseif c >= 0xE0 then cp, n = band(c, 15), 3
    elseif c >= 0xC0 then cp, n = band(c, 31), 2
    else cp, n = 0xFFFD, 1 end
    for j = 1, n - 1 do
      local cc = byte(s, i + j)
      if not cc or band(cc, 0xC0) ~= 0x80 then cp, n = 0xFFFD, j; break end
      cp = cp * 64 + band(cc, 63)
    end
    i = i + n
    if cp >= 0x10000 then
      cp = cp - 0x10000
      local hi, lo = 0xD800 + rshift(cp, 10), 0xDC00 + band(cp, 1023)
      k = k + 1; out[k] = char(rshift(hi, 8), band(hi, 255), rshift(lo, 8), band(lo, 255))
    else
      k = k + 1; out[k] = char(rshift(cp, 8), band(cp, 255))
    end
  end
  local r = concat(out)
  return r, #r / 2
end

---------------------------------------------------------------------------------------------------- integers
local int64_t, uint64_t = ffi.typeof("int64_t"), ffi.typeof("uint64_t")
local INT64_MAX = ffi.new(uint64_t, 0x7fffffffffffffffLL)

local function norm_int(v) -- int64/uint64 cdata -> plain number when exact
  if ffi.istype(uint64_t, v) then
    if v <= 9007199254740992ULL then return tonumber(v) end
    return v
  end
  if v >= -9007199254740992LL and v <= 9007199254740992LL then return tonumber(v) end
  return v
end

local function parse_integer(s)
  s = s:match("^%s*(.-)%s*$")
  local neg, body = s:match("^([+-]?)(.*)$")
  local base, digits = 10, body
  if body:match("^0[xX]") then base, digits = 16, body:sub(3) end
  if digits == "" or not digits:match(base == 10 and "^%d+$" or "^%x+$") then
    error("plist: bad integer '" .. s .. "'", 0)
  end
  local v = ffi.new(uint64_t, 0)
  for i = 1, #digits do
    local d = tonumber(sub(digits, i, i), 16)
    local nv = v * base + d
    if (nv - d) / base ~= v then error("plist: integer '" .. s .. "' out of range", 0) end
    v = nv
  end
  if neg == "-" then
    if v > INT64_MAX + 1 then error("plist: integer '" .. s .. "' out of range", 0) end
    return norm_int(-ffi.cast(int64_t, v))
  end
  if v > INT64_MAX then return norm_int(v) end
  return norm_int(ffi.cast(int64_t, v))
end

local function int_string(v)
  if type(v) == "number" then return string.format("%.0f", v) end
  return (tostring(v):gsub("U?LL$", ""))
end

local function parse_real(s)
  s = s:match("^%s*(.-)%s*$")
  local l = s:lower()
  if l == "nan" then return 0 / 0 end
  if l == "inf" or l == "+inf" or l == "infinity" or l == "+infinity" then return math.huge end
  if l == "-inf" or l == "-infinity" then return -math.huge end
  local x = tonumber(s)
  if not x then error("plist: bad real '" .. s .. "'", 0) end
  return x
end

local function real_string(x)
  if x ~= x then return "nan" end
  if x == math.huge then return "+infinity" end
  if x == -math.huge then return "-infinity" end
  return string.format("%.17g", x)
end

---------------------------------------------------------------------------------------------------- XML decode
local entities = { amp = "&", lt = "<", gt = ">", quot = '"', apos = "'" }
local function entity(name)
  local e = entities[name]
  if e then return e end
  local cp
  if name:sub(1, 2) == "#x" or name:sub(1, 2) == "#X" then cp = tonumber(name:sub(3), 16)
  elseif name:sub(1, 1) == "#" then cp = tonumber(name:sub(2)) end
  if not cp then error("plist: unknown entity &" .. name .. ";", 0) end
  return utf8_char(cp)
end
local function unescape(s)
  if not find(s, "&", 1, true) then return s end
  return (s:gsub("&(#?[%w]+);", entity))
end

local function xml_decode(s, opts)
  local real_objects = opts and opts.real_objects
  local pos = 1

  local function fail(msg)
    local line = 1
    for _ in s:sub(1, pos):gmatch("\n") do line = line + 1 end
    error("plist: " .. msg .. " at line " .. line, 0)
  end

  -- Skip whitespace, comments, processing instructions and DOCTYPE.
  local function skip()
    while true do
      pos = find(s, "[^ \t\r\n]", pos) or #s + 1
      if byte(s, pos) ~= 60 then return end
      local b2 = byte(s, pos + 1)
      if b2 == 33 then -- <!
        if sub(s, pos, pos + 3) == "<!--" then
          local e = find(s, "-->", pos + 4, true) or fail("unterminated comment")
          pos = e + 3
        elseif sub(s, pos, pos + 8) == "<!DOCTYPE" then
          local e = find(s, "[%[>]", pos) or fail("unterminated DOCTYPE")
          if byte(s, e) == 91 then e = find(s, "]", e, true) or fail("unterminated DOCTYPE"); e = find(s, ">", e, true) end
          pos = (e or fail("unterminated DOCTYPE")) + 1
        else
          return
        end
      elseif b2 == 63 then -- <?
        local e = find(s, "?>", pos + 2, true) or fail("unterminated <?")
        pos = e + 2
      else
        return
      end
    end
  end

  -- Read a tag at pos: name, is_closing, is_selfclosing.
  local function tag()
    skip()
    local _, e, close, name, selfc = find(s, "^<(/?)([%w_]+)[^>]-(/?)>", pos)
    if not e then fail("expected a tag") end
    pos = e + 1
    return name, close == "/", selfc == "/"
  end

  -- Text content up to </name>, with entities, CDATA and comments.
  local function text(name)
    local parts, n = nil, 0
    local first
    while true do
      local lt = find(s, "<", pos, true) or fail("unterminated <" .. name .. ">")
      local chunk = sub(s, pos, lt - 1)
      if sub(s, lt, lt + 8) == "<![CDATA[" then
        local e = find(s, "]]>", lt + 9, true) or fail("unterminated CDATA")
        parts = parts or {}
        n = n + 1; parts[n] = unescape(chunk)
        n = n + 1; parts[n] = sub(s, lt + 9, e - 1)
        pos = e + 3
      elseif sub(s, lt, lt + 3) == "<!--" then
        local e = find(s, "-->", lt + 4, true) or fail("unterminated comment")
        parts = parts or {}
        n = n + 1; parts[n] = unescape(chunk)
        pos = e + 3
      else
        local _, e = find(s, "^</" .. name .. "%s*>", lt)
        if not e then pos = lt; fail("expected </" .. name .. ">") end
        pos = e + 1
        if not parts then return unescape(chunk) end
        n = n + 1; parts[n] = unescape(chunk)
        first = concat(parts)
        return first
      end
    end
  end

  local value
  local function value_from(name, selfc)
    if name == "dict" then
      local d, keys, nk = setmetatable({}, M.dict_mt), {}, 0
      order[d] = keys
      if selfc then return d end
      while true do
        local tn, close, sc = tag()
        if close then
          if tn ~= "dict" then fail("expected </dict>") end
          return d
        end
        if tn ~= "key" then fail("expected <key> in <dict>, got <" .. tn .. ">") end
        local k = sc and "" or text("key")
        local vn, vclose, vsc = tag()
        if vclose then fail("missing value for key '" .. k .. "'") end
        local v = value_from(vn, vsc)
        if d[k] == nil then nk = nk + 1; keys[nk] = k end
        d[k] = v
      end
    elseif name == "array" then
      local a, n = setmetatable({}, M.array_mt), 0
      if selfc then return a end
      while true do
        local tn, close, sc = tag()
        if close then
          if tn ~= "array" then fail("expected </array>") end
          return a
        end
        n = n + 1; a[n] = value_from(tn, sc)
      end
    elseif name == "string" then
      return selfc and "" or text("string")
    elseif name == "integer" then
      if selfc then fail("empty <integer/>") end
      local ok, v = pcall(parse_integer, text("integer"))
      if not ok then fail(v:gsub("^plist: ", "")) end
      return v
    elseif name == "real" then
      if selfc then fail("empty <real/>") end
      local ok, v = pcall(parse_real, text("real"))
      if not ok then fail(v:gsub("^plist: ", "")) end
      return real_objects and M.real(v) or v
    elseif name == "true" or name == "false" then
      if not selfc then
        local tn, close = tag()
        if not close or tn ~= name then fail("expected </" .. name .. ">") end
      end
      return name == "true"
    elseif name == "date" then
      if selfc then fail("empty <date/>") end
      local ok, v = pcall(parse_date, text("date"))
      if not ok then fail(v:gsub("^plist: ", "")) end
      return M.date(v)
    elseif name == "data" then
      return M.data(selfc and "" or b64decode(text("data")))
    end
    fail("unknown tag <" .. name .. ">")
  end

  value = function()
    local name, close, selfc = tag()
    if close then fail("unexpected </" .. name .. ">") end
    return value_from(name, selfc)
  end

  local name, close, selfc = tag()
  local result
  if name == "plist" and not close then
    if selfc then return nil end
    skip()
    if sub(s, pos, pos + 1) == "</" then result = nil else result = value() end
    local tn, cl = tag()
    if tn ~= "plist" or not cl then fail("expected </plist>") end
  else
    result = value_from(name, selfc) -- bare value without <plist>
  end
  skip()
  if pos <= #s then fail("trailing content") end
  return result
end

---------------------------------------------------------------------------------------------------- binary decode
local f32, f64 = ffi.new("float[1]"), ffi.new("double[1]")
local u8x8 = ffi.cast("uint8_t *", f64)
local u8x4 = ffi.cast("uint8_t *", f32)
local little = ffi.abi("le")
local APPLE_EPOCH = 978307200 -- 2001-01-01T00:00:00Z

local function bin_decode(s, opts)
  local real_objects = opts and opts.real_objects
  local len = #s
  if len < 40 then error("plist: binary plist too short", 0) end
  local p = ffi.cast("const uint8_t *", s)

  local function uint(off, n) -- big-endian unsigned, n <= 8 bytes, returns number (cdata if > 2^53)
    if off < 0 or off + n > len then error("plist: read past end of binary plist", 0) end
    if n <= 6 then
      local v = 0
      for i = 0, n - 1 do v = v * 256 + p[off + i] end
      return v
    end
    local v = ffi.new(uint64_t, 0)
    for i = 0, n - 1 do v = v * 256 + p[off + i] end
    return norm_int(v)
  end

  local t = len - 32
  local offsize, refsize = p[t + 6], p[t + 7]
  local nobj, top, tbl = uint(t + 8, 8), uint(t + 16, 8), uint(t + 24, 8)
  if offsize < 1 or offsize > 8 or refsize < 1 or refsize > 8 or type(nobj) ~= "number" or type(tbl) ~= "number"
      or type(top) ~= "number" or top >= nobj or tbl + nobj * offsize > t or tbl < 8 then
    error("plist: bad binary plist trailer", 0)
  end

  local function offset_of(i)
    local o = uint(tbl + i * offsize, offsize)
    if type(o) ~= "number" or o < 8 or o >= tbl then error("plist: bad object offset", 0) end
    return o
  end

  local function double_at(off, n)
    if off + n > len then error("plist: read past end of binary plist", 0) end
    if n == 8 then
      for i = 0, 7 do u8x8[little and 7 - i or i] = p[off + i] end
      return f64[0]
    end
    for i = 0, 3 do u8x4[little and 3 - i or i] = p[off + i] end
    return f32[0]
  end

  local busy = {}
  local obj

  local function count(off, low) -- returns count, offset of payload
    if low ~= 15 then return low, off + 1 end
    local m = p[off + 1]
    if rshift(m, 4) ~= 1 then error("plist: bad length marker", 0) end
    local n = lshift(1, band(m, 15))
    local c = uint(off + 2, n)
    if type(c) ~= "number" then error("plist: bad length", 0) end
    return c, off + 2 + n
  end

  obj = function(i)
    if type(i) ~= "number" or i >= nobj then error("plist: bad object reference", 0) end
    local off = offset_of(i)
    local m = p[off]
    local hi, low = rshift(m, 4), band(m, 15)
    if hi == 0 then
      if m == 0x08 then return false elseif m == 0x09 then return true elseif m == 0x00 then return M.null end
      if m == 0x0F then return nil end
      error(string.format("plist: unknown marker 0x%02x", m), 0)
    elseif hi == 1 then
      local n = lshift(1, low)
      if n <= 4 then return uint(off + 1, n) end
      if n == 8 then
        local v = ffi.new(uint64_t, 0)
        for k = 1, 8 do v = v * 256 + p[off + k] end
        return norm_int(ffi.cast(int64_t, v))
      end
      if n == 16 then
        local h, l = ffi.new(uint64_t, 0), ffi.new(uint64_t, 0)
        for k = 1, 8 do h = h * 256 + p[off + k] end
        for k = 9, 16 do l = l * 256 + p[off + k] end
        if h == 0 then return norm_int(l) end
        if h == 0xffffffffffffffffULL and l >= 0x8000000000000000ULL then return norm_int(ffi.cast(int64_t, l)) end
        error("plist: 128-bit integer out of range", 0)
      end
      error("plist: bad integer size", 0)
    elseif hi == 2 then
      local x = double_at(off + 1, lshift(1, low))
      return real_objects and M.real(x) or x
    elseif hi == 3 then
      return M.date(double_at(off + 1, 8) + APPLE_EPOCH)
    elseif hi == 4 or hi == 5 or hi == 7 then
      local c, at = count(off, low)
      if at + c > tbl then error("plist: string/data past end", 0) end
      local str = ffi.string(p + at, c)
      return hi == 4 and M.data(str) or str
    elseif hi == 6 then
      local c, at = count(off, low)
      if at + 2 * c > tbl then error("plist: string past end", 0) end
      return utf16be_to_utf8(p + at, c)
    elseif hi == 8 then
      return M.uid(uint(off + 1, low + 1))
    elseif hi == 0xA or hi == 0xB or hi == 0xC or hi == 0xD then
      if busy[i] then error("plist: object cycle", 0) end
      busy[i] = true
      local c, at = count(off, low)
      local result
      if hi == 0xD then
        if at + 2 * c * refsize > tbl then error("plist: dict past end", 0) end
        local d, keys = setmetatable({}, M.dict_mt), {}
        local nk = 0
        for k = 0, c - 1 do
          local key = obj(uint(at + k * refsize, refsize))
          if type(key) ~= "string" then error("plist: dict key is not a string", 0) end
          local v = obj(uint(at + (c + k) * refsize, refsize))
          if d[key] == nil then nk = nk + 1; keys[nk] = key end
          d[key] = v
        end
        order[d] = keys
        result = d
      else
        if at + c * refsize > tbl then error("plist: array past end", 0) end
        local a = setmetatable({}, M.array_mt)
        for k = 0, c - 1 do a[k + 1] = obj(uint(at + k * refsize, refsize)) end
        result = a
      end
      busy[i] = nil
      return result
    end
    error(string.format("plist: unknown marker 0x%02x", m), 0)
  end

  return obj(top)
end

---------------------------------------------------------------------------------------------------- decode
function M.decode(bytes, opts)
  if type(bytes) ~= "string" then error("plist: decode expects a string", 2) end
  local ok, v
  if sub(bytes, 1, 6) == "bplist" then
    if sub(bytes, 7, 8) ~= "00" then error("plist: unsupported binary plist version " .. sub(bytes, 1, 8), 2) end
    ok, v = pcall(bin_decode, bytes, opts)
  else
    local s = bytes
    if sub(s, 1, 3) == "\239\187\191" then s = sub(s, 4) end -- UTF-8 BOM
    if not find(s, "^%s*<") then error("plist: not a property list (XML or bplist00)", 2) end
    ok, v = pcall(xml_decode, s, opts)
  end
  if not ok then error(v, 2) end
  return v
end

---------------------------------------------------------------------------------------------------- type helpers
local function is_int64(v) return type(v) == "cdata" and (ffi.istype(int64_t, v) or ffi.istype(uint64_t, v)) end

-- "dict" | "array" for a table that is neither a plist object nor tagged otherwise
local function container_kind(t)
  local mt = getmetatable(t)
  if mt == M.dict_mt then return "dict" end
  if mt == M.array_mt then return "array" end
  if next(t) == nil then return "dict" end
  local n, c = #t, 0
  for k in pairs(t) do
    if type(k) ~= "number" or k < 1 or k > n or k % 1 ~= 0 then return "dict" end
    c = c + 1
  end
  return c == n and "array" or "dict"
end

local function kind(v)
  local tv = type(v)
  if tv == "string" then return "string" end
  if tv == "boolean" then return "bool" end
  if tv == "number" then
    if v % 1 == 0 and v >= -2 ^ 63 and v < 2 ^ 63 then return "integer" end
    return "real"
  end
  if tv == "cdata" then
    if is_int64(v) then return "integer" end
    return "real" -- other numeric cdata
  end
  if tv == "table" then
    local mt = getmetatable(v)
    if mt == M.date_mt then return "date" end
    if mt == M.data_mt then return "data" end
    if mt == M.real_mt then return "realobj" end
    if mt == M.uid_mt then return "uid" end
    if v == M.null then return "null" end
    return container_kind(v)
  end
  error("plist: cannot encode a " .. tv, 0)
end

-- Keys of a dict in encode order.
local function sorted_keys(d)
  local ks = {}
  for k in pairs(d) do
    if type(k) ~= "string" then error("plist: dict key " .. tostring(k) .. " is not a string", 0) end
    ks[#ks + 1] = k
  end
  table.sort(ks)
  return ks
end

function M.keys(d)
  local doc = order[d]
  if not doc then return sorted_keys(d) end
  local ks, seen = {}, {}
  for _, k in ipairs(doc) do
    if d[k] ~= nil and not seen[k] then ks[#ks + 1] = k; seen[k] = true end
  end
  local extra = {}
  for k in pairs(d) do
    if type(k) ~= "string" then error("plist: dict key " .. tostring(k) .. " is not a string", 2) end
    if not seen[k] then extra[#extra + 1] = k end
  end
  table.sort(extra)
  for _, k in ipairs(extra) do ks[#ks + 1] = k end
  return ks
end

---------------------------------------------------------------------------------------------------- XML encode
local xml_esc = { ["&"] = "&amp;", ["<"] = "&lt;", [">"] = "&gt;" }
local function esc(s) return (s:gsub("[&<>]", xml_esc)) end

local tabs = setmetatable({}, { __index = function(t, n) local v = string.rep("\t", n); t[n] = v; return v end })

local function xml_encode(root, sort)
  local out, n = {}, 0
  local function put(s) n = n + 1; out[n] = s end
  local depth_guard = 0

  local function enc(v, ind)
    local k = kind(v)
    local t = tabs[ind]
    if k == "string" then
      put(t); put("<string>"); put(esc(v)); put("</string>\n")
    elseif k == "integer" then
      put(t); put("<integer>"); put(int_string(v)); put("</integer>\n")
    elseif k == "real" then
      put(t); put("<real>"); put(real_string(tonumber(v))); put("</real>\n")
    elseif k == "realobj" then
      put(t); put("<real>"); put(real_string(tonumber(v.value))); put("</real>\n")
    elseif k == "bool" then
      put(t); put(v and "<true/>\n" or "<false/>\n")
    elseif k == "date" then
      put(t); put("<date>"); put(iso8601(v.time)); put("</date>\n")
    elseif k == "data" then
      put(t); put("<data>\n")
      local b = b64encode(v.bytes)
      local width = 76 - 8 * math.min(ind, 8) -- plutil: indents count against a 76-column line
      for i = 1, #b, width do put(t); put(sub(b, i, i + width - 1)); put("\n") end
      put(t); put("</data>\n")
    elseif k == "uid" then
      put(t); put("<dict>\n"); put(tabs[ind + 1]); put("<key>CF$UID</key>\n")
      put(tabs[ind + 1]); put("<integer>"); put(int_string(v.value)); put("</integer>\n"); put(t); put("</dict>\n")
    elseif k == "null" then
      error("plist: plist.null cannot be written as XML", 0)
    else
      depth_guard = depth_guard + 1
      if depth_guard > 512 then error("plist: nesting too deep (cycle?)", 0) end
      if k == "array" then
        local len = #v
        if len == 0 then put(t); put("<array/>\n")
        else
          put(t); put("<array>\n")
          for i = 1, len do enc(v[i], ind + 1) end
          put(t); put("</array>\n")
        end
      else
        local ks = sort and sorted_keys(v) or M.keys(v)
        if #ks == 0 then put(t); put("<dict/>\n")
        else
          put(t); put("<dict>\n")
          local t1 = tabs[ind + 1]
          for _, key in ipairs(ks) do
            put(t1); put("<key>"); put(esc(key)); put("</key>\n")
            enc(v[key], ind + 1)
          end
          put(t); put("</dict>\n")
        end
      end
      depth_guard = depth_guard - 1
    end
  end

  put('<?xml version="1.0" encoding="UTF-8"?>\n' ..
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n' ..
    '<plist version="1.0">\n')
  enc(root, 0)
  put("</plist>\n")
  return concat(out)
end

---------------------------------------------------------------------------------------------------- binary encode
local function be(v, nbytes) -- non-negative number < 2^53 -> big-endian bytes
  local b = {}
  for i = nbytes, 1, -1 do
    b[i] = v % 256
    v = floor(v / 256)
  end
  return char(unpack(b))
end

local function be64(v) -- int64/uint64 cdata or number -> 8 big-endian bytes (two's complement)
  local x = ffi.new(uint64_t, 0)
  if type(v) == "number" then
    if v < 0 then x = ffi.cast(uint64_t, ffi.new(int64_t, v)) else x = ffi.new(uint64_t, v) end
  else
    x = ffi.cast(uint64_t, v)
  end
  local b = {}
  for i = 8, 1, -1 do
    b[i] = tonumber(band(x, 255ULL))
    x = rshift(x, 8)
  end
  return char(unpack(b))
end

local function double_be(x)
  f64[0] = x
  local b = {}
  for i = 0, 7 do b[i + 1] = u8x8[little and 7 - i or i] end
  return char(unpack(b))
end

local function bin_encode(root, sort)
  -- Pass 1: flatten into objects (0-based ids). Strings are shared; everything else written once per use.
  local objs, nobj = {}, 0
  local strings = {}
  local depth = 0

  local function add(v)
    local k = kind(v)
    if k == "string" then
      local id = strings[v]
      if id then return id end
      id = nobj; nobj = nobj + 1
      objs[id] = { "string", v }
      strings[v] = id
      return id
    end
    local id = nobj
    nobj = nobj + 1
    if k == "array" then
      depth = depth + 1
      if depth > 512 then error("plist: nesting too deep (cycle?)", 0) end
      local o = { "array" }
      objs[id] = o
      local refs = {}
      for i = 1, #v do refs[i] = add(v[i]) end
      o[2] = refs
      depth = depth - 1
    elseif k == "dict" then
      depth = depth + 1
      if depth > 512 then error("plist: nesting too deep (cycle?)", 0) end
      local o = { "dict" }
      objs[id] = o
      local ks = sort and sorted_keys(v) or M.keys(v)
      local krefs, vrefs = {}, {}
      for i, key in ipairs(ks) do krefs[i] = add(key) end
      for i, key in ipairs(ks) do vrefs[i] = add(v[key]) end
      o[2], o[3] = krefs, vrefs
      depth = depth - 1
    else
      objs[id] = { k, v }
    end
    return id
  end
  add(root)

  local refsize = nobj < 256 and 1 or nobj < 65536 and 2 or 4
  local function marker_count(hi, c)
    if c < 15 then return char(hi * 16 + c) end
    if c < 256 then return char(hi * 16 + 15, 0x10, c) end
    if c < 65536 then return char(hi * 16 + 15, 0x11) .. be(c, 2) end
    if c < 4294967296 then return char(hi * 16 + 15, 0x12) .. be(c, 4) end
    return char(hi * 16 + 15, 0x13) .. be64(c)
  end
  local function refs(list)
    local b = {}
    for i = 1, #list do b[i] = be(list[i], refsize) end
    return concat(b)
  end

  local out, n = { "bplist00" }, 1
  local offsets, pos = {}, 8
  for id = 0, nobj - 1 do
    local o = objs[id]
    local k, v = o[1], o[2]
    local s
    if k == "string" then
      if find(v, "[\128-\255]") then
        local u16, units = utf8_to_utf16be(v)
        s = marker_count(6, units) .. u16
      else
        s = marker_count(5, #v) .. v
      end
    elseif k == "integer" then
      if type(v) == "cdata" and ffi.istype(uint64_t, v) and v > INT64_MAX then
        s = "\020" .. string.rep("\0", 8) .. be64(v) -- 16-byte int, as CF writes unsigned values above INT64_MAX
      elseif v < 0 then
        s = "\019" .. be64(v)
      elseif v < 256 then s = "\016" .. char(tonumber(v))
      elseif v < 65536 then s = "\017" .. be(tonumber(v), 2)
      elseif v < 4294967296 then s = "\018" .. be(tonumber(v), 4)
      else s = "\019" .. be64(v) end
    elseif k == "real" then
      s = "\035" .. double_be(tonumber(v))
    elseif k == "realobj" then
      s = "\035" .. double_be(tonumber(v.value))
    elseif k == "bool" then
      s = v and "\009" or "\008"
    elseif k == "null" then
      s = "\0"
    elseif k == "date" then
      s = "\051" .. double_be(v.time - APPLE_EPOCH)
    elseif k == "data" then
      s = marker_count(4, #v.bytes) .. v.bytes
    elseif k == "uid" then
      local u = tonumber(v.value)
      local w = u < 256 and 1 or u < 65536 and 2 or u < 4294967296 and 4 or 8
      s = char(0x80 + w - 1) .. (w == 8 and be64(u) or be(u, w))
    elseif k == "array" then
      s = marker_count(10, #v) .. refs(v)
    elseif k == "dict" then
      s = marker_count(13, #v) .. refs(v) .. refs(o[3])
    end
    offsets[id + 1] = pos
    n = n + 1; out[n] = s
    pos = pos + #s
  end

  local tbl = pos
  local offsize = tbl < 256 and 1 or tbl < 65536 and 2 or tbl < 4294967296 and 4 or 8
  local ot = {}
  for i = 1, nobj do ot[i] = offsize == 8 and be64(offsets[i]) or be(offsets[i], offsize) end
  n = n + 1; out[n] = concat(ot)
  n = n + 1; out[n] = string.rep("\0", 6) .. char(offsize, refsize) .. be64(nobj) .. be64(0) .. be64(tbl)
  return concat(out)
end

---------------------------------------------------------------------------------------------------- encode / files
function M.encode(value, opts)
  opts = opts or {}
  local format = opts.format or "xml"
  local sort = opts.sort_keys ~= false
  local ok, r
  if format == "xml" or format == "xml1" then ok, r = pcall(xml_encode, value, sort)
  elseif format == "binary" or format == "binary1" then ok, r = pcall(bin_encode, value, sort)
  else error("plist: unknown format '" .. tostring(format) .. "'", 2) end
  if not ok then error(r, 2) end
  return r
end

function M.read(path, opts)
  local f, err = io.open(path, "rb")
  if not f then error("plist: " .. tostring(err), 2) end
  local bytes = f:read("*a")
  f:close()
  local ok, v = pcall(M.decode, bytes, opts)
  if not ok then error(tostring(v):gsub("^plist: ", "plist: " .. path .. ": "), 2) end
  return v
end

function M.write(path, value, opts)
  local ok, bytes = pcall(M.encode, value, opts)
  if not ok then error(bytes, 2) end
  local tmp = string.format("%s.tmp.%d.%d", path, os.time(), math.random(1, 1e9))
  local f, err = io.open(tmp, "wb")
  if not f then error("plist: " .. tostring(err), 2) end
  local wok, werr = f:write(bytes)
  f:close()
  if not wok then os.remove(tmp); error("plist: " .. tostring(werr), 2) end
  local rok, rerr = os.rename(tmp, path)
  if not rok then os.remove(tmp); error("plist: " .. tostring(rerr), 2) end
  return true
end

---------------------------------------------------------------------------------------------------- paths
local function split_path(path)
  if type(path) ~= "string" then error("plist: path must be a string", 3) end
  local segs = {}
  path = path:gsub("^:", "")
  if path == "" then return segs end
  for seg in (path .. ":"):gmatch("(.-):") do segs[#segs + 1] = seg end
  return segs
end

local function is_array(t) return type(t) == "table" and kind(t) == "array" end
local function is_container(t)
  if type(t) ~= "table" then return false end
  local mt = getmetatable(t)
  return mt == nil or mt == M.dict_mt or mt == M.array_mt
end

local function index_of(c, seg)
  if is_array(c) or (getmetatable(c) == M.array_mt) then
    local i = tonumber(seg)
    if not i or i % 1 ~= 0 or i < 0 then return nil, true end
    return i + 1, true
  end
  return seg, false
end

-- plist.get(value, "Key:Sub:0") -> value or nil. Leading ":" allowed (PlistBuddy style). "" returns value.
function M.get(value, path)
  local cur = value
  for _, seg in ipairs(split_path(path)) do
    if not is_container(cur) then return nil end
    local k = index_of(cur, seg)
    if k == nil then return nil end
    cur = cur[k]
    if cur == nil then return nil end
  end
  return cur
end

-- plist.set(value, "Key:Sub", v). Missing intermediate dicts are created. Array index == length appends.
-- v == nil deletes the entry (removing it from an array shifts later items).
function M.set(value, path, v)
  local segs = split_path(path)
  if #segs == 0 then error("plist: empty path", 2) end
  local cur = value
  for i = 1, #segs do
    if not is_container(cur) then error("plist: '" .. concat(segs, ":", 1, i - 1) .. "' is not a dict or array", 2) end
    local seg = segs[i]
    local k, arr = index_of(cur, seg)
    if k == nil then error("plist: '" .. seg .. "' is not an array index", 2) end
    if arr and k > #cur + 1 then error("plist: index " .. seg .. " out of range", 2) end
    if i == #segs then
      if arr then
        if v == nil then table.remove(cur, k) else cur[k] = v end
      else
        if v ~= nil and cur[k] == nil and order[cur] then table.insert(order[cur], k) end
        cur[k] = v
      end
      return v
    end
    local nxt = cur[k]
    if nxt == nil then
      nxt = M.dict()
      if not arr and order[cur] then table.insert(order[cur], k) end
      cur[k] = nxt
    end
    cur = nxt
  end
end

return M
