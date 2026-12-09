-- gzip / zlib / raw deflate for LuaJIT over FFI, using the system zlib (libz).
--   local zlib = require("zlib")
--   local gz = zlib.gzip(data [, level])     -- gzip file bytes
--   local data = zlib.gunzip(gz)             -- also reads zlib streams and concatenated gzip members
--   zlib.deflate(data, level, window_bits) / zlib.inflate(data, window_bits) for other formats
--     window_bits: 15 zlib, -15 raw deflate, 31 gzip (deflate); 47 auto-detect gzip or zlib (inflate)
local ffi = require("ffi")

ffi.cdef [[
typedef struct z_stream_s {
  const unsigned char *next_in; unsigned int avail_in; unsigned long total_in;
  unsigned char *next_out; unsigned int avail_out; unsigned long total_out;
  const char *msg; void *state;
  void *zalloc; void *zfree; void *opaque;
  int data_type; unsigned long adler; unsigned long reserved;
} z_stream;
const char *zlibVersion(void);
int deflateInit2_(z_stream *s, int level, int method, int windowBits, int memLevel, int strategy,
                  const char *version, int stream_size);
int deflate(z_stream *s, int flush);
int deflateEnd(z_stream *s);
int inflateInit2_(z_stream *s, int windowBits, const char *version, int stream_size);
int inflate(z_stream *s, int flush);
int inflateEnd(z_stream *s);
int inflateReset(z_stream *s);
]]

local z = ffi.load(ffi.os == "Windows" and "zlib1" or "z")
local Z_OK, Z_STREAM_END, Z_FINISH, Z_NO_FLUSH, Z_BUF_ERROR = 0, 1, 4, 0, -5
local CHUNK = 262144

local M = {}

local function zerr(s, rc, what)
  local msg = s.msg ~= nil and ffi.string(s.msg) or ("code " .. rc)
  error("zlib " .. what .. ": " .. msg, 3)
end

function M.deflate(data, level, window_bits)
  local s = ffi.new("z_stream")
  local rc = z.deflateInit2_(s, level or 6, 8, window_bits or 15, 8, 0, z.zlibVersion(), ffi.sizeof(s))
  if rc ~= Z_OK then zerr(s, rc, "deflateInit") end
  local out, buf = {}, ffi.new("unsigned char[?]", CHUNK)
  s.next_in, s.avail_in = ffi.cast("const unsigned char *", data), #data
  repeat
    s.next_out, s.avail_out = buf, CHUNK
    rc = z.deflate(s, Z_FINISH)
    if rc ~= Z_OK and rc ~= Z_STREAM_END and rc ~= Z_BUF_ERROR then z.deflateEnd(s); zerr(s, rc, "deflate") end
    out[#out + 1] = ffi.string(buf, CHUNK - s.avail_out)
  until rc == Z_STREAM_END
  z.deflateEnd(s)
  local _keep = data
  return table.concat(out)
end

function M.inflate(data, window_bits)
  local s = ffi.new("z_stream")
  local rc = z.inflateInit2_(s, window_bits or 47, z.zlibVersion(), ffi.sizeof(s))
  if rc ~= Z_OK then zerr(s, rc, "inflateInit") end
  local out, buf = {}, ffi.new("unsigned char[?]", CHUNK)
  local base = ffi.cast("const unsigned char *", data)
  s.next_in, s.avail_in = base, #data
  while true do
    s.next_out, s.avail_out = buf, CHUNK
    rc = z.inflate(s, Z_NO_FLUSH)
    if rc ~= Z_OK and rc ~= Z_STREAM_END and not (rc == Z_BUF_ERROR and s.avail_in == 0) then
      z.inflateEnd(s); zerr(s, rc, "inflate")
    end
    out[#out + 1] = ffi.string(buf, CHUNK - s.avail_out)
    if rc == Z_STREAM_END then
      -- Another gzip member may follow (concatenated .gz files).
      if s.avail_in > 0 and (window_bits or 47) > 15 then
        z.inflateReset(s)
      else
        break
      end
    elseif s.avail_in == 0 and s.avail_out ~= 0 then
      z.inflateEnd(s)
      error("zlib inflate: truncated input", 2)
    end
  end
  z.inflateEnd(s)
  local _keep = data
  return table.concat(out)
end

function M.gzip(data, level) return M.deflate(data, level, 31) end
function M.gunzip(data) return M.inflate(data, 47) end

return M
