-- SHA-256 for LuaJIT over FFI: CommonCrypto on macOS (libSystem), libcrypto (OpenSSL) elsewhere.
--   local hash = require("hash")
--   hash.sha256("abc")              -> 32 raw bytes
--   hash.sha256_hex("abc")          -> "ba7816bf..."
--   hash.sha256_file("/path")       -> hex digest of a file, read in chunks
--   local h = hash.sha256_new(); h:update("a"); h:update("bc"); h:hex()
local ffi = require("ffi")

local M = {}
local lib, prefix
if ffi.os == "OSX" then
  ffi.cdef [[
  typedef struct { uint32_t count[2]; uint32_t hash[8]; uint32_t wbuf[16]; } CC_SHA256_CTX;
  int CC_SHA256_Init(CC_SHA256_CTX *c);
  int CC_SHA256_Update(CC_SHA256_CTX *c, const void *data, uint32_t len);
  int CC_SHA256_Final(unsigned char *md, CC_SHA256_CTX *c);
  ]]
  lib, prefix = ffi.C, "CC"
else
  ffi.cdef [[
  typedef struct { uint32_t h[8]; uint32_t Nl, Nh; uint32_t data[16]; unsigned int num, md_len; } SHA256_CTX;
  int SHA256_Init(SHA256_CTX *c);
  int SHA256_Update(SHA256_CTX *c, const void *data, size_t len);
  int SHA256_Final(unsigned char *md, SHA256_CTX *c);
  ]]
  lib, prefix = ffi.load("crypto"), "OpenSSL"
end

local CTX = prefix == "CC" and "CC_SHA256_CTX" or "SHA256_CTX"
local Init = prefix == "CC" and lib.CC_SHA256_Init or lib.SHA256_Init
local Update = prefix == "CC" and lib.CC_SHA256_Update or lib.SHA256_Update
local Final = prefix == "CC" and lib.CC_SHA256_Final or lib.SHA256_Final

local function tohex(s)
  return (s:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end
M.tohex = tohex

local Hasher = {}
Hasher.__index = Hasher

function M.sha256_new()
  local ctx = ffi.new(CTX)
  Init(ctx)
  return setmetatable({ ctx = ctx }, Hasher)
end

function Hasher:update(s)
  -- CommonCrypto takes a 32-bit length: feed big strings in 1 GB pieces.
  local n, off = #s, 0
  local p = ffi.cast("const char *", s)
  while n - off > 0 do
    local len = math.min(n - off, 2 ^ 30)
    Update(self.ctx, p + off, len)
    off = off + len
  end
  return self
end

function Hasher:digest()
  local md = ffi.new("unsigned char[32]")
  Final(md, self.ctx)
  return ffi.string(md, 32)
end

function Hasher:hex() return tohex(self:digest()) end

function M.sha256(s) return M.sha256_new():update(s):digest() end
function M.sha256_hex(s) return tohex(M.sha256(s)) end

function M.sha256_file(path)
  local f, err = io.open(path, "rb")
  if not f then error(err, 2) end
  local h = M.sha256_new()
  while true do
    local chunk = f:read(1048576)
    if not chunk then break end
    h:update(chunk)
  end
  f:close()
  return h:hex()
end

return M
