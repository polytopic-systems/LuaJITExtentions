-- Read, write and extract ZIP archives for LuaJIT: store/deflate, Unix modes, symlinks, ZIP64, streaming.
--   local zip = require("zip")
--   local w = zip.writer()                              -- in memory; zip.writer(fh) streams into a file
--   w:dir("app", { mode = 493 })                         -- 0755; a trailing "/" is added
--   w:file("app/run.sh", "#!/bin/sh\n", { mode = 493, mtime = os.time(), method = "deflate", level = 6 })
--   w:symlink("app/latest", "run.sh")
--   w:file_from_path("app/big.bin", "/path/big.bin")         -- mode/mtime from disk; streamed if large
--   zip.add_tree(w, "build/App.app", { keep_parent = true, prefix = "" })   -- like ditto -c -k --keepParent
--   local bytes = w:finish()                             -- streaming writer: writes the central directory
--   for _, e in ipairs(zip.read(bytes)) do print(e.type, e.name, e.mode, e.size) end
--   local data = zip.read(bytes)[1]:data()               -- inflates and checks size and CRC
--   local list = zip.open("x.zip"); ...; list:close()   -- reads entries from the file on demand
--   zip.extract("x.zip" or bytes, "out", { appledouble = false })   -- like ditto -x -k / unzip
-- Also: zip.crc32(s [, crc]), zip.lstat(path), zip.is_appledouble(entry), entry:stream(fn) (chunked data).
-- Entries from read/open: { name, type = "file"|"dir"|"symlink", mode (permission bits), mtime, size, csize,
-- method = "store"|"deflate"|<number>, crc, flags, linkname (symlinks), data = function }.
-- Writer options: zip.writer([fh], { zip64 = true (force ZIP64 records), comment = "...", method, level }).
-- Entry options: mode, mtime, method, level, zip64. Deflated data that does not shrink is stored instead.
-- Unix modes and file types go in the external attributes (version made by 3 = Unix, like Info-ZIP and ditto),
-- mtimes in DOS fields plus the 0x5455 extended timestamp. Names with non-ASCII bytes get the UTF-8 flag.
-- Not handled: resource forks, extended attributes and ACLs (add_tree does not write them; ditto's AppleDouble
-- "._x"/__MACOSX entries are listed by read and skipped by extract), encryption, methods other than store/deflate,
-- multi-disk archives. Linux struct layouts (x86_64, arm64) are written but only macOS arm64 is tested. The streaming writer needs a
-- seekable file (headers of large files are patched in place). Deflate runs on one thread: LuaJIT has no threads
-- and zlib cannot be driven from another OS thread without a C shim.
local ffi = require("ffi")
local bit = require("bit")
local zlib = require("zlib") -- also declares z_stream and the zlib stream functions

local M = {}

local z = ffi.load(ffi.os == "Windows" and "zlib1" or "z")
pcall(ffi.cdef, "unsigned long crc32(unsigned long crc, const unsigned char *buf, unsigned int len);")

local floor = math.floor
local MAX16, MAX32 = 0xFFFF, 0xFFFFFFFF
local CHUNK = 1048576
local STREAM_MIN = 4 * 1048576 -- streaming writer: files above this are deflated chunk by chunk
local S_IFMT, S_IFDIR, S_IFREG, S_IFLNK = 0xF000, 0x4000, 0x8000, 0xA000
local TYPEBITS = { file = S_IFREG, dir = S_IFDIR, symlink = S_IFLNK }

---------------------------------------------------------------- binary helpers

local function u16(n) return string.char(n % 256, floor(n / 256) % 256) end
local function u32(n)
  n = n % 4294967296
  return string.char(n % 256, floor(n / 256) % 256, floor(n / 65536) % 256, floor(n / 16777216) % 256)
end
local function u64(n) return u32(n % 4294967296) .. u32(floor(n / 4294967296)) end

local function le(s, i, n)
  local v = 0
  for k = n - 1, 0, -1 do v = v * 256 + s:byte(i + k) end
  return v
end

local function crc32(s, crc)
  crc = crc or 0
  local p, n, off = ffi.cast("const unsigned char *", s), #s, 0
  while off < n do
    local len = math.min(n - off, 1073741824)
    crc = tonumber(z.crc32(crc, p + off, len))
    off = off + len
  end
  return crc
end
M.crc32 = crc32

local function dos_datetime(t)
  local d = os.date("*t", t)
  if d.year < 1980 then return 0, 33 end -- 1980-01-01 00:00
  if d.year > 2107 then return 0xBF7D, 0xFF9F end -- 2107-12-31 23:59:58
  return d.hour * 2048 + d.min * 32 + floor(d.sec / 2), (d.year - 1980) * 512 + d.month * 32 + d.day
end

local function from_dos(time, date)
  if date == 0 then return 0 end
  return os.time({ year = floor(date / 512) + 1980, month = floor(date / 32) % 16, day = date % 32,
    hour = floor(time / 2048), min = floor(time / 32) % 64, sec = (time % 32) * 2 })
end

local function ut_extra(mtime) return "UT" .. u16(5) .. "\1" .. u32(mtime) end

local function octal_mode(m, default)
  if m == nil then return default end
  if type(m) == "string" then m = tonumber(m, 8) end
  return m % 4096
end

-- Archive names: relative, "/"-separated, no "." or ".." parts. Returns the cleaned name or nil if empty.
local function clean_name(name, what)
  if type(name) ~= "string" then error("zip: " .. what .. " name must be a string", 3) end
  if name:find("%z") then error("zip: NUL in name '" .. name .. "'", 3) end
  if name:sub(1, 1) == "/" or name:find("^%a:") then error("zip: absolute name '" .. name .. "'", 3) end
  local parts = {}
  for comp in name:gmatch("[^/]+") do
    if comp == ".." then error("zip: '..' in name '" .. name .. "'", 3) end
    if comp ~= "." then parts[#parts + 1] = comp end
  end
  if #parts == 0 then return nil end
  return table.concat(parts, "/")
end

---------------------------------------------------------------- zlib streams

local function zstream(kind, level)
  local s = ffi.new("z_stream")
  local rc
  if kind == "deflate" then
    rc = z.deflateInit2_(s, level or 6, 8, -15, 8, 0, z.zlibVersion(), ffi.sizeof(s))
  else
    rc = z.inflateInit2_(s, -15, z.zlibVersion(), ffi.sizeof(s))
  end
  if rc ~= 0 then error("zip: zlib " .. kind .. " init failed (" .. rc .. ")", 3) end
  local endf = kind == "deflate" and z.deflateEnd or z.inflateEnd
  ffi.gc(s, endf)
  local buf = ffi.new("unsigned char[?]", CHUNK)
  local st = { done = false }
  -- feed(chunk, sink, finish): pushes input, calls sink(out) for each output piece.
  function st.feed(chunk, sink, finish)
    s.next_in, s.avail_in = ffi.cast("const unsigned char *", chunk), #chunk
    repeat
      s.next_out, s.avail_out = buf, CHUNK
      if kind == "deflate" then
        rc = z.deflate(s, finish and 4 or 0)
      else
        rc = z.inflate(s, 0)
      end
      if rc == 1 then
        st.done = true
      elseif rc ~= 0 and rc ~= -5 then
        local msg = s.msg ~= nil and ffi.string(s.msg) or ("code " .. rc)
        error("zip: " .. kind .. ": " .. msg, 0)
      end
      local n = CHUNK - s.avail_out
      if n > 0 then sink(ffi.string(buf, n)) end
    until st.done or (s.avail_in == 0 and s.avail_out ~= 0 and not finish)
    local _keep = chunk
  end
  function st.close()
    ffi.gc(s, nil)
    endf(s)
  end
  return st
end

---------------------------------------------------------------- file system (FFI)

local IS_OSX = ffi.os == "OSX"
local INODE64 = (IS_OSX and ffi.arch == "x64") and "$INODE64" or ""
local MODE_T = IS_OSX and "uint16_t" or "uint32_t"

if IS_OSX then
  ffi.cdef [[
  typedef struct { int64_t tv_sec; long tv_nsec; } zip_timespec;
  typedef struct {
    int32_t st_dev; uint16_t st_mode; uint16_t st_nlink; uint64_t st_ino; uint32_t st_uid, st_gid; int32_t st_rdev;
    zip_timespec st_atim, st_mtim, st_ctim, st_birthtim;
    int64_t st_size, st_blocks; int32_t st_blksize; uint32_t st_flags, st_gen; int32_t st_lspare;
    int64_t st_qspare[2];
  } zip_stat_t;
  typedef struct { uint64_t d_ino, d_seekoff; uint16_t d_reclen, d_namlen; uint8_t d_type; char d_name[1024]; } zip_dirent;
  ]]
elseif ffi.arch == "arm64" then
  ffi.cdef [[
  typedef struct { int64_t tv_sec; long tv_nsec; } zip_timespec;
  typedef struct {
    uint64_t st_dev, st_ino; uint32_t st_mode, st_nlink, st_uid, st_gid; uint64_t st_rdev, pad1;
    int64_t st_size; int32_t st_blksize, pad2; int64_t st_blocks; zip_timespec st_atim, st_mtim, st_ctim;
    uint32_t unused[2];
  } zip_stat_t;
  typedef struct { uint64_t d_ino; int64_t d_off; uint16_t d_reclen; uint8_t d_type; char d_name[256]; } zip_dirent;
  ]]
else -- Linux x86_64
  ffi.cdef [[
  typedef struct { int64_t tv_sec; long tv_nsec; } zip_timespec;
  typedef struct {
    uint64_t st_dev, st_ino, st_nlink; uint32_t st_mode, st_uid, st_gid; int32_t pad0; uint64_t st_rdev;
    int64_t st_size, st_blksize, st_blocks; zip_timespec st_atim, st_mtim, st_ctim; int64_t unused[3];
  } zip_stat_t;
  typedef struct { uint64_t d_ino; int64_t d_off; uint16_t d_reclen; uint8_t d_type; char d_name[256]; } zip_dirent;
  ]]
end

local fs_cdef = ([[
typedef struct zip_DIR zip_DIR;
zip_DIR *zip_opendir(const char *p) __asm__("opendir@S");
zip_dirent *zip_readdir(zip_DIR *d) __asm__("readdir@S");
int zip_closedir(zip_DIR *d) __asm__("closedir");
int zip_lstat(const char *p, zip_stat_t *st) __asm__("lstat@S");
int zip_lxstat(int ver, const char *p, zip_stat_t *st) __asm__("__lxstat");
long zip_readlink(const char *p, char *buf, size_t n) __asm__("readlink");
int zip_symlink(const char *target, const char *p) __asm__("symlink");
int zip_mkdir(const char *p, @M mode) __asm__("mkdir");
int zip_chmod(const char *p, @M mode) __asm__("chmod");
int zip_utimensat(int dirfd, const char *p, const zip_timespec ts[2], int flags) __asm__("utimensat");
int zip_open(const char *p, int flags, ...) __asm__("open");
long zip_write(int fd, const void *buf, size_t n) __asm__("write");
int zip_close(int fd) __asm__("close");
char *zip_strerror(int e) __asm__("strerror");
]]):gsub("@S", INODE64):gsub("@M", MODE_T)
ffi.cdef(fs_cdef)

local C = ffi.C
local AT_FDCWD = IS_OSX and -2 or -100
local AT_SYMLINK_NOFOLLOW = IS_OSX and 0x20 or 0x100
local O_WRONLY, O_CREAT, O_EXCL = 1, IS_OSX and 0x200 or 0x40, IS_OSX and 0x800 or 0x80

local function syserr() return ffi.string(C.zip_strerror(ffi.errno())) end

local has_lstat, lstat_fn = pcall(function() return C.zip_lstat end)
if not has_lstat then -- glibc < 2.33 only exports __lxstat
  local ver = ffi.arch == "x64" and 1 or 0
  lstat_fn = function(p, st) return C.zip_lxstat(ver, p, st) end
end

local stbuf = ffi.new("zip_stat_t")
local function lstat(path)
  if lstat_fn(path, stbuf) ~= 0 then return nil, syserr() end
  local mode = tonumber(stbuf.st_mode)
  return { fmt = bit.band(mode, S_IFMT), mode = mode % 4096, size = tonumber(stbuf.st_size),
    mtime = tonumber(stbuf.st_mtim.tv_sec) }
end
M.lstat = lstat

local function list_dir(path)
  local d = C.zip_opendir(path)
  if d == nil then error("zip: cannot open directory '" .. path .. "': " .. syserr(), 3) end
  local names = {}
  while true do
    local ent = C.zip_readdir(d)
    if ent == nil then break end
    local n = ffi.string(ent.d_name)
    if n ~= "." and n ~= ".." then names[#names + 1] = n end
  end
  C.zip_closedir(d)
  table.sort(names)
  return names
end

local function readlink(path)
  local buf = ffi.new("char[4096]")
  local n = C.zip_readlink(path, buf, 4096)
  if n < 0 then error("zip: readlink '" .. path .. "': " .. syserr(), 3) end
  return ffi.string(buf, n)
end

local function set_mtime(path, mtime)
  local ts = ffi.new("zip_timespec[2]")
  ts[0].tv_sec, ts[1].tv_sec = mtime, mtime
  C.zip_utimensat(AT_FDCWD, path, ts, AT_SYMLINK_NOFOLLOW)
end

---------------------------------------------------------------- writer

local Writer = {}
Writer.__index = Writer

function M.writer(fh, o)
  if fh ~= nil and not io.type(fh) then fh, o = nil, fh end
  o = o or {}
  return setmetatable({ fh = fh, parts = {}, offset = fh and fh:seek("cur") or 0, central = {}, count = 0,
    zip64 = o.zip64 or false, comment = o.comment or "", method = o.method, level = o.level }, Writer)
end

function Writer:_write(s)
  if self.fh then
    local ok, err = self.fh:write(s)
    if not ok then error("zip: write failed: " .. tostring(err), 3) end
  else
    self.parts[#self.parts + 1] = s
  end
  self.offset = self.offset + #s
end

-- e: name, kind, mode, mtime, method (0/8), crc, usize, csize, zip64 (local ZIP64 extra), force64
function Writer:_local(e)
  if self.done then error("zip: writer already finished", 3) end
  e.zip64 = e.zip64 or e.force64 or self.zip64 or e.usize >= MAX32 or e.csize >= MAX32
  e.offset = self.offset
  e.flags = e.name:find("[\128-\255]") and 0x800 or 0
  e.time, e.date = dos_datetime(e.mtime)
  e.needed = e.zip64 and 45 or ((e.method == 8 or e.kind == "dir") and 20 or 10)
  local extra, cs, us = ut_extra(e.mtime), e.csize, e.usize
  if e.zip64 then extra, cs, us = u16(1) .. u16(16) .. u64(e.usize) .. u64(e.csize) .. extra, MAX32, MAX32 end
  self:_write("PK\3\4" .. u16(e.needed) .. u16(e.flags) .. u16(e.method) .. u16(e.time) .. u16(e.date) ..
    u32(e.crc) .. u32(cs) .. u32(us) .. u16(#e.name) .. u16(#extra) .. e.name .. extra)
end

function Writer:_central(e)
  local force = self.zip64 or e.force64
  local z64, us, cs, off = {}, e.usize, e.csize, e.offset
  if force or us >= MAX32 then z64[#z64 + 1], us = u64(us), MAX32 end
  if force or cs >= MAX32 then z64[#z64 + 1], cs = u64(cs), MAX32 end
  if force or off >= MAX32 then z64[#z64 + 1], off = u64(off), MAX32 end
  local extra = ut_extra(e.mtime)
  if #z64 > 0 then
    local b = table.concat(z64)
    extra = u16(1) .. u16(#b) .. b .. extra
  end
  local needed = (#z64 > 0 or e.zip64) and 45 or e.needed
  local made = 0x0300 + (needed >= 45 and 45 or 20)
  local attr = (TYPEBITS[e.kind] + e.mode) * 65536 + (e.kind == "dir" and 0x10 or 0)
  self.central[#self.central + 1] = "PK\1\2" .. u16(made) .. u16(needed) .. u16(e.flags) .. u16(e.method) ..
      u16(e.time) .. u16(e.date) .. u32(e.crc) .. u32(cs) .. u32(us) .. u16(#e.name) .. u16(#extra) ..
      u16(0) .. u16(0) .. u16(0) .. u32(attr) .. u32(off) .. e.name .. extra
  self.count = self.count + 1
end

function Writer:_add(e, payload)
  self:_local(e)
  if #payload > 0 then self:_write(payload) end
  self:_central(e)
end

local function method_of(self, o)
  local m = o.method or self.method or "deflate"
  if m ~= "deflate" and m ~= "store" then error("zip: unknown method '" .. tostring(m) .. "'", 3) end
  return m
end

function Writer:file(name, data, o)
  o = o or {}
  name = clean_name(name, "file") or error("zip: empty file name", 2)
  if type(data) ~= "string" then error("zip: data for '" .. name .. "' must be a string", 2) end
  local payload, m = data, 0
  if method_of(self, o) == "deflate" and #data > 0 then
    local c = zlib.deflate(data, o.level or self.level or 6, -15)
    if #c < #data then payload, m = c, 8 end
  end
  self:_add({ name = name, kind = "file", mode = octal_mode(o.mode, 420), mtime = floor(o.mtime or os.time()),
    method = m, crc = crc32(data), usize = #data, csize = #payload, force64 = o.zip64 }, payload)
end

function Writer:dir(name, o)
  o = o or {}
  name = clean_name(name, "dir") or error("zip: empty dir name", 2)
  self:_add({ name = name .. "/", kind = "dir", mode = octal_mode(o.mode, 493), mtime = floor(o.mtime or os.time()),
    method = 0, crc = 0, usize = 0, csize = 0, force64 = o.zip64 }, "")
end

function Writer:symlink(name, target, o)
  o = o or {}
  name = clean_name(name, "symlink") or error("zip: empty symlink name", 2)
  if type(target) ~= "string" or target == "" then error("zip: symlink '" .. name .. "' needs a target", 2) end
  self:_add({ name = name, kind = "symlink", mode = octal_mode(o.mode, 493), mtime = floor(o.mtime or os.time()),
    method = 0, crc = crc32(target), usize = #target, csize = #target, force64 = o.zip64 }, target)
end

-- Add a file from disk. Streaming writers deflate big files chunk by chunk and patch the header afterwards.
function Writer:file_from_path(name, path, o)
  o = o or {}
  local st = lstat(path)
  if not st then error("zip: cannot stat '" .. path .. "'", 2) end
  local mode, mtime = octal_mode(o.mode, st.mode), floor(o.mtime or st.mtime)
  if not self.fh or st.size <= STREAM_MIN then
    local f, err = io.open(path, "rb")
    if not f then error("zip: " .. err, 2) end
    local data = f:read("*a") or ""
    f:close()
    return self:file(name, data, { mode = mode, mtime = mtime, method = o.method, level = o.level, zip64 = o.zip64 })
  end
  name = clean_name(name, "file") or error("zip: empty file name", 2)
  local f, err = io.open(path, "rb")
  if not f then error("zip: " .. err, 2) end
  local deflate = method_of(self, o) == "deflate"
  local e = { name = name, kind = "file", mode = mode, mtime = mtime, method = deflate and 8 or 0, crc = 0,
    usize = st.size, csize = 0, force64 = o.zip64, zip64 = st.size >= 0xFFFF0000 }
  self:_local(e)
  local start, crc, total = self.offset, 0, 0
  local ds = deflate and zstream("deflate", o.level or self.level)
  local sink = function(s) self:_write(s) end
  while true do
    local chunk = f:read(CHUNK)
    if not chunk then break end
    crc, total = crc32(chunk, crc), total + #chunk
    if ds then ds.feed(chunk, sink) else sink(chunk) end
  end
  f:close()
  if ds then ds.feed("", sink, true); ds.close() end
  e.crc, e.usize, e.csize = crc, total, self.offset - start
  if not e.zip64 and (e.usize >= MAX32 or e.csize >= MAX32) then
    error("zip: '" .. path .. "' grew past 4 GB while being read", 2)
  end
  local fh = self.fh
  fh:seek("set", e.offset + 14)
  fh:write(u32(crc))
  if e.zip64 then
    fh:seek("set", e.offset + 30 + #name + 4)
    fh:write(u64(e.usize) .. u64(e.csize))
  else
    fh:write(u32(e.csize) .. u32(e.usize))
  end
  fh:seek("set", self.offset)
  self:_central(e)
end

function Writer:finish()
  if self.done then error("zip: writer already finished", 2) end
  local cd_off = self.offset
  for i = 1, #self.central do self:_write(self.central[i]) end
  self.central = {}
  local cd_size, n = self.offset - cd_off, self.count
  local force = self.zip64
  local z64 = force or n >= MAX16 or cd_off >= MAX32 or cd_size >= MAX32
  if z64 then
    local rec = self.offset
    self:_write("PK\6\6" .. u64(44) .. u16(0x032D) .. u16(45) .. u32(0) .. u32(0) .. u64(n) .. u64(n) ..
      u64(cd_size) .. u64(cd_off))
    self:_write("PK\6\7" .. u32(0) .. u64(rec) .. u32(1))
  end
  local n16 = (force or n >= MAX16) and MAX16 or n
  local size32 = (force or cd_size >= MAX32) and MAX32 or cd_size
  local off32 = (force or cd_off >= MAX32) and MAX32 or cd_off
  self:_write("PK\5\6" .. u16(0) .. u16(0) .. u16(n16) .. u16(n16) .. u32(size32) .. u32(off32) ..
    u16(#self.comment) .. self.comment)
  self.done = true
  if self.fh then return self.offset end
  local out = table.concat(self.parts)
  self.parts = {}
  return out
end

-- Walk a directory (or add a single file/symlink) with real modes and mtimes, names sorted.
function M.add_tree(w, path, o)
  o = o or {}
  path = path:gsub("(.)/+$", "%1")
  local st = lstat(path)
  if not st then error("zip: cannot stat '" .. path .. "'", 2) end
  local prefix = o.prefix or ""
  if prefix ~= "" and prefix:sub(-1) ~= "/" then prefix = prefix .. "/" end
  local fopts = { method = o.method, level = o.level, zip64 = o.zip64 }
  local function add(fs, arc, s)
    if s.fmt == S_IFDIR then
      w:dir(arc, { mode = s.mode, mtime = s.mtime, zip64 = o.zip64 })
    elseif s.fmt == S_IFLNK then
      w:symlink(arc, readlink(fs), { mode = s.mode, mtime = s.mtime, zip64 = o.zip64 })
    elseif s.fmt == S_IFREG then
      fopts.mode, fopts.mtime = s.mode, s.mtime
      w:file_from_path(arc, fs, fopts)
    end -- sockets, fifos and devices are skipped
  end
  local function walk(fs, arcbase)
    for _, n in ipairs(list_dir(fs)) do
      local child = fs .. "/" .. n
      local s = lstat(child)
      if s then
        add(child, arcbase .. n, s)
        if s.fmt == S_IFDIR then walk(child, arcbase .. n .. "/") end
      end
    end
  end
  local keep = o.keep_parent ~= false
  if st.fmt ~= S_IFDIR or keep then
    local base = path:match("([^/]+)$") or path
    add(path, prefix .. base, st)
    if st.fmt == S_IFDIR then walk(path, prefix .. base .. "/") end
  else
    walk(path, prefix)
  end
  return w
end

---------------------------------------------------------------- reader

local Entry = {}
Entry.__index = Entry

-- Calls sink(piece) with the uncompressed data; checks size and CRC.
function Entry:stream(sink)
  if self.flags % 2 == 1 then error("zip: '" .. self.name .. "' is encrypted (not supported)", 2) end
  local src = self._src
  local h = src.read(self.offset, 30)
  if #h < 30 or h:sub(1, 4) ~= "PK\3\4" then error("zip: bad local header for '" .. self.name .. "'", 2) end
  local pos = self.offset + 30 + le(h, 27, 2) + le(h, 29, 2)
  local m = self._method
  if m ~= 0 and m ~= 8 then error("zip: '" .. self.name .. "' uses unsupported method " .. m, 2) end
  local crc, total = 0, 0
  local function out(s)
    crc, total = crc32(s, crc), total + #s
    sink(s)
  end
  local inf = m == 8 and zstream("inflate")
  local left = self.csize
  while left > 0 do
    local chunk = src.read(pos, math.min(left, CHUNK))
    if #chunk == 0 then break end
    pos, left = pos + #chunk, left - #chunk
    if inf then
      local ok, err = pcall(inf.feed, chunk, out)
      if not ok then inf.close(); error("zip: '" .. self.name .. "': " .. tostring(err), 2) end
      if inf.done then break end
    else
      out(chunk)
    end
  end
  if inf then
    local done = inf.done
    inf.close()
    if not done then error("zip: truncated deflate data in '" .. self.name .. "'", 2) end
  elseif left > 0 then
    error("zip: truncated data in '" .. self.name .. "'", 2)
  end
  if total ~= self.size then error("zip: size mismatch in '" .. self.name .. "'", 2) end
  if crc ~= self.crc then error("zip: CRC mismatch in '" .. self.name .. "'", 2) end
end

function Entry:data()
  local parts = {}
  self:stream(function(s) parts[#parts + 1] = s end)
  return table.concat(parts)
end

local List = {}
List.__index = List
function List:close()
  if self._fh then self._fh:close(); self._fh = nil end
end

local METHODS = { [0] = "store", [8] = "deflate" }

local function read_archive(src)
  local size = src.size
  if size < 22 then error("zip: not a zip archive (too short)", 3) end
  local tail_len = math.min(size, 65535 + 22)
  local tail_off = size - tail_len
  local tail = src.read(tail_off, tail_len)
  local p, best = 0, nil
  while true do
    p = tail:find("PK\5\6", p + 1, true)
    if not p then break end
    if p + 21 <= #tail then
      local clen = le(tail, p + 20, 2)
      if p + 21 + clen == #tail or not best then best = p end
    end
  end
  if not best then error("zip: end of central directory not found", 3) end
  p = best
  local eocd = tail_off + p - 1
  local n, cd_size, cd_off = le(tail, p + 10, 2), le(tail, p + 12, 4), le(tail, p + 16, 4)
  local comment = tail:sub(p + 22, p + 21 + le(tail, p + 20, 2))
  local cd_end = eocd
  if eocd >= 20 then
    local loc = src.read(eocd - 20, 20)
    if loc:sub(1, 4) == "PK\6\7" then
      local rec_off = le(loc, 9, 8)
      local rec = src.read(rec_off, 56)
      if rec:sub(1, 4) ~= "PK\6\6" then
        -- the archive may have bytes prepended; the record sits right before the locator
        rec_off = eocd - 20 - 56
        rec = rec_off >= 0 and src.read(rec_off, 56) or ""
        if rec:sub(1, 4) ~= "PK\6\6" then error("zip: bad ZIP64 end of central directory", 3) end
      end
      n, cd_size, cd_off = le(rec, 33, 8), le(rec, 41, 8), le(rec, 49, 8)
      cd_end = rec_off
    end
  end
  local delta = cd_end - (cd_off + cd_size) -- bytes prepended to the archive (e.g. a self-extractor stub)
  if delta < 0 then error("zip: central directory out of range", 3) end
  local cd = src.read(cd_off + delta, cd_size)
  local list = setmetatable({ comment = comment }, List)
  local pos = 1
  for _ = 1, n do
    if cd:sub(pos, pos + 3) ~= "PK\1\2" then error("zip: bad central directory entry", 3) end
    local made, flags, method = le(cd, pos + 4, 2), le(cd, pos + 8, 2), le(cd, pos + 10, 2)
    local time, date, crc = le(cd, pos + 12, 2), le(cd, pos + 14, 2), le(cd, pos + 16, 4)
    local csize, usize = le(cd, pos + 20, 4), le(cd, pos + 24, 4)
    local nlen, xlen, clen = le(cd, pos + 28, 2), le(cd, pos + 30, 2), le(cd, pos + 32, 2)
    local attr, off = le(cd, pos + 38, 4), le(cd, pos + 42, 4)
    local name = cd:sub(pos + 46, pos + 45 + nlen)
    local x, xend = pos + 46 + nlen, pos + 45 + nlen + xlen
    local mtime
    while x + 3 <= xend do
      local id, len = le(cd, x, 2), le(cd, x + 2, 2)
      local d = x + 4
      if id == 1 then
        if usize == MAX32 and d + 7 <= xend then usize, d = le(cd, d, 8), d + 8 end
        if csize == MAX32 and d + 7 <= xend then csize, d = le(cd, d, 8), d + 8 end
        if off == MAX32 and d + 7 <= xend then off = le(cd, d, 8) end
      elseif id == 0x5455 and len >= 5 and cd:byte(d) % 2 == 1 then
        mtime = le(cd, d + 1, 4)
        if mtime >= 2147483648 then mtime = mtime - 4294967296 end
      end
      x = x + 4 + len
    end
    pos = xend + 1 + clen
    local host, hi = floor(made / 256), floor(attr / 65536)
    local kind, mode
    if (host == 3 or host == 19) and hi ~= 0 then
      local fmt = hi - hi % 4096
      mode = hi % 4096
      kind = (fmt == S_IFLNK and "symlink") or ((fmt == S_IFDIR or name:sub(-1) == "/") and "dir") or "file"
    else
      kind = (name:sub(-1) == "/" or attr % 32 >= 16) and "dir" or "file"
      mode = kind == "dir" and 493 or 420
    end
    local e = setmetatable({ name = name, type = kind, mode = mode, mtime = mtime or from_dos(time, date),
      size = usize, csize = csize, method = METHODS[method] or method, _method = method, crc = crc, flags = flags,
      offset = off + delta, attr = attr, host = host, _src = src }, Entry)
    if kind == "symlink" then e.linkname = e:data() end
    list[#list + 1] = e
  end
  return list
end

function M.read(bytes)
  if type(bytes) ~= "string" then error("zip: read expects a string", 2) end
  return read_archive({ size = #bytes, read = function(off, n) return bytes:sub(off + 1, off + n) end })
end

function M.open(path)
  local fh, err = io.open(path, "rb")
  if not fh then error("zip: " .. err, 2) end
  local size = fh:seek("end")
  local src = { size = size, read = function(off, n)
    fh:seek("set", off)
    return fh:read(n) or ""
  end }
  local ok, list = pcall(read_archive, src)
  if not ok then fh:close(); error(list, 2) end
  list._fh = fh
  return list
end

---------------------------------------------------------------- extract

local function write_file(path, e)
  local fd = C.zip_open(path, O_WRONLY + O_CREAT + O_EXCL, ffi.new("int", 384))
  if fd < 0 then error("zip: cannot create '" .. path .. "': " .. syserr(), 0) end
  local ok, err = pcall(e.stream, e, function(s)
    local p, n, off = ffi.cast("const char *", s), #s, 0
    while off < n do
      local wr = C.zip_write(fd, p + off, n - off)
      if wr < 0 then error("zip: write '" .. path .. "': " .. syserr(), 0) end
      off = off + tonumber(wr)
    end
  end)
  C.zip_close(fd)
  if not ok then os.remove(path); error(err, 0) end
end

-- AppleDouble files (ditto stores extended attributes and resource forks as "._name" or under "__MACOSX/").
local function is_appledouble(e)
  if e.name:find("^__MACOSX/") then return true end
  if e.type ~= "file" or not e.name:find("^%._[^/]+$") and not e.name:find("/%._[^/]+$") or e.size < 26 then
    return false
  end
  local ok, d = pcall(e.data, e)
  return ok and d:sub(1, 4) == "\0\5\22\7"
end
M.is_appledouble = is_appledouble

-- Extracts into dest_dir. Refuses names that escape it and never writes through a symlink.
-- AppleDouble entries are skipped unless o.appledouble is true (they would be written as plain "._" files,
-- which breaks code signatures; ditto -x -k turns them back into xattrs, this module does not).
function M.extract(src, dest, o)
  o = o or {}
  local list, opened
  if type(src) == "table" then
    list = src
  elseif type(src) == "string" and src:find("\0", 1, true) then
    list = M.read(src)
  else
    list, opened = M.open(src), true
  end
  dest = dest:gsub("(.)/+$", "%1")
  local ok, err = pcall(function()
    if not lstat(dest) then
      local cur = dest:sub(1, 1) == "/" and "" or "."
      for comp in dest:gmatch("[^/]+") do
        cur = (cur == "" and "/" or cur .. "/") .. comp
        if not lstat(cur) and C.zip_mkdir(cur, 493) ~= 0 then
          error("zip: mkdir '" .. cur .. "': " .. syserr(), 0)
        end
      end
    end
    local okdir, dirs = {}, {}
    local function ensure_parents(rel)
      local cur = dest
      for comp in rel:gmatch("([^/]+)/") do
        cur = cur .. "/" .. comp
        if not okdir[cur] then
          local st = lstat(cur)
          if not st then
            if C.zip_mkdir(cur, 493) ~= 0 then error("zip: mkdir '" .. cur .. "': " .. syserr(), 0) end
          elseif st.fmt ~= S_IFDIR then
            error("zip: refusing to write '" .. rel .. "' through non-directory '" .. cur .. "'", 0)
          end
          okdir[cur] = true
        end
      end
    end
    for _, e in ipairs(list) do
      local rel = clean_name(e.name, "entry")
      if rel and not o.appledouble and is_appledouble(e) then rel = nil end
      if rel then
        ensure_parents(rel)
        local path = dest .. "/" .. rel
        local st = lstat(path)
        if e.type == "dir" then
          if st and st.fmt ~= S_IFDIR then os.remove(path); st = nil end
          if not st and C.zip_mkdir(path, 493) ~= 0 then error("zip: mkdir '" .. path .. "': " .. syserr(), 0) end
          okdir[path] = true
          dirs[#dirs + 1] = { path, e.mode, e.mtime }
        else
          if st then
            if st.fmt == S_IFDIR then error("zip: '" .. path .. "' already exists as a directory", 0) end
            os.remove(path)
          end
          okdir[path] = nil
          if e.type == "symlink" then
            if C.zip_symlink(e.linkname, path) ~= 0 then error("zip: symlink '" .. path .. "': " .. syserr(), 0) end
          else
            write_file(path, e)
            C.zip_chmod(path, e.mode)
          end
          set_mtime(path, e.mtime)
        end
      end
    end
    for i = #dirs, 1, -1 do -- deepest last-created first, after their contents are written
      C.zip_chmod(dirs[i][1], dirs[i][2])
      set_mtime(dirs[i][1], dirs[i][3])
    end
  end)
  if opened then list:close() end
  if not ok then error(err, 2) end
  return #list
end

return M
