-- Files and directories for LuaJIT over FFI (libc): no shell, no `io.popen("test -d ...")`, which costs 6-9 ms each.
--   local fs = require("fs")
--   fs.stat(p) / fs.lstat(p)   -> { type = "file"|"dir"|"link"|"other", mode, size, mtime, atime, ctime, ino, nlink,
--                                   uid, gid } or nil, err      (mode is the permission bits, e.g. 493 for 0755)
--   fs.exists(p), fs.isdir(p), fs.isfile(p), fs.islink(p)
--   fs.list(dir)               -> sorted names (no "." or "..")
--   fs.walk(root, { prune = function(path, name, st) return true to skip a dir end, follow = false })
--                              -> iterator of path, st (depth first, sorted, root itself not included)
--   fs.find(root, "%.lua$")    -> list of paths whose name matches a Lua pattern (files only)
--   fs.mkdir(p, mode), fs.mkdir_p(p, mode), fs.rmdir(p), fs.remove(p), fs.rm_rf(p) (does not follow links)
--   fs.rename(a, b), fs.symlink(target, link), fs.readlink(p), fs.realpath(p), fs.chmod(p, mode)
--   fs.utime(p, mtime[, atime])
--   fs.mkdtemp([prefix])       -> new private directory (under $TMPDIR)
--   fs.read(p), fs.write(p, data, { atomic = true, mode = 420 }), fs.append(p, data)
--   fs.copy(src, dst)          -> on macOS a copy-on-write clone when it can (like `cp -c`), keeping mode and times
--   fs.cwd(), fs.chdir(p)
--   fs.join(a, b, ...), fs.dirname(p), fs.basename(p), fs.ext(p), fs.abspath(p)
-- Functions that can fail return nil, err (err includes the path and strerror); *_p and rm_rf raise nothing either.
local ffi = require("ffi")
local C = ffi.C
local M = {}

local OSX = ffi.os == "OSX"
local x64mac = OSX and ffi.arch == "x64"

if OSX then
  ffi.cdef([[
  struct fs_timespec { long tv_sec; long tv_nsec; };
  struct fs_stat {
    int32_t st_dev; uint16_t st_mode; uint16_t st_nlink; uint64_t st_ino; uint32_t st_uid; uint32_t st_gid;
    int32_t st_rdev; struct fs_timespec st_atim, st_mtim, st_ctim, st_birthtim;
    int64_t st_size; int64_t st_blocks; int32_t st_blksize; uint32_t st_flags; uint32_t st_gen; int32_t st_lspare;
    int64_t st_qspare[2];
  };
  struct fs_dirent { uint64_t d_ino; uint64_t d_seekoff; uint16_t d_reclen; uint16_t d_namlen; uint8_t d_type;
                     char d_name[1024]; };
  int fs_stat(const char *p, struct fs_stat *s) asm("stat]] .. (x64mac and "$INODE64" or "") .. [[");
  int fs_lstat(const char *p, struct fs_stat *s) asm("lstat]] .. (x64mac and "$INODE64" or "") .. [[");
  void *fs_opendir(const char *p) asm("opendir]] .. (x64mac and "$INODE64" or "") .. [[");
  struct fs_dirent *fs_readdir(void *d) asm("readdir]] .. (x64mac and "$INODE64" or "") .. [[");
  int copyfile(const char *from, const char *to, void *state, uint32_t flags);
  ]])
elseif ffi.arch == "x64" then
  ffi.cdef [[
  struct fs_timespec { long tv_sec; long tv_nsec; };
  struct fs_stat {
    uint64_t st_dev; uint64_t st_ino; uint64_t st_nlink; uint32_t st_mode; uint32_t st_uid; uint32_t st_gid;
    int pad0; uint64_t st_rdev; int64_t st_size; int64_t st_blksize; int64_t st_blocks;
    struct fs_timespec st_atim, st_mtim, st_ctim; long reserved[3];
  };
  ]]
else -- Linux generic layout (arm64, riscv64)
  ffi.cdef [[
  struct fs_timespec { long tv_sec; long tv_nsec; };
  struct fs_stat {
    uint64_t st_dev; uint64_t st_ino; uint32_t st_mode; uint32_t st_nlink; uint32_t st_uid; uint32_t st_gid;
    uint64_t st_rdev; uint64_t pad1; int64_t st_size; int32_t st_blksize; int pad2; int64_t st_blocks;
    struct fs_timespec st_atim, st_mtim, st_ctim; int unused[2];
  };
  ]]
end
if not OSX then
  ffi.cdef [[
  struct fs_dirent { uint64_t d_ino; int64_t d_off; uint16_t d_reclen; uint8_t d_type; char d_name[256]; };
  int fs_stat(const char *p, struct fs_stat *s) asm("stat");
  int fs_lstat(const char *p, struct fs_stat *s) asm("lstat");
  void *fs_opendir(const char *p) asm("opendir");
  struct fs_dirent *fs_readdir(void *d) asm("readdir");
  ]]
end
ffi.cdef(OSX and "typedef uint16_t fs_mode_t;" or "typedef uint32_t fs_mode_t;")
ffi.cdef [[
int closedir(void *d);
int mkdir(const char *p, fs_mode_t mode);
int rmdir(const char *p);
int unlink(const char *p);
int rename(const char *a, const char *b);
int symlink(const char *target, const char *link);
long readlink(const char *p, char *buf, size_t n);
char *realpath(const char *p, char *resolved);
int chmod(const char *p, fs_mode_t mode);
char *mkdtemp(char *tmpl);
char *getcwd(char *buf, size_t n);
int chdir(const char *p);
char *strerror(int e);
void free(void *p);
struct fs_timeval { long tv_sec; int32_t tv_usec; };
int utimes(const char *p, const struct fs_timeval t[2]);
]]

local S_IFMT, S_IFDIR, S_IFREG, S_IFLNK = 0xF000, 0x4000, 0x8000, 0xA000

local function err(what, p)
  local e = ffi.errno()
  return nil, string.format("%s %s: %s", what, p, ffi.string(C.strerror(e))), e
end
M.errno_message = function() return ffi.string(C.strerror(ffi.errno())) end

local stbuf = ffi.new("struct fs_stat")
local function tostat(s)
  local fmt = bit.band(s.st_mode, S_IFMT)
  return {
    type = fmt == S_IFDIR and "dir" or fmt == S_IFREG and "file" or fmt == S_IFLNK and "link" or "other",
    mode = bit.band(s.st_mode, 0xFFF),
    size = tonumber(s.st_size),
    mtime = tonumber(s.st_mtim.tv_sec) + tonumber(s.st_mtim.tv_nsec) / 1e9,
    atime = tonumber(s.st_atim.tv_sec) + tonumber(s.st_atim.tv_nsec) / 1e9,
    ctime = tonumber(s.st_ctim.tv_sec) + tonumber(s.st_ctim.tv_nsec) / 1e9,
    ino = tonumber(s.st_ino), nlink = tonumber(s.st_nlink), uid = tonumber(s.st_uid), gid = tonumber(s.st_gid),
  }
end

function M.stat(p)
  if C.fs_stat(p, stbuf) ~= 0 then return err("stat", p) end
  return tostat(stbuf)
end
function M.lstat(p)
  if C.fs_lstat(p, stbuf) ~= 0 then return err("lstat", p) end
  return tostat(stbuf)
end
local function fmt_of(p, l)
  if (l and C.fs_lstat(p, stbuf) or C.fs_stat(p, stbuf)) ~= 0 then return nil end
  return bit.band(stbuf.st_mode, S_IFMT)
end
function M.exists(p) return C.fs_lstat(p, stbuf) == 0 end
function M.isdir(p) return fmt_of(p) == S_IFDIR end
function M.isfile(p) return fmt_of(p) == S_IFREG end
function M.islink(p) return fmt_of(p, true) == S_IFLNK end

function M.list(dir)
  local d = C.fs_opendir(dir)
  if d == nil then return err("opendir", dir) end
  local names = {}
  while true do
    local e = C.fs_readdir(d)
    if e == nil then break end
    local name = ffi.string(e.d_name)
    if name ~= "." and name ~= ".." then names[#names + 1] = name end
  end
  C.closedir(d)
  table.sort(names)
  return names
end

function M.join(...)
  local out = {}
  for i = 1, select("#", ...) do
    local s = select(i, ...)
    if s and s ~= "" then
      if s:sub(1, 1) == "/" then out = {} end
      out[#out + 1] = s
    end
  end
  return (table.concat(out, "/"):gsub("/+", "/"))
end
function M.dirname(p)
  local d = p:gsub("/+$", ""):match("^(.*)/[^/]*$")
  if d == nil then return "." end
  return d == "" and "/" or d
end
function M.basename(p) return p:gsub("/+$", ""):match("([^/]*)$") end
function M.ext(p) return M.basename(p):match("^.+(%.[^.]+)$") or "" end

function M.walk(root, opts)
  opts = opts or {}
  local stack = { { root, M.list(root) or {}, 0 } }
  return function()
    while #stack > 0 do
      local top = stack[#stack]
      top[3] = top[3] + 1
      local name = top[2][top[3]]
      if name == nil then
        stack[#stack] = nil
      else
        local path = top[1] == "/" and "/" .. name or top[1] .. "/" .. name
        local st = opts.follow and M.stat(path) or M.lstat(path)
        if st then
          if st.type == "dir" and not (opts.prune and opts.prune(path, name, st)) then
            stack[#stack + 1] = { path, M.list(path) or {}, 0 }
          end
          return path, st
        end
      end
    end
  end
end

function M.find(root, pattern, opts)
  local out = {}
  for path, st in M.walk(root, opts) do
    if st.type == "file" and (not pattern or M.basename(path):match(pattern)) then out[#out + 1] = path end
  end
  return out
end

function M.mkdir(p, mode)
  if C.mkdir(p, mode or 493) ~= 0 then return err("mkdir", p) end
  return true
end
function M.mkdir_p(p, mode)
  if M.isdir(p) then return true end
  local parent = M.dirname(p)
  if parent ~= p and parent ~= "." and parent ~= "/" then
    local ok, e = M.mkdir_p(parent, mode)
    if not ok then return nil, e end
  end
  if C.mkdir(p, mode or 493) ~= 0 and not M.isdir(p) then return err("mkdir", p) end
  return true
end
function M.rmdir(p) if C.rmdir(p) ~= 0 then return err("rmdir", p) end return true end
function M.remove(p) if C.unlink(p) ~= 0 then return err("unlink", p) end return true end
function M.rm_rf(p)
  local st = M.lstat(p)
  if not st then return true end
  if st.type == "dir" then
    for _, name in ipairs(M.list(p) or {}) do
      local ok, e = M.rm_rf(p .. "/" .. name)
      if not ok then return nil, e end
    end
    return M.rmdir(p)
  end
  return M.remove(p)
end
function M.rename(a, b) if C.rename(a, b) ~= 0 then return err("rename", a) end return true end
function M.symlink(target, link) if C.symlink(target, link) ~= 0 then return err("symlink", link) end return true end
function M.readlink(p)
  local buf = ffi.new("char[4096]")
  local n = C.readlink(p, buf, 4096)
  if n < 0 then return err("readlink", p) end
  return ffi.string(buf, n)
end
function M.realpath(p)
  local r = C.realpath(p, nil)
  if r == nil then return err("realpath", p) end
  local s = ffi.string(r)
  C.free(r)
  return s
end
function M.chmod(p, mode) if C.chmod(p, mode) ~= 0 then return err("chmod", p) end return true end
function M.utime(p, mtime, atime)
  local t = ffi.new("struct fs_timeval[2]")
  atime = atime or mtime
  t[0].tv_sec = math.floor(atime); t[0].tv_usec = math.floor((atime % 1) * 1e6)
  t[1].tv_sec = math.floor(mtime); t[1].tv_usec = math.floor((mtime % 1) * 1e6)
  if C.utimes(p, t) ~= 0 then return err("utimes", p) end
  return true
end
function M.mkdtemp(prefix)
  local base = (os.getenv("TMPDIR") or "/tmp"):gsub("/+$", "")
  local tmpl = base .. "/" .. (prefix or "lua") .. ".XXXXXXXX"
  local buf = ffi.new("char[?]", #tmpl + 1, tmpl)
  if C.mkdtemp(buf) == nil then return err("mkdtemp", tmpl) end
  return ffi.string(buf)
end
function M.cwd()
  local buf = ffi.new("char[4096]")
  if C.getcwd(buf, 4096) == nil then return err("getcwd", ".") end
  return ffi.string(buf)
end
function M.chdir(p) if C.chdir(p) ~= 0 then return err("chdir", p) end return true end
function M.abspath(p) return p:sub(1, 1) == "/" and p or M.join(M.cwd(), p) end

function M.read(p)
  local f, e = io.open(p, "rb")
  if not f then return nil, e end
  local s = f:read("*a")
  f:close()
  return s
end
local function write(p, data, mode_s, opts)
  opts = opts or {}
  local target = p
  if opts.atomic then target = p .. ".tmp" .. tostring(os.time()) .. math.random(1e6) end
  local f, e = io.open(target, mode_s)
  if not f then return nil, e end
  local ok, we = f:write(data)
  f:close()
  if not ok then os.remove(target); return nil, we end
  if opts.mode then M.chmod(target, opts.mode) end
  if opts.atomic then
    local r, re = M.rename(target, p)
    if not r then os.remove(target); return nil, re end
  end
  return true
end
function M.write(p, data, opts) return write(p, data, "wb", opts) end
function M.append(p, data) return write(p, data, "ab") end

function M.copy(src, dst)
  if OSX then
    -- COPYFILE_ALL (data, mode, times, xattrs, ACLs) | COPYFILE_CLONE (APFS clone when possible)
    if C.copyfile(src, dst, nil, bit.bor(15, 0x01000000)) == 0 then return true end
    return err("copyfile", src)
  end
  local st, e = M.stat(src)
  if not st then return nil, e end
  local data, re = M.read(src)
  if not data then return nil, re end
  local ok, we = M.write(dst, data, { mode = st.mode })
  if not ok then return nil, we end
  M.utime(dst, st.mtime, st.atime)
  return true
end

return M
