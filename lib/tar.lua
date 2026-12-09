-- Read and write tar archives (ustar, with PAX headers for long names) in pure Lua.
--   local tar = require("tar")
--   local w = tar.writer()
--   w:dir("app", { mode = 493 })                        -- 0755
--   w:file("app/start.sh", "#!/bin/sh\n", { mode = 420, mtime = os.time() })
--   local bytes = w:finish()
--   for _, e in ipairs(tar.read(bytes)) do print(e.type, e.name, #(e.data or "")) end
-- Entries from tar.read: { name, type = "file"|"dir"|"symlink"|"other", mode, size, mtime, uid, gid,
-- linkname, data (files only) }. Owner defaults to 0/0 with empty user and group names.
local M = {}

local function octal(n, width)
  -- width - 1 digits then NUL, as GNU tar and Python write them.
  local s = string.format("%o", n)
  if #s > width - 1 then error("tar: value " .. n .. " too large for a " .. width .. "-byte field", 3) end
  return string.rep("0", width - 1 - #s) .. s .. "\0"
end

local function field(s, width)
  if #s > width then error("tar: '" .. s .. "' is longer than " .. width .. " bytes", 3) end
  return s .. string.rep("\0", width - #s)
end

local function pad512(n) return string.rep("\0", (512 - n % 512) % 512) end

-- Split a long path into ustar prefix (<=155) + name (<=100) at a "/". nil if it can't be done.
local function split_name(path)
  if #path <= 100 then return "", path end
  for i = math.min(#path - 1, 156), 1, -1 do
    if path:sub(i, i) == "/" then
      local pre, name = path:sub(1, i - 1), path:sub(i + 1)
      if #pre <= 155 and #name <= 100 and #name > 0 then return pre, name end
    end
  end
  return nil
end

local function header(name, typeflag, size, o)
  local prefix, short = split_name(name)
  if not prefix then prefix, short = "", name:sub(1, 100) end
  local h = field(short, 100) .. octal(o.mode, 8) .. octal(o.uid or 0, 8) .. octal(o.gid or 0, 8) ..
      octal(size, 12) .. octal(math.floor(o.mtime), 12) .. "        " .. typeflag ..
      field(o.linkname or "", 100) .. "ustar\0" .. "00" .. field(o.uname or "", 32) .. field(o.gname or "", 32) ..
      octal(0, 8) .. octal(0, 8) .. field(prefix, 155) .. string.rep("\0", 12)
  assert(#h == 512)
  local sum = 0
  for i = 1, 512 do sum = sum + h:byte(i) end
  return h:sub(1, 148) .. string.format("%06o", sum) .. "\0 " .. h:sub(157)
end

local function pax_record(key, value)
  local body = " " .. key .. "=" .. value .. "\n"
  local len = #body
  local total = len + #tostring(len)
  if #tostring(total) ~= #tostring(len) then total = len + #tostring(total) end
  return tostring(total) .. body
end

local Writer = {}
Writer.__index = Writer

function M.writer() return setmetatable({ parts = {} }, Writer) end

function Writer:_entry(name, typeflag, data, o)
  o = o or {}
  o.mode = o.mode or (typeflag == "5" and 493 or 420)
  o.mtime = o.mtime or os.time()
  if not split_name(name) or #(o.linkname or "") > 100 then
    local rec = pax_record("path", name)
    if o.linkname and #o.linkname > 100 then rec = rec .. pax_record("linkpath", o.linkname) end
    local pname = ("PaxHeader/" .. name:gsub("^.*/", "")):sub(1, 100)
    self.parts[#self.parts + 1] = header(pname, "x", #rec, { mode = 420, mtime = o.mtime })
    self.parts[#self.parts + 1] = rec .. pad512(#rec)
  end
  self.parts[#self.parts + 1] = header(name, typeflag, data and #data or 0, o)
  if data and #data > 0 then
    self.parts[#self.parts + 1] = data
    self.parts[#self.parts + 1] = pad512(#data)
  end
end

function Writer:file(name, data, o) self:_entry(name, "0", data, o) end
function Writer:dir(name, o) self:_entry(name:gsub("/*$", "") .. "/", "5", nil, o) end
function Writer:symlink(name, target, o)
  o = o or {}
  o.linkname = target
  o.mode = o.mode or 511
  self:_entry(name, "2", nil, o)
end

function Writer:finish()
  self.parts[#self.parts + 1] = string.rep("\0", 1024)
  return table.concat(self.parts)
end

local function cstr(s) return (s:gsub("%z.*$", "")) end
local function num(s)
  s = cstr(s):gsub("^%s+", ""):gsub("%s+$", "")
  return tonumber(s, 8) or 0
end

local TYPES = { ["0"] = "file", ["\0"] = "file", ["7"] = "file", ["5"] = "dir", ["2"] = "symlink" }

function M.read(bytes)
  local out, pos, pax, longname = {}, 1, nil, nil
  while pos + 511 <= #bytes do
    local h = bytes:sub(pos, pos + 511)
    if h == string.rep("\0", 512) then break end
    local sum = 0
    for i = 1, 512 do sum = sum + ((i >= 149 and i <= 156) and 32 or h:byte(i)) end
    if sum ~= num(h:sub(149, 156)) then error("tar: bad header checksum at offset " .. (pos - 1), 2) end
    local size = num(h:sub(125, 136))
    local typeflag = h:sub(157, 157)
    local data = bytes:sub(pos + 512, pos + 511 + size)
    pos = pos + 512 + size + (512 - size % 512) % 512
    if typeflag == "x" then
      pax = {}
      for _, k, v in data:gmatch("(%d+) ([^=]+)=([^\n]*)\n") do pax[k] = v end
    elseif typeflag == "g" then
      -- global PAX header: ignored
    elseif typeflag == "L" then
      longname = cstr(data)
    else
      local name = cstr(h:sub(1, 100))
      local prefix = h:sub(258, 263) == "ustar\0" and cstr(h:sub(346, 500)) or ""
      if prefix ~= "" then name = prefix .. "/" .. name end
      name = (pax and pax.path) or longname or name
      local e = { name = name, type = TYPES[typeflag] or "other", typeflag = typeflag, mode = num(h:sub(101, 108)),
        uid = num(h:sub(109, 116)), gid = num(h:sub(117, 124)), size = size, mtime = num(h:sub(137, 148)),
        linkname = (pax and pax.linkpath) or cstr(h:sub(158, 257)) }
      if e.type == "file" then e.data = data end
      out[#out + 1] = e
      pax, longname = nil, nil
    end
  end
  return out
end

return M
