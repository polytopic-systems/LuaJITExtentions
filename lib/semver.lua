-- Version numbers for LuaJIT: Semantic Versioning 2.0 and Apple-style dotted builds (CFBundleVersion "1.4.1.138").
--   local semver = require("semver")
--   local v = semver.parse("1.4.0-beta.2+build.7")   -- { major=1, minor=4, patch=0, pre={"beta",2}, build="build.7" }
--   semver.compare("1.4.0-beta.2", "1.4.0")         -> -1   (also takes parsed versions)
--   semver.lt(a, b), semver.eq(a, b), semver.gt(a, b)
--   semver.bump("1.4.1", "minor")                   -> "1.5.0"   ("major" | "minor" | "patch" | "pre")
--   semver.satisfies("1.4.2", ">=1.4.0 <2.0.0")     -> true      (also ^1.4, ~1.4.1, 1.x, =, <, <=, >, >=, ||)
--   semver.max({ "1.2.0", "1.10.0", "1.9.9" })      -> "1.10.0"
--   semver.sort(list)                               -- in place, ascending
--   semver.compare_dotted("27.1", "27.0.3")         -> 1   (any number of numeric parts, missing parts are 0;
--                                                           what Sparkle and Xcode do for build numbers)
-- parse accepts a leading "v" and short forms ("1", "1.4"); strict = true rejects them.
local M = {}

local V = {}
V.__index = V

function V:__tostring()
  local s = string.format("%d.%d.%d", self.major, self.minor, self.patch)
  if #self.pre > 0 then
    local p = {}
    for i, x in ipairs(self.pre) do p[i] = tostring(x) end
    s = s .. "-" .. table.concat(p, ".")
  end
  if self.build then s = s .. "+" .. self.build end
  return s
end

local function num(s, what, text)
  if not s:match("^%d+$") then return nil, "semver: bad " .. what .. " in '" .. text .. "'" end
  if #s > 1 and s:sub(1, 1) == "0" then return nil, "semver: leading zero in '" .. text .. "'" end
  return tonumber(s)
end

function M.parse(text, strict)
  if getmetatable(text) == V then return text end
  if type(text) ~= "string" then return nil, "semver: not a string" end
  -- Fast path for a plain "1.4.0" (no leading zeros); everything else takes the full parse below.
  local ma, mi, pa = text:match("^(%d+)%.(%d+)%.(%d+)$")
  if ma and not ((#ma > 1 and ma:byte() == 48) or (#mi > 1 and mi:byte() == 48) or (#pa > 1 and pa:byte() == 48)) then
    return setmetatable({ major = tonumber(ma), minor = tonumber(mi), patch = tonumber(pa), pre = {} }, V)
  end
  local s = text:match("^%s*(.-)%s*$")
  if not strict then s = s:gsub("^[vV]", "") end
  local core, rest = s:match("^([%d%.]+)(.*)$")
  if not core then return nil, "semver: no version in '" .. text .. "'" end
  local parts = {}
  for p in (core .. "."):gmatch("([^.]*)%.") do parts[#parts + 1] = p end
  if #parts > 3 or (strict and #parts ~= 3) then return nil, "semver: need major.minor.patch in '" .. text .. "'" end
  local v = setmetatable({ pre = {} }, V)
  local err
  v.major, err = num(parts[1], "major", text); if not v.major then return nil, err end
  v.minor, err = num(parts[2] or "0", "minor", text); if not v.minor then return nil, err end
  v.patch, err = num(parts[3] or "0", "patch", text); if not v.patch then return nil, err end
  local pre, build = rest:match("^%-([0-9A-Za-z%-%.]+)(.*)$")
  if pre then rest = build end
  build = rest:match("^%+([0-9A-Za-z%-%.]+)$")
  if rest ~= "" and not build then return nil, "semver: junk after version in '" .. text .. "'" end
  if pre then
    for id in (pre .. "."):gmatch("([^.]*)%.") do
      if id == "" then return nil, "semver: empty pre-release identifier in '" .. text .. "'" end
      if id:match("^%d+$") then
        if #id > 1 and id:sub(1, 1) == "0" then return nil, "semver: leading zero in '" .. text .. "'" end
        v.pre[#v.pre + 1] = tonumber(id)
      else
        v.pre[#v.pre + 1] = id
      end
    end
  end
  v.build = build
  return v
end

local function must(x)
  local v, err = M.parse(x)
  if not v then error(err, 3) end
  return v
end

local function cmp(a, b) return a < b and -1 or (a > b and 1 or 0) end

local function compare_parsed(a, b)
  local c = cmp(a.major, b.major)
  if c == 0 then c = cmp(a.minor, b.minor) end
  if c == 0 then c = cmp(a.patch, b.patch) end
  if c ~= 0 then return c end
  -- A version without a pre-release ranks above one with it.
  if #a.pre == 0 or #b.pre == 0 then return cmp(#b.pre, #a.pre) end
  for i = 1, math.max(#a.pre, #b.pre) do
    local x, y = a.pre[i], b.pre[i]
    if x == nil then return -1 end
    if y == nil then return 1 end
    local tx, ty = type(x), type(y)
    if tx ~= ty then return tx == "number" and -1 or 1 end
    c = cmp(x, y)
    if c ~= 0 then return c end
  end
  return 0
end

function M.compare(a, b) return compare_parsed(must(a), must(b)) end

function M.lt(a, b) return M.compare(a, b) < 0 end
function M.le(a, b) return M.compare(a, b) <= 0 end
function M.gt(a, b) return M.compare(a, b) > 0 end
function M.ge(a, b) return M.compare(a, b) >= 0 end
function M.eq(a, b) return M.compare(a, b) == 0 end

function M.tostring(v) return tostring(must(v)) end

function M.bump(text, part, preid)
  local v = must(text)
  local n = setmetatable({ major = v.major, minor = v.minor, patch = v.patch, pre = {} }, V)
  if part == "major" then
    if not (#v.pre > 0 and v.minor == 0 and v.patch == 0) then n.major = v.major + 1 end
    n.minor, n.patch = 0, 0
  elseif part == "minor" then
    if not (#v.pre > 0 and v.patch == 0) then n.minor = v.minor + 1 end
    n.patch = 0
  elseif part == "patch" then
    if #v.pre == 0 then n.patch = v.patch + 1 end
  elseif part == "pre" then
    if #v.pre == 0 then
      n.patch = v.patch + 1
      n.pre = { preid or "beta", 1 }
    else
      for i, x in ipairs(v.pre) do n.pre[i] = x end
      if type(n.pre[#n.pre]) == "number" then n.pre[#n.pre] = n.pre[#n.pre] + 1 else n.pre[#n.pre + 1] = 1 end
    end
  else
    error("semver: bump part must be major, minor, patch or pre", 2)
  end
  return tostring(n)
end

-- Each entry is parsed once (not on every comparison); equal versions keep their order.
function M.sort(list)
  local n, parsed, key, order = #list, {}, {}, {}
  for i = 1, n do
    local v = must(list[i])
    parsed[i], order[i] = v, i
    -- Releases with parts under 2^16 sort by one number (exact in a double); the rest compare in full.
    if #v.pre == 0 and v.major < 65536 and v.minor < 65536 and v.patch < 65536 then
      key[i] = (v.major * 65536 + v.minor) * 65536 + v.patch
    end
  end
  table.sort(order, function(i, j)
    local ki, kj = key[i], key[j]
    if ki and kj then
      if ki ~= kj then return ki < kj end
      return i < j
    end
    local c = compare_parsed(parsed[i], parsed[j])
    if c ~= 0 then return c < 0 end
    return i < j
  end)
  local sorted = {}
  for k = 1, n do sorted[k] = list[order[k]] end
  for k = 1, n do list[k] = sorted[k] end
  return list
end

function M.max(list)
  local best, bestv
  for _, x in ipairs(list) do
    local v = must(x)
    if best == nil or compare_parsed(v, bestv) > 0 then best, bestv = x, v end
  end
  return best
end

function M.compare_dotted(a, b)
  local pa, pb = {}, {}
  for d in tostring(a):gmatch("%d+") do pa[#pa + 1] = tonumber(d) end
  for d in tostring(b):gmatch("%d+") do pb[#pb + 1] = tonumber(d) end
  for i = 1, math.max(#pa, #pb) do
    local c = cmp(pa[i] or 0, pb[i] or 0)
    if c ~= 0 then return c end
  end
  return 0
end

-- Ranges: a list of comparator sets joined by "||"; each set is space-separated comparators.
local function expand(tok)
  local op, ver = tok:match("^([<>=~^]*)(.+)$")
  local x = ver:gsub("^[vV]", "")
  local parts = {}
  for p in (x:match("^[^-+]*") .. "."):gmatch("([^.]*)%.") do parts[#parts + 1] = p end
  local wild = 0
  for i, p in ipairs(parts) do
    if p == "x" or p == "X" or p == "*" then wild = i; break end
  end
  local given = wild > 0 and wild - 1 or #parts
  local maj, min, pat = tonumber(parts[1]) or 0, tonumber(parts[2]) or 0, tonumber(parts[3]) or 0
  if op == "" or op == "=" then
    if given >= 3 then return { { "=", x } } end
    if given == 0 then return {} end
    local hi = given == 1 and (maj + 1) .. ".0.0-0" or maj .. "." .. (min + 1) .. ".0-0"
    return { { ">=", maj .. "." .. min .. ".0" }, { "<", hi } }
  elseif op == "^" then
    local lo = given >= 3 and x or maj .. "." .. min .. "." .. pat
    local hi
    if maj > 0 or given == 1 then hi = (maj + 1) .. ".0.0-0"
    elseif min > 0 or given == 2 then hi = "0." .. (min + 1) .. ".0-0"
    else hi = "0.0." .. (pat + 1) .. "-0" end
    return { { ">=", lo }, { "<", hi } }
  elseif op == "~" then
    local lo = given >= 3 and x or maj .. "." .. min .. "." .. pat
    local hi = given == 1 and (maj + 1) .. ".0.0-0" or maj .. "." .. (min + 1) .. ".0-0"
    return { { ">=", lo }, { "<", hi } }
  elseif op == ">" or op == "<=" then
    if given >= 3 then return { { op, x } } end
    local up = given == 1 and (maj + 1) .. ".0.0-0" or maj .. "." .. (min + 1) .. ".0-0"
    return { { op == ">" and ">=" or "<", up } }
  elseif op == ">=" or op == "<" then
    return { { op, maj .. "." .. min .. "." .. pat .. (given >= 3 and x:match("[-+].*$") or "") } }
  end
  error("semver: bad comparator '" .. tok .. "'", 4)
end

local function test(v, op, ref)
  local c = M.compare(v, ref)
  if op == "=" then return c == 0 elseif op == "<" then return c < 0 elseif op == "<=" then return c <= 0
  elseif op == ">" then return c > 0 else return c >= 0 end
end

function M.satisfies(version, range, opts)
  local v = must(version)
  local include_pre = opts and opts.include_prerelease
  for set in (range .. "||"):gmatch("(.-)||") do
    set = set:gsub("(%d)%s+%-%s+(%d)", "%1 - %2")
    local comps = {}
    local a, b = set:match("^%s*(%S+)%s+%-%s+(%S+)%s*$")
    if a then
      for _, c in ipairs(expand(">=" .. a)) do comps[#comps + 1] = c end
      for _, c in ipairs(expand("<=" .. b)) do comps[#comps + 1] = c end
    else
      local s = set:gsub("([<>=~^]+)%s+", "%1")
      for tok in s:gmatch("%S+") do
        for _, c in ipairs(expand(tok)) do comps[#comps + 1] = c end
      end
    end
    local ok = true
    for _, c in ipairs(comps) do
      if not test(v, c[1], c[2]) then ok = false; break end
    end
    -- Like npm: a pre-release only matches if some comparator names the same major.minor.patch with a pre-release.
    if ok and #v.pre > 0 and not include_pre then
      ok = false
      for _, c in ipairs(comps) do
        local r = must(c[2])
        if #r.pre > 0 and r.pre[1] ~= 0 and r.major == v.major and r.minor == v.minor and r.patch == v.patch then
          ok = true
        end
      end
    end
    if ok then return true end
  end
  return false
end

return M
