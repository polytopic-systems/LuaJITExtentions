-- Sparkle update feeds (appcast.xml) for LuaJIT: sign archives like `sign_update`, write items like
-- `generate_appcast`, read a feed back, add or remove a release. Needs crypto.lua and base64.lua next to it.
--   local appcast = require("appcast")
--   local sig, len = appcast.sign_file("Tattle-1.4.1.dmg", key)   -- key: Sparkle's private key file contents
--                                                                 --   (base64 of the 32-byte seed, or 64-byte seed||pub)
--   appcast.verify_file("Tattle-1.4.1.dmg", sig, "YVGv...Wi4=")   -- SUPublicEDKey from Info.plist -> true/false
--   local item = {
--     title = "1.4.1", version = "138", short_version = "1.4.1",
--     pub_date = os.time(),                 -- or a ready RFC 822 string
--     link = "https://example.com", minimum_system_version = "26.0", hardware_requirements = "arm64",
--     channel = "beta",                     -- optional <sparkle:channel>
--     release_notes_link = "https://...",   -- optional; or description = "<p>html</p>" (written as CDATA)
--     critical = true,                      -- optional <sparkle:criticalUpdate/>; or critical = "1.2.0" (below that)
--     phased_rollout_interval = 86400,      -- optional
--     enclosure = { url = "https://.../App-1.4.1.dmg", length = 9843244, ed_signature = sig },
--     deltas = { { url = "...", delta_from = "133", length = 943162, ed_signature = "...",
--                  sparkle_executable_size = 976464, sparkle_locales = "de,he" } },
--   }
--   local xml = appcast.feed({ title = "Tattle", items = { item } })  -- whole document, newest first
--   local feed = appcast.parse(xml)          -- { title, items = { item tables as above, plus .xml (raw text) } }
--   xml = appcast.add(xml, item)             -- insert (replacing an item with the same version), newest first
--   xml = appcast.remove(xml, "138")         -- drop the item whose sparkle:version is 138
--   appcast.latest(xml)                      -- the item with the highest sparkle:version
--   appcast.rfc822(os.time())                -- "Wed, 02 Dec 2026 12:50:30 -0500" (local zone; utc = true for +0000)
-- Output matches generate_appcast's layout (4-space indent, attribute order), so diffs against old feeds stay small.
local crypto = require("crypto")
local b64 = require("base64")
local M = {}

local NS = "http://www.andymatuschak.org/xml-namespaces/sparkle"

-- ----------------------------------------------------------------------------------------------------- signing
local function seed_from_key(key)
  if type(key) ~= "string" then error("appcast: key must be a string", 3) end
  local raw = #key == 32 and key or #key == 64 and key or b64.decode((key:gsub("%s", "")))
  if not raw or (#raw ~= 32 and #raw ~= 64) then
    error("appcast: the private key must be base64 of 32 or 64 bytes (Sparkle generate_keys -x)", 3)
  end
  return raw
end

local function read_file(path)
  local f, e = io.open(path, "rb")
  if not f then error("appcast: " .. e, 3) end
  local s = f:read("*a")
  f:close()
  return s
end

function M.sign(data, key)
  return b64.encode(crypto.ed25519_sign(seed_from_key(key), data)), #data
end
function M.sign_file(path, key) return M.sign(read_file(path), key) end

function M.verify(data, sig_b64, pub_b64)
  local sig, pub = b64.decode(sig_b64 or ""), b64.decode(pub_b64 or "")
  if not sig or not pub or #sig ~= 64 or #pub ~= 32 then return false end
  return crypto.ed25519_verify(pub, data, sig)
end
function M.verify_file(path, sig_b64, pub_b64) return M.verify(read_file(path), sig_b64, pub_b64) end

function M.public_key(key)
  local _, pub = crypto.ed25519_keypair(seed_from_key(key):sub(1, 32))
  return b64.encode(pub)
end

-- ----------------------------------------------------------------------------------------------------- writing
local DAYS = { "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" }
local MONTHS = { "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" }

function M.rfc822(t, utc)
  t = t or os.time()
  local d = os.date(utc and "!*t" or "*t", t)
  local off = 0
  if not utc then
    local u = os.date("!*t", t)
    u.isdst = d.isdst
    off = os.difftime(os.time(d), os.time(u))
  end
  local sign = off < 0 and "-" or "+"
  off = math.abs(off)
  return string.format("%s, %02d %s %04d %02d:%02d:%02d %s%02d%02d", DAYS[d.wday], d.day, MONTHS[d.month], d.year,
    d.hour, d.min, d.sec, sign, math.floor(off / 3600), math.floor(off % 3600 / 60))
end

local function esc(s)
  return (tostring(s):gsub("&", "&amp;"):gsub("<", "&lt;"):gsub(">", "&gt;"):gsub('"', "&quot;"))
end

local function attrs(list)
  local out = {}
  for _, kv in ipairs(list) do
    if kv[2] ~= nil then out[#out + 1] = string.format(' %s="%s"', kv[1], esc(kv[2])) end
  end
  return table.concat(out)
end

local function enclosure_xml(e, delta)
  if not e.url then error("appcast: an enclosure needs a url", 3) end
  local a = { { "url", e.url } }
  if delta then a[#a + 1] = { "sparkle:deltaFrom", e.delta_from } end
  a[#a + 1] = { "length", e.length }
  a[#a + 1] = { "type", e.type or "application/octet-stream" }
  if delta then
    a[#a + 1] = { "sparkle:deltaFromSparkleExecutableSize", e.sparkle_executable_size }
    a[#a + 1] = { "sparkle:deltaFromSparkleLocales", e.sparkle_locales }
  end
  a[#a + 1] = { "sparkle:edSignature", e.ed_signature }
  return "<enclosure" .. attrs(a) .. "/>"
end

function M.item_xml(it, indent)
  indent = indent or "        "
  if not it.version then error("appcast: an item needs version (sparkle:version, the build number)", 2) end
  local I, II = indent, indent .. "    "
  local L = { I .. "<item>" }
  local function el(tag, v) if v ~= nil then L[#L + 1] = II .. "<" .. tag .. ">" .. esc(v) .. "</" .. tag .. ">" end end
  el("title", it.title or it.short_version or it.version)
  el("pubDate", type(it.pub_date) == "number" and M.rfc822(it.pub_date) or it.pub_date or M.rfc822())
  el("link", it.link)
  el("sparkle:channel", it.channel)
  el("sparkle:releaseNotesLink", it.release_notes_link)
  el("sparkle:fullReleaseNotesLink", it.full_release_notes_link)
  el("sparkle:version", it.version)
  el("sparkle:shortVersionString", it.short_version)
  el("sparkle:minimumSystemVersion", it.minimum_system_version)
  el("sparkle:maximumSystemVersion", it.maximum_system_version)
  el("sparkle:hardwareRequirements", it.hardware_requirements)
  el("sparkle:minimumUpdateVersion", it.minimum_update_version)
  el("sparkle:phasedRolloutInterval", it.phased_rollout_interval)
  if it.critical == true then
    L[#L + 1] = II .. "<sparkle:criticalUpdate/>"
  elseif type(it.critical) == "string" then
    L[#L + 1] = II .. '<sparkle:criticalUpdate sparkle:version="' .. esc(it.critical) .. '"/>'
  end
  if it.description then
    L[#L + 1] = II .. "<description><![CDATA[" .. it.description:gsub("%]%]>", "]]]]><![CDATA[>") .. "]]></description>"
  end
  if it.enclosure then L[#L + 1] = II .. enclosure_xml(it.enclosure) end
  if it.deltas and #it.deltas > 0 then
    L[#L + 1] = II .. "<sparkle:deltas>"
    for _, d in ipairs(it.deltas) do L[#L + 1] = II .. "    " .. enclosure_xml(d, true) end
    L[#L + 1] = II .. "</sparkle:deltas>"
  end
  L[#L + 1] = I .. "</item>"
  return table.concat(L, "\n")
end

function M.feed(f)
  local L = {
    '<?xml version="1.0" standalone="yes"?>',
    '<rss xmlns:sparkle="' .. NS .. '" version="2.0">',
    "    <channel>",
    "        <title>" .. esc(f.title or "") .. "</title>",
  }
  local items = {}
  for i, it in ipairs(f.items or {}) do items[i] = it end
  table.sort(items, function(a, b) return (tonumber(a.version) or 0) > (tonumber(b.version) or 0) end)
  for _, it in ipairs(items) do L[#L + 1] = it.xml or M.item_xml(it) end
  L[#L + 1] = "    </channel>"
  L[#L + 1] = "</rss>"
  return table.concat(L, "\n") .. "\n"
end

-- ----------------------------------------------------------------------------------------------------- reading
local ENTITIES = { amp = "&", lt = "<", gt = ">", quot = '"', apos = "'" }
local function entity(kind, v)
  if kind == "#x" then return string.char(tonumber(v, 16)) elseif kind == "#" then return string.char(tonumber(v)) end
  return ENTITIES[v]
end
local function unesc(s)
  if not s:find("&", 1, true) then return s end
  return (s:gsub("&(#?x?)(%w+);", entity))
end

-- The text inside an element: CDATA as is, otherwise with entities decoded.
local function text_value(v)
  if v == nil then return nil end
  local cdata = v:match("^%s*<!%[CDATA%[(.*)%]%]>%s*$")
  if cdata then return (cdata:gsub("%]%]%]%]><!%[CDATA%[>", "]]>")) end
  return unesc(v)
end

local function text_of(body, tag)
  local pat = "<" .. tag:gsub("%-", "%%-") .. "%s*>(.-)</" .. tag:gsub("%-", "%%-") .. ">"
  local v = body:match(pat)
  if not v then return nil end
  local cdata = v:match("^%s*<!%[CDATA%[(.*)%]%]>%s*$")
  if cdata then return (cdata:gsub("%]%]%]%]><!%[CDATA%[>", "]]>")) end
  return unesc(v)
end

-- name="value" / name='value' pairs, scanned left to right (an unanchored pattern backtracks through every long
-- signature and URL). Text that isn't an attribute is skipped a word at a time.
local function parse_attrs(s)
  local t, pos = {}, 1
  while true do
    local _, e, k, q = s:find("^%s*([%w:_%-]+)%s*=%s*([\"'])", pos)
    if not e then
      local _, skip = s:find("^%s*[^%s]+", pos)
      if not skip then break end
      pos = skip + 1
    else
      local close = s:find(q, e + 1, true)
      if not close then break end
      t[k] = unesc(s:sub(e + 1, close - 1))
      pos = close + 1
    end
  end
  return t
end

local function to_enclosure(a)
  return {
    url = a.url, length = tonumber(a.length), type = a.type, ed_signature = a["sparkle:edSignature"],
    delta_from = a["sparkle:deltaFrom"], sparkle_executable_size = tonumber(a["sparkle:deltaFromSparkleExecutableSize"]),
    sparkle_locales = a["sparkle:deltaFromSparkleLocales"],
    version = a["sparkle:version"], short_version = a["sparkle:shortVersionString"],
  }
end

-- An item's child elements in one pass: text[name] = the inner text of the first <name> without attributes
-- (a localized <sparkle:releaseNotesLink xml:lang="de"> is skipped, as before), elem[name] = the first element of
-- that name, { attrs = "...", inner = "..." or nil }. An element's inside (CDATA, a description's HTML, the deltas)
-- is jumped over, so only direct children count.
local function children(body)
  local text, elem = {}, {}
  local pos = 1
  while true do
    local s, e, name, at = body:find("<([%w:_%-]+)([^>]*)>", pos)
    if not s then break end
    local inner
    pos = e + 1
    if at:sub(-1) == "/" then
      at = at:sub(1, -2)
    else
      local cs, ce = body:find("</" .. name .. ">", e + 1, true)
      if cs then inner, pos = body:sub(e + 1, cs - 1), ce + 1 end
    end
    if not elem[name] then elem[name] = { attrs = at, inner = inner } end
    if inner and text[name] == nil and not at:find("%S") then text[name] = inner end
  end
  return text, elem
end

local function parse_item(x)
  local body = x:match("^%s*<item%s*>(.*)</item>%s*$") or x
  local t, el = children(body)
  local function tx(name) return text_value(t[name]) end
  local it = {
    xml = x,
    title = tx("title"), pub_date = tx("pubDate"), link = tx("link"),
    channel = tx("sparkle:channel"), release_notes_link = tx("sparkle:releaseNotesLink"),
    full_release_notes_link = tx("sparkle:fullReleaseNotesLink"),
    version = tx("sparkle:version"), short_version = tx("sparkle:shortVersionString"),
    minimum_system_version = tx("sparkle:minimumSystemVersion"),
    maximum_system_version = tx("sparkle:maximumSystemVersion"),
    hardware_requirements = tx("sparkle:hardwareRequirements"),
    minimum_update_version = tx("sparkle:minimumUpdateVersion"),
    phased_rollout_interval = tonumber(tx("sparkle:phasedRolloutInterval")),
    description = tx("description"),
  }
  local deltas_xml = el["sparkle:deltas"] and el["sparkle:deltas"].inner
  local crit = el["sparkle:criticalUpdate"] and el["sparkle:criticalUpdate"].attrs
  if crit then it.critical = parse_attrs(crit)["sparkle:version"] or true end
  local enc = el.enclosure and el.enclosure.attrs
  if enc then
    it.enclosure = to_enclosure(parse_attrs(enc))
    -- Older feeds put the version on the enclosure.
    it.version = it.version or it.enclosure.version
    it.short_version = it.short_version or it.enclosure.short_version
  end
  if deltas_xml then
    it.deltas = {}
    for d in deltas_xml:gmatch("<enclosure(.-)/?>") do it.deltas[#it.deltas + 1] = to_enclosure(parse_attrs(d)) end
  end
  return it
end

local function split(xml)
  local items, spans = {}, {}
  local pos = 1
  while true do
    local s = xml:find("<item[%s>]", pos)
    if not s then break end
    local _, e = xml:find("</item>", s, true)
    if not e then error("appcast: unterminated <item>", 3) end
    -- include the line's leading indentation in the span
    local ls = s
    while ls > 1 and xml:sub(ls - 1, ls - 1):match("[ \t]") do ls = ls - 1 end
    local it = parse_item(xml:sub(s, e))
    it.xml = xml:sub(ls, e) -- with its indentation, so add() puts it back unchanged
    items[#items + 1] = it
    spans[#spans + 1] = { ls, e }
    pos = e + 1
  end
  return items, spans
end

function M.parse(xml)
  local items = split(xml)
  local head = xml:match("^(.-)<item[%s>]") or xml
  return { title = text_of(head, "title"), items = items }
end

function M.latest(xml)
  local best
  for _, it in ipairs(M.parse(xml).items) do
    if not best or (tonumber(it.version) or 0) > (tonumber(best.version) or 0) then best = it end
  end
  return best
end

function M.remove(xml, version)
  local items, spans = split(xml)
  for i = #items, 1, -1 do
    if items[i].version == tostring(version) then
      local s, e = spans[i][1], spans[i][2]
      if xml:sub(e + 1, e + 1) == "\n" then e = e + 1 end
      xml = xml:sub(1, s - 1) .. xml:sub(e + 1)
    end
  end
  return xml
end

function M.add(xml, item)
  local new = type(item) == "string" and item or M.item_xml(item)
  local version = type(item) == "string" and parse_item(item).version or tostring(item.version)
  xml = M.remove(xml, version)
  local items, spans = split(xml)
  -- before the first item with a lower build number, else before </channel>
  for i, it in ipairs(items) do
    if (tonumber(it.version) or 0) < (tonumber(version) or 0) then
      local s = spans[i][1]
      return xml:sub(1, s - 1) .. new .. "\n" .. xml:sub(s)
    end
  end
  local c = xml:find("[ \t]*</channel>")
  if not c then error("appcast: no </channel> in the feed", 2) end
  return xml:sub(1, c - 1) .. new .. "\n" .. xml:sub(c)
end

return M
