-- Minimal libcurl binding for LuaJIT (FFI). Uses the system libcurl.
-- One Easy handle keeps its own cookie engine, so a login and the calls after it share cookies.
local ffi = require("ffi")

ffi.cdef [[
typedef void CURL;
struct curl_slist { char *data; struct curl_slist *next; };
CURL *curl_easy_init(void);
void curl_easy_cleanup(CURL *h);
int curl_easy_setopt(CURL *h, int option, ...);
int curl_easy_perform(CURL *h);
int curl_easy_getinfo(CURL *h, int info, ...);
const char *curl_easy_strerror(int code);
char *curl_easy_escape(CURL *h, const char *s, int len);
void curl_free(void *p);
struct curl_slist *curl_slist_append(struct curl_slist *list, const char *s);
void curl_slist_free_all(struct curl_slist *list);
int curl_global_init(long flags);
]]

local C = ffi.load("curl")
C.curl_global_init(3) -- CURL_GLOBAL_ALL

local OPT = {
  WRITEDATA = 10001, URL = 10002, POSTFIELDS = 10015, USERAGENT = 10018, HTTPHEADER = 10023,
  COOKIEFILE = 10031, CUSTOMREQUEST = 10036, ACCEPT_ENCODING = 10102, COOKIELIST = 10135,
  WRITEFUNCTION = 20011, TIMEOUT = 13, FOLLOWLOCATION = 52, POSTFIELDSIZE = 60, HTTPGET = 80,
  NOSIGNAL = 99, CONNECTTIMEOUT = 78,
}
local INFO_RESPONSE_CODE = 0x200002
local INFO_COOKIELIST = 0x400000 + 28

local M = {}
local Easy = {}
Easy.__index = Easy

-- One write callback for all handles; the buffer is chosen by the handle id passed as userdata.
local buffers = {}
local write_cb = ffi.cast("size_t (*)(char *, size_t, size_t, void *)", function(ptr, size, n, ud)
  local len = size * n
  local b = buffers[tonumber(ffi.cast("intptr_t", ud))]
  if b then b[#b + 1] = ffi.string(ptr, len) end
  return len
end)

local next_id = 0

function M.easy(opts)
  opts = opts or {}
  local h = C.curl_easy_init()
  assert(h ~= nil, "curl_easy_init failed")
  next_id = next_id + 1
  local self = setmetatable({ h = ffi.gc(h, C.curl_easy_cleanup), id = next_id }, Easy)
  self:setopt(OPT.COOKIEFILE, "") -- turn on the in-memory cookie engine
  self:setopt(OPT.ACCEPT_ENCODING, "")
  self:setopt(OPT.NOSIGNAL, ffi.cast("long", 1))
  self:setopt(OPT.CONNECTTIMEOUT, ffi.cast("long", 20))
  self:setopt(OPT.TIMEOUT, ffi.cast("long", opts.timeout or 90))
  self:setopt(OPT.USERAGENT, opts.useragent or "luajit-curl/1.0")
  self:setopt(OPT.WRITEFUNCTION, write_cb)
  self:setopt(OPT.WRITEDATA, ffi.cast("void *", ffi.cast("intptr_t", self.id)))
  return self
end

function Easy:setopt(opt, val)
  local rc = C.curl_easy_setopt(self.h, opt, val)
  if rc ~= 0 then error("curl_easy_setopt(" .. opt .. "): " .. ffi.string(C.curl_easy_strerror(rc))) end
end

function Easy:escape(s)
  local p = C.curl_easy_escape(self.h, s, #s)
  local out = ffi.string(p)
  C.curl_free(p)
  return out
end

-- req: { method, url, headers = {"K: V"}, body = string, follow = bool }
-- returns status, body (raises on transport errors)
function Easy:request(req)
  local method = req.method or "GET"
  self:setopt(OPT.URL, req.url)
  self:setopt(OPT.FOLLOWLOCATION, ffi.cast("long", req.follow and 1 or 0))
  self:setopt(OPT.HTTPGET, ffi.cast("long", 1)) -- reset any earlier POST state
  self:setopt(OPT.CUSTOMREQUEST, ffi.cast("char *", nil))
  local body = req.body
  if body then
    self:setopt(OPT.POSTFIELDSIZE, ffi.cast("long", #body))
    self:setopt(OPT.POSTFIELDS, body) -- libcurl keeps the pointer: `body` stays referenced below
    if method ~= "POST" then self:setopt(OPT.CUSTOMREQUEST, method) end
  elseif method ~= "GET" then
    self:setopt(OPT.CUSTOMREQUEST, method)
  end
  local list = nil
  for _, hdr in ipairs(req.headers or {}) do list = C.curl_slist_append(list, hdr) end
  self:setopt(OPT.HTTPHEADER, list)

  local buf = {}
  buffers[self.id] = buf
  local rc = C.curl_easy_perform(self.h)
  buffers[self.id] = nil
  self:setopt(OPT.HTTPHEADER, ffi.cast("struct curl_slist *", nil))
  if list ~= nil then C.curl_slist_free_all(list) end
  local _keep = body -- keep the POSTFIELDS string alive through perform
  if rc ~= 0 then error("HTTP " .. method .. " " .. req.url .. ": " .. ffi.string(C.curl_easy_strerror(rc))) end
  local code = ffi.new("long[1]")
  C.curl_easy_getinfo(self.h, INFO_RESPONSE_CODE, code)
  return tonumber(code[0]), table.concat(buf)
end

-- All cookies the handle holds: { {domain=, name=, value=}, ... }
function Easy:cookies()
  local out = {}
  local pp = ffi.new("struct curl_slist *[1]")
  if C.curl_easy_getinfo(self.h, INFO_COOKIELIST, pp) ~= 0 then return out end
  local node = pp[0]
  local head = node
  while node ~= nil do
    local line = ffi.string(node.data)
    local f = {}
    for field in (line .. "\t"):gmatch("([^\t]*)\t") do f[#f + 1] = field end
    out[#out + 1] = { domain = f[1], name = f[6], value = f[7] }
    node = node.next
  end
  if head ~= nil then C.curl_slist_free_all(head) end
  return out
end

-- Add a cookie in Netscape format, e.g. for reusing a saved session.
function Easy:add_cookie(domain, name, value)
  self:setopt(OPT.COOKIELIST, table.concat({ domain, "TRUE", "/", "TRUE", "0", name, value }, "\t"))
end

M.OPT = OPT
return M
