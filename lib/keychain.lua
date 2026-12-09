-- macOS Keychain (generic passwords) and the clipboard for LuaJIT.
--   local keychain = require("keychain")
--   keychain.get("myapp.api-key", "API_KEY")          -> secret, or nil, "not found"
--   keychain.set("myapp.api-key", "API_KEY", secret)  -- adds or updates (label = service)
--   keychain.delete("myapp.api-key", "API_KEY")       -> true, or nil, "not found"
--   keychain.exists("myapp.api-key", "API_KEY")
--   keychain.require("myapp.api-key", "API_KEY", "Copy the API key to the clipboard")
--       -- returns the saved secret; if there is none, waits for the clipboard to hold something new, saves it,
--       -- clears the clipboard and returns it (the "secrets come in on the clipboard" workflow)
--   keychain.from_clipboard(service, account)         -- saves what is on the clipboard now, clears it, returns it
--   keychain.clipboard.get(), keychain.clipboard.set(text), keychain.clipboard.clear(),
--   keychain.clipboard.change_count()                 -- NSPasteboard over the Objective-C runtime (no pbpaste)
--
-- Two backends:
--   "security" (default): the /usr/bin/security tool, via the proc module. Secrets are passed on stdin
--     (`security -i`), never in an argument list. Items it writes are readable by `security` without prompts,
--     which is how the rest of our scripts read them, so this keeps every tool on the same access list.
--   "ffi": Security.framework directly (about 1 ms instead of 5). An item is readable without a prompt only by the
--     program that created it, so items written by `security` make macOS ask before LuaJIT may read them, and the
--     other way round. Use it for items only LuaJIT scripts touch.
--   keychain.use("ffi") / keychain.use("security"); keychain.backend tells which is active.
-- Never print a secret: pipe it where it goes.
local ffi = require("ffi")
local M = { backend = "security" }

if ffi.os ~= "OSX" then
  error("keychain: macOS only", 2)
end

-- ---------------------------------------------------------------------------------------------- security(1) backend
local proc
local function sec(argv, stdin)
  proc = proc or require("proc")
  local full = { "/usr/bin/security" }
  for _, a in ipairs(argv) do full[#full + 1] = a end
  return proc.run(full, { stdin = stdin })
end

local function unhex(h) return (h:gsub("%x%x", function(x) return string.char(tonumber(x, 16)) end)) end

local cli = {}
function cli.get(service, account)
  -- -g prints the secret on stderr as `password: "text"` or, when it isn't printable text, `password: 0xHEX  "..."`.
  local r = sec({ "find-generic-password", "-s", service, "-a", account, "-g" })
  if r.code == 44 then return nil, "not found" end
  if not r.ok then return nil, "keychain: " .. (r.stderr:gsub("%s+$", "")) end
  local hex = r.stderr:match("password: 0x(%x+)")
  if hex then return unhex(hex) end
  local text = r.stderr:match('password: "(.*)"\n?$')
  if text then return text end
  if r.stderr:match("password: *\n?$") then return "" end
  return nil, "keychain: couldn't read the password from security's output"
end

local function q(s)
  if s:find("[\n\r]") then error("keychain: security -i can't take newlines; use keychain.use(\"ffi\")", 3) end
  return '"' .. s:gsub("\\", "\\\\"):gsub('"', '\\"') .. '"'
end

function cli.set(service, account, value)
  local cmd
  if value:find("[^\32-\126]") then
    -- Binary or non-ASCII: -X takes hex, so nothing is mangled by the command parser.
    local hex = value:gsub(".", function(c) return string.format("%02x", c:byte()) end)
    cmd = string.format("add-generic-password -U -s %s -a %s -l %s -X %s\n", q(service), q(account), q(service), hex)
  else
    cmd = string.format("add-generic-password -U -s %s -a %s -l %s -w %s\n", q(service), q(account), q(service), q(value))
  end
  local r = sec({ "-i" }, cmd)
  -- security -i exits 0 even when a command fails; it reports on stderr.
  if not r.ok or r.stderr:match("%S") then return nil, "keychain: " .. (r.stderr:gsub("%s+$", "")) end
  return true
end

function cli.delete(service, account)
  local r = sec({ "delete-generic-password", "-s", service, "-a", account })
  if r.code == 44 then return nil, "not found" end
  if not r.ok then return nil, "keychain: " .. (r.stderr:gsub("%s+$", "")) end
  return true
end

-- ---------------------------------------------------------------------------------------------- Security.framework
local ffi_be
local function load_ffi()
  if ffi_be then return ffi_be end
  ffi.cdef [[
  typedef int32_t OSStatus;
  typedef const void *CFTypeRef;
  typedef const void *SecKeychainItemRef;
  typedef struct { uint32_t tag; uint32_t length; void *data; } SecKeychainAttribute;
  typedef struct { uint32_t count; SecKeychainAttribute *attr; } SecKeychainAttributeList;
  OSStatus SecKeychainFindGenericPassword(CFTypeRef kc, uint32_t slen, const char *service, uint32_t alen,
      const char *account, uint32_t *plen, void **pdata, SecKeychainItemRef *item);
  OSStatus SecKeychainAddGenericPassword(CFTypeRef kc, uint32_t slen, const char *service, uint32_t alen,
      const char *account, uint32_t plen, const void *pdata, SecKeychainItemRef *item);
  OSStatus SecKeychainItemModifyAttributesAndData(SecKeychainItemRef item, const SecKeychainAttributeList *attrs,
      uint32_t len, const void *data);
  OSStatus SecKeychainItemDelete(SecKeychainItemRef item);
  OSStatus SecKeychainItemFreeContent(SecKeychainAttributeList *attrs, void *data);
  CFTypeRef SecCopyErrorMessageString(OSStatus status, void *reserved);
  void CFRelease(CFTypeRef cf);
  bool CFStringGetCString(CFTypeRef s, char *buf, long size, uint32_t encoding);
  ]]
  local Sec = ffi.load("/System/Library/Frameworks/Security.framework/Security")
  local CF = ffi.load("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
  local NOT_FOUND = -25300

  local function message(st)
    local s = Sec.SecCopyErrorMessageString(st, nil)
    if s == nil then return "keychain: OSStatus " .. st end
    local buf = ffi.new("char[512]")
    CF.CFStringGetCString(s, buf, 512, 0x08000100) -- kCFStringEncodingUTF8
    CF.CFRelease(s)
    return "keychain: " .. ffi.string(buf) .. " (" .. st .. ")"
  end

  local function find(service, account, want_data)
    local plen, pdata = ffi.new("uint32_t[1]"), ffi.new("void*[1]")
    local item = ffi.new("SecKeychainItemRef[1]")
    local st = Sec.SecKeychainFindGenericPassword(nil, #service, service, #account, account,
      want_data and plen or nil, want_data and pdata or nil, item)
    if st == NOT_FOUND then return nil, "not found" end
    if st ~= 0 then return nil, message(st) end
    local value
    if want_data then
      value = ffi.string(pdata[0], plen[0])
      Sec.SecKeychainItemFreeContent(nil, pdata[0])
    end
    return item[0], value
  end

  ffi_be = {}
  function ffi_be.get(service, account)
    local item, value = find(service, account, true)
    if not item then return nil, value end
    CF.CFRelease(item)
    return value
  end
  function ffi_be.set(service, account, value)
    local item, e = find(service, account, false)
    local st
    if item then
      st = Sec.SecKeychainItemModifyAttributesAndData(item, nil, #value, value)
      CF.CFRelease(item)
    elseif e == "not found" then
      st = Sec.SecKeychainAddGenericPassword(nil, #service, service, #account, account, #value, value, nil)
    else
      return nil, e
    end
    if st ~= 0 then return nil, message(st) end
    return true
  end
  function ffi_be.delete(service, account)
    local item, e = find(service, account, false)
    if not item then return nil, e end
    local st = Sec.SecKeychainItemDelete(item)
    CF.CFRelease(item)
    if st ~= 0 then return nil, message(st) end
    return true
  end
  return ffi_be
end

local function be() return M.backend == "ffi" and load_ffi() or cli end

function M.use(name)
  assert(name == "ffi" or name == "security", "keychain: backend must be \"ffi\" or \"security\"")
  if name == "ffi" then load_ffi() end
  M.backend = name
end

local function check(service, account)
  if type(service) ~= "string" or service == "" or type(account) ~= "string" or account == "" then
    error("keychain: service and account must be non-empty strings", 3)
  end
end

function M.get(service, account) check(service, account); return be().get(service, account) end
function M.set(service, account, value)
  check(service, account)
  assert(type(value) == "string", "keychain: value must be a string")
  return be().set(service, account, value)
end
function M.delete(service, account) check(service, account); return be().delete(service, account) end
function M.exists(service, account) return M.get(service, account) ~= nil end

-- ---------------------------------------------------------------------------------------------- clipboard
local clip = {}
M.clipboard = clip
local objc
local function load_objc()
  if objc then return objc end
  ffi.cdef [[
  void *objc_getClass(const char *name);
  void *sel_registerName(const char *name);
  void *objc_msgSend(void *self, void *sel, ...);
  void *objc_autoreleasePoolPush(void);
  void objc_autoreleasePoolPop(void *pool);
  ]]
  local AppKit = ffi.load("/System/Library/Frameworks/AppKit.framework/AppKit")
  ffi.cdef [[ extern void *NSPasteboardTypeString; ]]
  local C = ffi.C
  local send_id = ffi.cast("void *(*)(void *, void *)", C.objc_msgSend)
  local send_id_id = ffi.cast("void *(*)(void *, void *, void *)", C.objc_msgSend)
  local send_cstr = ffi.cast("void *(*)(void *, void *, const char *)", C.objc_msgSend)
  local send_bool_id_id = ffi.cast("bool (*)(void *, void *, void *, void *)", C.objc_msgSend)
  local send_long = ffi.cast("long (*)(void *, void *)", C.objc_msgSend)
  local send_utf8 = ffi.cast("const char *(*)(void *, void *)", C.objc_msgSend)
  local send_len = ffi.cast("unsigned long (*)(void *, void *, unsigned long)", C.objc_msgSend)
  local sel = setmetatable({}, { __index = function(t, k) local s = C.sel_registerName(k); t[k] = s; return s end })
  local NSPasteboard, NSString = C.objc_getClass("NSPasteboard"), C.objc_getClass("NSString")
  local type_string = AppKit.NSPasteboardTypeString
  local function board() return send_id(NSPasteboard, sel.generalPasteboard) end
  objc = {}
  function objc.get()
    local pool = C.objc_autoreleasePoolPush()
    local s = send_id_id(board(), sel["stringForType:"], type_string)
    local out
    if s ~= nil then
      -- lengthOfBytesUsingEncoding: keeps embedded NULs; NSUTF8StringEncoding = 4
      local n = send_len(s, sel["lengthOfBytesUsingEncoding:"], 4)
      out = ffi.string(send_utf8(s, sel.UTF8String), n)
    end
    C.objc_autoreleasePoolPop(pool)
    return out
  end
  function objc.set(text)
    local pool = C.objc_autoreleasePoolPush()
    local b = board()
    send_long(b, sel.clearContents)
    local ok = true
    if text and text ~= "" then
      local s = send_cstr(NSString, sel["stringWithUTF8String:"], text)
      ok = s ~= nil and send_bool_id_id(b, sel["setString:forType:"], s, type_string)
    end
    C.objc_autoreleasePoolPop(pool)
    return ok
  end
  function objc.change_count() return tonumber(send_long(board(), sel.changeCount)) end
  return objc
end

function clip.get() return load_objc().get() end
function clip.set(text)
  if not load_objc().set(text) then return nil, "clipboard: couldn't set the text (not valid UTF-8?)" end
  return true
end
function clip.clear() return load_objc().set(nil) end
function clip.change_count() return load_objc().change_count() end

function M.from_clipboard(service, account)
  check(service, account)
  local v = clip.get()
  if not v or v:match("^%s*$") then return nil, "clipboard: empty" end
  v = v:gsub("^%s+", ""):gsub("%s+$", "")
  local ok, e = M.set(service, account, v)
  if not ok then return nil, e end
  clip.clear()
  return v
end

function M.require(service, account, prompt, opts)
  local v = M.get(service, account)
  if v then return v end
  opts = opts or {}
  local start = clip.change_count()
  io.stderr:write((prompt or ("Copy the secret for " .. service .. " to the clipboard")) .. " (waiting)...\n")
  local deadline = opts.timeout and os.time() + opts.timeout
  require("proc") -- declares poll(2), used as a sleep
  while clip.change_count() == start do
    if deadline and os.time() > deadline then return nil, "clipboard: timed out" end
    ffi.C.poll(nil, 0, 250)
  end
  return M.from_clipboard(service, account)
end

return M
