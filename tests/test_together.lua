-- Every module can be loaded in the same process, in any order (their FFI declarations must not clash).
package.path = "lib/?.lua;" .. package.path
local mods = { "fs", "proc", "base64", "semver", "hash", "zlib", "tar", "zip", "plist", "crypto", "appcast", "curl" }
if jit.os == "OSX" then mods[#mods + 1] = "keychain" end
local proc = require("proc")
local n = 0
math.randomseed(11)
for round = 1, 12 do
  local order = {}
  for i, m in ipairs(mods) do order[i] = m end
  for i = #order, 2, -1 do local j = math.random(i); order[i], order[j] = order[j], order[i] end
  if round == 1 then table.sort(order, function(a, b) return a > b end) end
  local code = 'package.path = "lib/?.lua;" .. package.path; for _, m in ipairs({"' .. table.concat(order, '","') .. '"}) do require(m) end'
  local r = proc.run({ arg[-1] or "luajit", "-e", code })
  n = n + 1
  if not r.ok then error("load order " .. table.concat(order, ",") .. ":\n" .. r.stderr, 0) end
end
-- and a quick smoke test that hash (CC_SHA256 struct API) and crypto agree once both are loaded
local hash, crypto = require("hash"), require("crypto")
n = n + 1; assert(hash.sha256("abc") == crypto.sha256("abc"))
print("ok " .. n .. " tests")
