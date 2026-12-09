-- luajit examples/get.lua https://example.com
package.path = "lib/?.lua;" .. package.path
local curl = require("curl")

local h = curl.easy({ timeout = 30 })
local status, body = h:request({ url = arg[1] or "https://example.com", follow = true })
print("HTTP " .. status .. ", " .. #body .. " bytes")
for _, c in ipairs(h:cookies()) do print("cookie", c.domain, c.name) end
