-- Make a .tar.gz from a few strings, then read it back.
--   luajit examples/targz.lua out.tar.gz
package.path = "lib/?.lua;" .. package.path
local tar, zlib, hash = require("tar"), require("zlib"), require("hash")

local w = tar.writer()
w:dir("demo")
w:file("demo/hello.txt", "hello\n", { mode = 420 })
w:file("demo/run.sh", "#!/bin/sh\necho hi\n", { mode = 493 })
local gz = zlib.gzip(w:finish(), 9)

local out = arg[1] or "demo.tar.gz"
local f = assert(io.open(out, "wb"))
f:write(gz)
f:close()
print(out, #gz .. " bytes", "sha256 " .. hash.sha256_file(out))

for _, e in ipairs(tar.read(zlib.gunzip(gz))) do
  print(e.type, string.format("%o", e.mode), e.size, e.name)
end
