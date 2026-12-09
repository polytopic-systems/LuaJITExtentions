package.path = "lib/?.lua;" .. package.path
local b64 = require("base64")
local n = 0
local function eq(a, b, msg) n = n + 1; if a ~= b then error((msg or "") .. ": got " .. tostring(a) .. " want " .. tostring(b), 2) end end

-- RFC 4648 section 10
local V = { [""] = "", f = "Zg==", fo = "Zm8=", foo = "Zm9v", foob = "Zm9vYg==", fooba = "Zm9vYmE=", foobar = "Zm9vYmFy" }
for k, v in pairs(V) do eq(b64.encode(k), v, "encode " .. k); eq(b64.decode(v), k, "decode " .. v) end
eq(b64.encode_url("\251\255\254"), "-__-"); eq(b64.encode("\251\255\254"), "+//+")
eq(b64.encode_url("f"), "Zg"); eq(b64.encode_url("f", true), "Zg==")
eq(b64.decode_url("-__-"), "\251\255\254"); eq(b64.decode("Zg"), "f")
eq(b64.decode("Zm9v\nYmFy\r\n"), "foobar", "whitespace")
local bad, err = b64.decode("Zm9v!"); eq(bad, nil); n = n + 1; assert(err:match("bad character"))
eq(b64.decode("Z"), nil, "truncated")
eq(b64.encode(string.rep("a", 48), 64):find("\n"), nil, "no wrap under width")
local w = b64.encode(string.rep("a", 100), 64); eq(#w:match("^[^\n]*"), 64, "wrap width")
eq(b64.decode(w), string.rep("a", 100), "wrapped round trip")

-- random round trips, all lengths 0..300, against the system base64 for a few
math.randomseed(7)
for len = 0, 300 do
  local t = {}
  for i = 1, len do t[i] = string.char(math.random(0, 255)) end
  local s = table.concat(t)
  eq(b64.decode(b64.encode(s)), s, "rt " .. len)
  eq(b64.decode_url(b64.encode_url(s)), s, "rt url " .. len)
end
local tmp = os.tmpname()
local f = io.open(tmp, "wb"); local blob = {}
for i = 1, 5000 do blob[i] = string.char((i * 37) % 256) end
blob = table.concat(blob); f:write(blob); f:close()
local p = io.popen("/usr/bin/base64 -i " .. tmp .. " 2>/dev/null || base64 -w0 " .. tmp)
local sys = p:read("*a"):gsub("%s", ""); p:close(); os.remove(tmp)
eq(b64.encode(blob), sys, "matches system base64")

-- speed
local big = string.rep(blob, 2000) -- 10 MB
local t0 = os.clock(); local e = b64.encode(big); local t1 = os.clock(); local d = b64.decode(e); local t2 = os.clock()
eq(d, big, "10 MB round trip")
io.stderr:write(string.format("base64 10 MB: encode %.0f MB/s, decode %.0f MB/s\n", 10 / (t1 - t0), 10 / (t2 - t1)))
print("ok " .. n .. " tests")
