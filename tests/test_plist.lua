-- Tests for lib/plist.lua. Run from the repo root: luajit tests/test_plist.lua
-- Cross-checks against plutil and PlistBuddy run on macOS only (skipped elsewhere).
package.path = "lib/?.lua;" .. package.path
local plist = require("plist")
local ffi = require("ffi")

local count, failed = 0, 0
local function test(name, fn)
  local ok, err = pcall(fn)
  count = count + 1
  if not ok then
    failed = failed + 1
    print("FAIL " .. name .. ": " .. tostring(err))
  end
end

local function deq(a, b, path)
  path = path or "root"
  if type(a) == "table" and type(b) == "table" then
    local ma, mb = getmetatable(a), getmetatable(b)
    if ma == plist.data_mt or ma == plist.date_mt or ma == plist.uid_mt or ma == plist.real_mt then
      assert(ma == mb and a == b, path .. ": " .. tostring(a) .. " ~= " .. tostring(b))
      return
    end
    for k, v in pairs(a) do deq(v, b[k], path .. "." .. tostring(k)) end
    for k in pairs(b) do assert(a[k] ~= nil, path .. "." .. tostring(k) .. " missing") end
    return
  end
  if type(a) == "number" and type(b) == "number" and a ~= a then
    assert(b ~= b, path .. ": NaN ~= " .. tostring(b)); return
  end
  assert(a == b, path .. ": " .. tostring(a) .. " ~= " .. tostring(b))
end

local tmpfiles = {}
local function tmp()
  local p = os.tmpname()
  tmpfiles[#tmpfiles + 1] = p
  return p
end
local function readfile(p) local f = assert(io.open(p, "rb")); local s = f:read("*a"); f:close(); return s end
local function writefile(p, s) local f = assert(io.open(p, "wb")); f:write(s); f:close() end
local function sh(cmd)
  local f = assert(io.popen(cmd .. " 2>&1"))
  local out = f:read("*a")
  local ok, _, code = f:close()
  return out, ok == true or code == 0
end
local function q(s) return "'" .. s:gsub("'", "'\\''") .. "'" end
local mac = ffi.os == "OSX" and io.open("/usr/bin/plutil") ~= nil

local function sample()
  return plist.dict({
    str = "hello & <world>",
    empty_str = "",
    unicode = "héllo wörld — 日本語 🚀",
    int = 42,
    zero = 0,
    neg = -7,
    neg_big = -5000000000,
    i16 = 300, i32 = 70000, i64 = 5000000000,
    big = ffi.new("int64_t", 9223372036854775807LL),
    min = ffi.new("int64_t", -9223372036854775807LL - 1),
    ubig = ffi.new("uint64_t", 18446744073709551615ULL),
    real = 3.25,
    real_neg = -0.1,
    forced = plist.real(2),
    yes = true, no = false,
    when = plist.date(1577934245),
    old = plist.date(-1000000000),
    blob = plist.data(string.rep("\0\1\2\255", 50)),
    empty_blob = plist.data(""),
    arr = plist.array({ 1, "two", 3.5, true, plist.array({}), plist.dict({}) }),
    empty_arr = plist.array({}),
    empty_dict = {},
    nested = { a = { b = { c = { 1, 2, { d = "deep" } } } } },
    long = string.rep("x", 300),
    long_uni = string.rep("é", 200),
  })
end

------------------------------------------------------------------ round trips
for _, fmt in ipairs({ "xml", "binary" }) do
  test("round trip " .. fmt, function()
    local v = sample()
    local back = plist.decode(plist.encode(v, { format = fmt }))
    deq(back, plist.decode(plist.encode(back, { format = fmt })))
    -- forced real comes back as a number 2 (not an object)
    assert(back.forced == 2 and back.real == 3.25 and back.int == 42 and back.neg == -7)
    v.forced = 2
    deq(v, back)
    assert(getmetatable(back.empty_arr) == plist.array_mt and getmetatable(back.empty_dict) == plist.dict_mt)
    assert(ffi.istype("int64_t", back.big) and back.big == 9223372036854775807LL)
    assert(ffi.istype("uint64_t", back.ubig) and back.ubig == 18446744073709551615ULL)
    assert(back.min == -9223372036854775807LL - 1)
    assert(back.unicode == "héllo wörld — 日本語 🚀")
    assert(tostring(back.when) == "2020-01-02T03:04:05Z")
    assert(tostring(back.old) == "1938-04-24T22:13:20Z")
  end)

  test("scalar roots " .. fmt, function()
    for _, v in ipairs({ "s", 1, -1, 1.5, true, false, plist.date(0), plist.data("abc") }) do
      deq(plist.decode(plist.encode(v, { format = fmt })), v)
    end
  end)

  test("empty containers " .. fmt, function()
    local e = plist.decode(plist.encode({}, { format = fmt }))
    assert(next(e) == nil and getmetatable(e) == plist.dict_mt)
    local a = plist.decode(plist.encode(plist.array(), { format = fmt }))
    assert(next(a) == nil and getmetatable(a) == plist.array_mt)
  end)

  test("real_objects " .. fmt, function()
    local back = plist.decode(plist.encode({ r = plist.real(2) }, { format = fmt }), { real_objects = true })
    assert(getmetatable(back.r) == plist.real_mt and back.r.value == 2)
    assert(plist.encode(back, { format = "xml" }):find("<real>2</real>", 1, true))
  end)

  test("key order " .. fmt, function()
    local x = [[<plist version="1.0"><dict><key>z</key><integer>1</integer><key>a</key><integer>2</integer>
      <key>m</key><integer>3</integer></dict></plist>]]
    local d = plist.decode(plist.encode(plist.decode(x), { format = fmt, sort_keys = false }))
    assert(table.concat(plist.keys(d), ",") == "z,a,m")
    plist.set(d, "b", 4)
    assert(table.concat(plist.keys(d), ",") == "z,a,m,b")
    local sorted = plist.encode(d)
    assert(sorted:find("<key>a</key>.*<key>b</key>.*<key>m</key>.*<key>z</key>"))
  end)

  test("uid " .. fmt, function()
    local back = plist.decode(plist.encode({ u = plist.uid(7) }, { format = fmt }))
    if fmt == "binary" then assert(back.u == plist.uid(7)) else assert(back.u["CF$UID"] == 7) end
  end)

  test("many objects " .. fmt, function()
    local a = plist.array()
    for i = 1, 70000 do a[i] = i * 3 end
    local back = plist.decode(plist.encode({ a = a, s = string.rep("y", 70000) }, { format = fmt }))
    assert(#back.a == 70000 and back.a[70000] == 210000 and #back.s == 70000)
  end)
end

------------------------------------------------------------------ XML specifics
test("xml exact output", function()
  local got = plist.encode({ a = 1, b = { "x", true }, c = {}, d = plist.data("hi"), e = 1.5, f = "a&<>\"'" })
  local want = '<?xml version="1.0" encoding="UTF-8"?>\n' ..
      '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n' ..
      '<plist version="1.0">\n<dict>\n\t<key>a</key>\n\t<integer>1</integer>\n\t<key>b</key>\n\t<array>\n' ..
      '\t\t<string>x</string>\n\t\t<true/>\n\t</array>\n\t<key>c</key>\n\t<dict/>\n\t<key>d</key>\n\t<data>\n' ..
      '\taGk=\n\t</data>\n\t<key>e</key>\n\t<real>1.5</real>\n\t<key>f</key>\n\t<string>a&amp;&lt;&gt;"\'</string>\n' ..
      '</dict>\n</plist>\n'
  assert(got == want, got)
end)

test("xml parser features", function()
  local x = '\239\187\191<?xml version="1.0" encoding="UTF-8"?>\n<!-- top comment -->\n' ..
      '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "x.dtd" [ <!ENTITY foo "bar"> ]>\n' ..
      '<plist version="1.0">\n<dict>\n  <!-- c --><key>e&amp;k</key>\n  <string>&lt;&gt;&amp;&quot;&apos;&#65;&#x42;&#x1F680;</string>\n' ..
      '  <key>cdata</key><string>a<![CDATA[<raw & stuff>]]>b</string>\n' ..
      '  <key>empty</key><string/>\n  <key>t</key><true/><key>f</key><false></false>\n' ..
      '  <key>i</key><integer> -12 </integer><key>hex</key><integer>0x1F</integer>\n' ..
      '  <key>r</key><real>1e3</real><key>inf</key><real>+infinity</real>\n' ..
      '  <key>d</key><date>2001-01-01T00:00:00Z</date>\n' ..
      '  <key>data</key><data>\n\taGVs\n\tbG8=\n\t</data>\n  <key>ea</key><array/><key>ed</key><dict/>\n' ..
      '  <key>big</key><integer>9007199254740993</integer>\n' ..
      '</dict>\n</plist>\n'
  local v = plist.decode(x)
  assert(v["e&k"] == "<>&\"'AB🚀", v["e&k"])
  assert(v.cdata == "a<raw & stuff>b")
  assert(v.empty == "" and v.t == true and v.f == false and v.i == -12 and v.hex == 31)
  assert(v.r == 1000 and v.inf == math.huge)
  assert(v.d.time == 978307200 and v.data.bytes == "hello")
  assert(ffi.istype("int64_t", v.big) and v.big == 9007199254740993LL)
  assert(table.concat(plist.keys(v), ",") == "e&k,cdata,empty,t,f,i,hex,r,inf,d,data,ea,ed,big")
end)

test("xml errors", function()
  for _, bad in ipairs({ "<plist><dict><key>a</key></dict></plist>", "<plist><foo/></plist>",
    "<plist><integer>abc</integer></plist>", "<plist><string>x</plist>", "nope",
    "<plist><integer>99999999999999999999</integer></plist>" }) do
    local ok, err = pcall(plist.decode, bad)
    assert(not ok and tostring(err):match("^plist: "), bad .. " -> " .. tostring(err))
  end
end)

test("encode errors", function()
  assert(not pcall(plist.encode, { [true] = 1 }))
  assert(not pcall(plist.encode, function() end))
  assert(not pcall(plist.encode, {}, { format = "json" }))
  local t = {}; t.self = t
  assert(not pcall(plist.encode, t))
  assert(not pcall(plist.encode, t, { format = "binary" }))
end)

test("table classification", function()
  assert(plist.encode({ 1, 2 }):find("<array>"))
  assert(not pcall(plist.encode, { 1, 2, x = 1 }))
  assert(plist.encode({}):find("<dict/>"))
  assert(plist.encode(plist.array()):find("<array/>"))
  assert(plist.encode(1e20):find("<real>1e%+20</real>"))
  assert(plist.encode(-0.5):find("<real>%-0.5</real>"))
end)

test("binary decode errors", function()
  assert(not pcall(plist.decode, "bplist00" .. string.rep("\0", 10)))
  assert(not pcall(plist.decode, "bplist00" .. string.rep("\255", 40)))
  assert(not pcall(plist.decode, "bplist01" .. string.rep("\0", 40)))
end)

------------------------------------------------------------------ get / set
test("get/set paths", function()
  local v = plist.decode(plist.encode({ A = { B = { 10, 20, { C = "x" } } }, ["0"] = "zero" }))
  assert(plist.get(v, "A:B:0") == 10 and plist.get(v, ":A:B:2:C") == "x" and plist.get(v, "0") == "zero")
  assert(plist.get(v, "A:B:9") == nil and plist.get(v, "A:Z:Q") == nil and plist.get(v, "A:B:0:x") == nil)
  assert(plist.get(v, "") == v)
  plist.set(v, "A:B:1", 21); assert(v.A.B[2] == 21)
  plist.set(v, "A:B:3", 40); assert(v.A.B[4] == 40)
  plist.set(v, "N:M:O", "new"); assert(v.N.M.O == "new" and getmetatable(v.N) == plist.dict_mt)
  plist.set(v, "A:B:0", nil); assert(v.A.B[1] == 21 and #v.A.B == 3)
  plist.set(v, "0", nil); assert(v["0"] == nil)
  assert(not pcall(plist.set, v, "A:B:9", 1))
  assert(not pcall(plist.set, v, "N:M:O:P", 1))
  assert(table.concat(plist.keys(v), ",") == "A,N")
end)

------------------------------------------------------------------ files
test("read/write atomic", function()
  local p = tmp()
  plist.write(p, sample(), { format = "binary" })
  assert(readfile(p):sub(1, 8) == "bplist00")
  local v = plist.read(p)
  assert(v.int == 42)
  plist.write(p, v)
  assert(readfile(p):sub(1, 5) == "<?xml")
  assert(not pcall(plist.read, p .. ".does-not-exist"))
end)

------------------------------------------------------------------ against the system tools
if mac then
  local function lint(p)
    local out, ok = sh("plutil -lint " .. q(p))
    assert(ok and out:match("OK"), out)
  end

  for _, fmt in ipairs({ "xml", "binary" }) do
    test("plutil -lint accepts our " .. fmt, function()
      local p = tmp()
      local v = sample()
      writefile(p, plist.encode(v, { format = fmt }))
      lint(p)
      -- plutil's own XML rendering equals ours byte for byte
      local out, ok = sh("plutil -convert xml1 -o - " .. q(p))
      assert(ok, out)
      local mine = plist.encode(v)
      assert(out == mine, "plutil xml differs:\n" .. out .. "\n---\n" .. mine)
    end)

    test("plutil json agrees for " .. fmt, function()
      local json = require("simdjson")
      local v = { s = "a\"b\\c é 🚀", i = -3, b = 4294967296, r = 0.25, t = true, f = false,
        a = { 1, "x", { y = 2 } }, d = { k = "v" } }
      local p = tmp()
      writefile(p, plist.encode(v, { format = fmt }))
      local out, ok = sh("plutil -convert json -o - " .. q(p))
      assert(ok, out)
      deq(json.parse(out), v)
    end)
  end

  test("decode plutil binary1 output", function()
    local p = tmp()
    writefile(p, plist.encode(sample()))
    local out, ok = sh("plutil -convert binary1 " .. q(p))
    assert(ok, out)
    local bytes = readfile(p)
    assert(bytes:sub(1, 8) == "bplist00")
    local v = plist.decode(bytes)
    local want = sample(); want.forced = 2
    deq(v, want)
  end)

  test("decode plutil xml1 output of a json file", function()
    local p = tmp()
    writefile(p, '{"x":[1,2,{"y":"z"}],"e":{},"n":-1.5}')
    local out, ok = sh("plutil -convert xml1 " .. q(p))
    assert(ok, out)
    deq(plist.decode(readfile(p)), { x = { 1, 2, { y = "z" } }, e = {}, n = -1.5 })
  end)

  test("Calculator Info.plist matches PlistBuddy", function()
    local path = "/System/Applications/Calculator.app/Contents/Info.plist"
    local info = plist.read(path)
    for _, key in ipairs({ "CFBundleIdentifier", "CFBundleShortVersionString", "CFBundleExecutable",
      "LSMinimumSystemVersion" }) do
      local out = sh("/usr/libexec/PlistBuddy -c " .. q("Print :" .. key) .. " " .. q(path))
      out = out:gsub("\n$", "")
      local mine = plist.get(info, key)
      if mine ~= nil then assert(tostring(mine) == out, key .. ": " .. tostring(mine) .. " vs " .. out) end
    end
    assert(plist.get(info, "CFBundleIdentifier") == "com.apple.calculator")
    -- binary form of the same file decodes identically
    local p = tmp()
    sh("plutil -convert binary1 -o " .. q(p) .. " " .. q(path))
    deq(plist.read(p), info)
  end)

  test("speed: decode ~1 MB", function()
    local big = plist.array()
    for i = 1, 6000 do
      big[i] = plist.dict({ name = "item " .. i, id = i, score = i / 7, on = i % 2 == 0,
        tags = plist.array({ "alpha", "beta", "gamma" }), blob = plist.data(string.rep("z", 24)) })
    end
    local res = {}
    for _, fmt in ipairs({ "xml", "binary" }) do
      local p = tmp()
      local t0 = os.clock()
      local bytes = plist.encode(big, { format = fmt })
      local t1 = os.clock()
      writefile(p, bytes)
      local v = plist.decode(bytes)
      local t2 = os.clock()
      assert(#v == 6000 and v[6000].id == 6000)
      lint(p)
      res[#res + 1] = string.format("%s %.2f MB: encode %.0f ms, decode %.0f ms", fmt, #bytes / 1e6,
        (t1 - t0) * 1000, (t2 - t1) * 1000)
    end
    print("speed: " .. table.concat(res, "; "))
  end)
else
  print("skipping plutil/PlistBuddy cross-checks (not macOS)")
end

for _, p in ipairs(tmpfiles) do os.remove(p) end
if failed > 0 then
  print(string.format("FAILED %d of %d tests", failed, count))
  os.exit(1)
end
print(string.format("ok %d tests", count))
