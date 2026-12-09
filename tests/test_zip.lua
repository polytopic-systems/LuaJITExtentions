-- luajit tests/test_zip.lua  (run from the repository root; macOS for the ditto/codesign cross-checks)
package.path = "lib/?.lua;" .. package.path
local zip = require("zip")

local count, failed = 0, 0
local function test(name, fn)
  local ok, err = pcall(fn)
  count = count + 1
  if not ok then
    failed = failed + 1
    print("FAIL " .. name .. ": " .. tostring(err))
  end
end

local function sh(cmd)
  local r = os.execute("{ " .. cmd .. "; } >/dev/null 2>&1")
  return r == 0 or r == true
end
local function capture(cmd)
  local p = io.popen("{ " .. cmd .. "; } 2>&1")
  local out = p:read("*a")
  p:close()
  return out
end
local function readfile(path)
  local f = assert(io.open(path, "rb"))
  local s = f:read("*a")
  f:close()
  return s
end
local function writefile(path, s)
  local f = assert(io.open(path, "wb"))
  f:write(s)
  f:close()
end
local function q(s) return "'" .. s:gsub("'", "'\\''") .. "'" end

local function snapshot(dir)
  local w = zip.writer()
  zip.add_tree(w, dir, { keep_parent = false, method = "store" })
  local t = {}
  for _, e in ipairs(zip.read(w:finish())) do
    t[e.name] = e.type .. ":" .. e.mode .. ":" .. (e.linkname or (e.type == "file" and e:data() or ""))
  end
  return t
end
local function assert_same(a, b)
  local A, B = snapshot(a), snapshot(b)
  for k, v in pairs(A) do assert(B[k] == v, "trees differ at " .. k .. " (" .. a .. " vs " .. b .. ")") end
  for k in pairs(B) do assert(A[k], "only in " .. b .. ": " .. k) end
end

local TMP = capture("mktemp -d -t luajit-zip"):gsub("%s+$", "")
assert(TMP ~= "" and TMP:sub(1, 1) == "/", "mktemp failed")
local IS_MAC = sh("command -v ditto")

local function by_name(list)
  local t = {}
  for _, e in ipairs(list) do t[e.name] = e end
  return t
end

local text = string.rep("The quick brown fox jumps over the lazy dog. ", 2000)
local binary = {}
for i = 0, 65535 do binary[#binary + 1] = string.char((i * 7919 + math.floor(i / 256)) % 256) end
binary = table.concat(binary)

local function sample()
  local w = zip.writer()
  local t = 1700000000
  w:dir("pkg", { mode = 493, mtime = t })
  w:file("pkg/readme.txt", text, { mode = 420, mtime = t })
  w:file("pkg/stored.txt", text, { method = "store", mtime = t })
  w:file("pkg/empty", "", { mtime = t })
  w:file("pkg/blob.bin", binary, { mtime = t })
  w:file("pkg/run.sh", "#!/bin/sh\necho hi\n", { mode = 493, mtime = t })
  w:file("pkg/secret", "x", { mode = "600", mtime = t })
  w:symlink("pkg/link", "readme.txt", { mtime = t })
  w:file("pkg/caf\195\169.txt", "utf8", { mtime = t })
  return w:finish()
end
local SAMPLE = sample()
local sample_zip = TMP .. "/sample.zip"
writefile(sample_zip, SAMPLE)

test("round trip store and deflate", function()
  local e = by_name(zip.read(SAMPLE))
  assert(e["pkg/readme.txt"].method == "deflate" and e["pkg/readme.txt"].csize < #text)
  assert(e["pkg/readme.txt"]:data() == text)
  assert(e["pkg/stored.txt"].method == "store" and e["pkg/stored.txt"].csize == #text)
  assert(e["pkg/stored.txt"]:data() == text)
  assert(e["pkg/readme.txt"].crc == zip.crc32(text))
end)

test("empty file", function()
  local e = by_name(zip.read(SAMPLE))["pkg/empty"]
  assert(e.type == "file" and e.size == 0 and e.method == "store" and e:data() == "")
end)

test("binary data", function()
  local e = by_name(zip.read(SAMPLE))["pkg/blob.bin"]
  assert(e.size == #binary and e:data() == binary)
end)

test("dirs", function()
  local e = by_name(zip.read(SAMPLE))["pkg/"]
  assert(e and e.type == "dir" and e.mode == 493)
end)

test("symlinks", function()
  local e = by_name(zip.read(SAMPLE))["pkg/link"]
  assert(e.type == "symlink" and e.linkname == "readme.txt" and e.mode == 493 and e.method == "store")
end)

test("modes and mtimes", function()
  local e = by_name(zip.read(SAMPLE))
  assert(e["pkg/run.sh"].mode == 493)
  assert(e["pkg/secret"].mode == 384)
  assert(e["pkg/readme.txt"].mode == 420)
  assert(e["pkg/readme.txt"].mtime == 1700000000)
end)

test("UTF-8 flag only for non-ASCII names", function()
  local e = by_name(zip.read(SAMPLE))
  assert(bit.band(e["pkg/caf\195\169.txt"].flags, 0x800) ~= 0)
  assert(bit.band(e["pkg/readme.txt"].flags, 0x800) == 0)
end)

test("DOS time fallback: zip -X archive without extra fields", function()
  local src = TMP .. "/dos.txt"
  writefile(src, "dos")
  os.execute("touch -t 202403151234.57 " .. q(src))
  local path = TMP .. "/dos.zip"
  assert(sh("cd " .. q(TMP) .. " && zip -q -X dos.zip dos.txt"))
  local e = zip.read(readfile(path))[1]
  local real = zip.lstat(src).mtime
  assert(math.abs(e.mtime - real) <= 1, e.mtime .. " vs " .. real) -- DOS time has 2 s resolution (zip rounds up)
  assert(e:data() == "dos" and e.mode == 420)
end)

test("bad names refused by writer", function()
  local w = zip.writer()
  assert(not pcall(w.file, w, "../x", "a"))
  assert(not pcall(w.file, w, "/etc/x", "a"))
  assert(not pcall(w.file, w, "a/../../x", "a"))
end)

test("CRC mismatch detected", function()
  local w = zip.writer()
  w:file("a", "hello world", { method = "store" })
  local b = w:finish()
  local i = b:find("hello world", 1, true)
  local bad = b:sub(1, i - 1) .. "J" .. b:sub(i + 1)
  local ok, err = pcall(function() return zip.read(bad)[1]:data() end)
  assert(not ok and tostring(err):find("CRC"), err)
end)

test("archive comment and prepended bytes", function()
  local w = zip.writer({ comment = "hello comment" })
  w:file("a.txt", "abc")
  local b = "#!/bin/sh\nexit 0\n" .. w:finish()
  local list = zip.read(b)
  assert(list.comment == "hello comment" and list[1]:data() == "abc")
end)

test("unzip -t and zipinfo accept our archive", function()
  assert(sh("unzip -t " .. q(sample_zip)), "unzip -t failed")
  local info = capture("zipinfo " .. q(sample_zip))
  assert(info:find("lrwxr%-xr%-x.-pkg/link"), info)
  assert(info:find("%-rwxr%-xr%-x.-pkg/run%.sh"), info)
  assert(info:find("%-rw%-%-%-%-%-%-%-.-pkg/secret"), info)
  assert(info:find("drwxr%-xr%-x.-pkg/"), info)
end)

test("unzip extracts the same bytes", function()
  local d = TMP .. "/unzip-out"
  assert(sh("mkdir -p " .. q(d) .. " && cd " .. q(d) .. " && unzip -q " .. q(sample_zip)))
  assert(readfile(d .. "/pkg/blob.bin") == binary)
  assert(readfile(d .. "/pkg/readme.txt") == text)
  assert(capture("readlink " .. q(d .. "/pkg/link")):match("^readme%.txt"))
end)

test("ZIP64 forced on small data", function()
  local w = zip.writer({ zip64 = true })
  w:dir("d")
  w:file("d/a.txt", text)
  w:file("d/b.bin", binary, { method = "store" })
  w:symlink("d/l", "a.txt")
  local b = w:finish()
  assert(b:find("PK\6\6", 1, true) and b:find("PK\6\7", 1, true))
  local path = TMP .. "/z64.zip"
  writefile(path, b)
  assert(sh("unzip -t " .. q(path)), capture("unzip -t " .. q(path)))
  local e = by_name(zip.read(b))
  assert(e["d/a.txt"]:data() == text and e["d/b.bin"]:data() == binary and e["d/l"].linkname == "a.txt")
  local e2 = by_name(zip.open(path))
  assert(e2["d/b.bin"]:data() == binary)
end)

test("ZIP64 per entry", function()
  local w = zip.writer()
  w:file("a", text, { zip64 = true })
  w:file("b", "plain")
  local b = w:finish()
  local path = TMP .. "/z64e.zip"
  writefile(path, b)
  assert(sh("unzip -t " .. q(path)))
  local e = by_name(zip.read(b))
  assert(e.a:data() == text and e.b:data() == "plain")
end)

test("more than 65535 entries uses ZIP64 end records", function()
  local w = zip.writer()
  for i = 1, 65600 do w:file("f" .. i, "", { mtime = 0 }) end
  local b = w:finish()
  assert(b:find("PK\6\6", #b - 200, true))
  local list = zip.read(b)
  assert(#list == 65600 and list[65600].name == "f65600")
  local path = TMP .. "/many.zip"
  writefile(path, b)
  assert(sh("unzip -tq " .. q(path)))
end)

-- small tree with a symlink, an executable and a large (streamed) file
local tree = TMP .. "/tree/MyTool"
os.execute("mkdir -p " .. q(tree .. "/bin") .. " " .. q(tree .. "/lib/Versions/A"))
writefile(tree .. "/bin/tool", "#!/bin/sh\necho tool\n")
os.execute("chmod 755 " .. q(tree .. "/bin/tool"))
writefile(tree .. "/lib/Versions/A/data.txt", text)
os.execute("ln -s A " .. q(tree .. "/lib/Versions/Current"))
os.execute("ln -s Versions/Current/data.txt " .. q(tree .. "/lib/data.txt"))
local big = string.rep(binary, 100) -- 6.5 MB: above the streaming threshold
writefile(tree .. "/big.bin", big)

local tree_zip = TMP .. "/tree.zip"
test("add_tree with streaming writer", function()
  local fh = assert(io.open(tree_zip, "wb"))
  local w = zip.writer(fh)
  zip.add_tree(w, tree, { keep_parent = true })
  w:finish()
  fh:close()
  assert(sh("unzip -t " .. q(tree_zip)), capture("unzip -t " .. q(tree_zip)))
  local list = zip.open(tree_zip)
  local e = by_name(list)
  assert(list[1].name == "MyTool/")
  assert(e["MyTool/bin/tool"].mode == 493)
  assert(e["MyTool/lib/Versions/Current"].type == "symlink" and e["MyTool/lib/Versions/Current"].linkname == "A")
  assert(e["MyTool/big.bin"]:data() == big)
  list:close()
  -- names sorted, dirs before contents
  local names = {}
  for _, x in ipairs(zip.read(readfile(tree_zip))) do names[#names + 1] = x.name end
  assert(table.concat(names, ","):find("MyTool/,MyTool/big.bin,MyTool/bin/,MyTool/bin/tool,MyTool/lib/", 1, true))
end)

test("streaming writer with forced ZIP64 (patched ZIP64 local headers)", function()
  local path = TMP .. "/tree64.zip"
  local fh = assert(io.open(path, "wb"))
  local w = zip.writer(fh, { zip64 = true })
  zip.add_tree(w, tree)
  w:finish()
  fh:close()
  assert(sh("unzip -t " .. q(path)), capture("unzip -t " .. q(path)))
  local list = zip.open(path)
  local e = by_name(list)
  assert(e["MyTool/big.bin"].method == "deflate" and e["MyTool/big.bin"]:data() == big)
  assert(e["MyTool/lib/data.txt"].linkname == "Versions/Current/data.txt")
  list:close()
end)

test("add_tree without keep_parent and with prefix", function()
  local w = zip.writer()
  zip.add_tree(w, tree, { keep_parent = false, prefix = "Payload" })
  local e = by_name(zip.read(w:finish()))
  assert(e["Payload/bin/tool"] and not e["Payload/MyTool/bin/tool"])
end)

test("our extract of the tree", function()
  local d = TMP .. "/x1"
  zip.extract(tree_zip, d)
  assert(readfile(d .. "/MyTool/big.bin") == big)
  assert(zip.lstat(d .. "/MyTool/bin/tool").mode == 493)
  assert(capture("readlink " .. q(d .. "/MyTool/lib/Versions/Current")):match("^A\n"))
  assert(readfile(d .. "/MyTool/lib/data.txt") == text)
  local st = zip.lstat(d .. "/MyTool/bin/tool")
  assert(st.mtime == zip.lstat(tree .. "/bin/tool").mtime)
  assert(zip.extract(readfile(tree_zip), TMP .. "/x1b") > 0) -- from bytes
  assert_same(d, TMP .. "/x1b")
end)

test("extract refuses escaping paths", function()
  local function raw_zip(name)
    -- the writer refuses such names, so patch one in: same length as the placeholder
    local w = zip.writer()
    local ph = string.rep("A", #name)
    w:file(ph, "evil", { method = "store" })
    return (w:finish():gsub(ph, name))
  end
  for _, n in ipairs({ "../evil1", "/tmp/ev2", "a/../../e3" }) do
    local ok, err = pcall(zip.extract, raw_zip(n), TMP .. "/x2")
    assert(not ok and tostring(err):find("zip:"), n)
  end
  assert(not sh("test -e " .. q(TMP .. "/evil1")))
end)

test("extract never writes through a symlink", function()
  local outside = TMP .. "/outside"
  os.execute("mkdir -p " .. q(outside))
  local w = zip.writer()
  w:symlink("link", outside)
  w:file("link/pwned", "x")
  local ok, err = pcall(zip.extract, w:finish(), TMP .. "/x3")
  assert(not ok and tostring(err):find("non%-directory"), err)
  assert(not sh("test -e " .. q(outside .. "/pwned")))
  assert(capture("readlink " .. q(TMP .. "/x3/link")):find(outside, 1, true)) -- the link itself is created
  -- a symlink entry followed by a file of the same name replaces the link, not its target
  writefile(outside .. "/victim", "keep")
  local w2 = zip.writer()
  w2:symlink("v", outside .. "/victim")
  w2:file("v", "new")
  zip.extract(w2:finish(), TMP .. "/x4")
  assert(readfile(outside .. "/victim") == "keep" and readfile(TMP .. "/x4/v") == "new")
end)

if IS_MAC then
  -- an ad-hoc signed app bundle with an executable resource and a versioned framework (symlinks)
  local function make_bundle(dir)
    local c = dir .. "/Tiny.app/Contents"
    local fw = c .. "/Frameworks/Foo.framework"
    os.execute("mkdir -p " .. q(c .. "/MacOS") .. " " .. q(c .. "/Resources") .. " " .. q(fw .. "/Versions/A/Resources"))
    local plist = [[<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>CFBundleExecutable</key><string>%s</string>
<key>CFBundleIdentifier</key><string>com.example.%s</string><key>CFBundlePackageType</key><string>%s</string></dict></plist>
]]
    writefile(c .. "/Info.plist", plist:format("Tiny", "tiny", "APPL"))
    writefile(fw .. "/Versions/A/Resources/Info.plist", plist:format("Foo", "foo", "FMWK"))
    writefile(c .. "/Resources/run.sh", "#!/bin/sh\necho hi\n")
    os.execute("chmod 755 " .. q(c .. "/Resources/run.sh"))
    assert(sh("cp /usr/bin/true " .. q(c .. "/MacOS/Tiny") .. " && cp /usr/bin/true " .. q(fw .. "/Versions/A/Foo")))
    assert(sh("cd " .. q(fw) .. " && ln -s A Versions/Current && ln -s Versions/Current/Foo Foo && " ..
      "ln -s Versions/Current/Resources Resources"))
    assert(sh("codesign -f -s - " .. q(fw) .. " && codesign -f -s - " .. q(dir .. "/Tiny.app")))
    return dir .. "/Tiny.app"
  end
  local function verify(app)
    return capture("codesign --verify --deep --strict " .. q(app) .. "; echo rc=$?")
  end
  local function zip_tree(src, out)
    local fh = assert(io.open(out, "wb"))
    local w = zip.writer(fh)
    zip.add_tree(w, src, { keep_parent = true })
    w:finish()
    fh:close()
  end
  local TINY = make_bundle(TMP .. "/bundle")

  test("ditto -x -k extracts our zip of a tree", function()
    local d = TMP .. "/x5"
    assert(sh("ditto -x -k " .. q(tree_zip) .. " " .. q(d)))
    assert_same(tree, d .. "/MyTool")
    assert(capture("readlink " .. q(d .. "/MyTool/lib/Versions/Current")):match("^A\n"))
    assert(zip.lstat(d .. "/MyTool/bin/tool").mode == 493)
    assert(zip.lstat(d .. "/MyTool/lib/data.txt").fmt == 0xA000)
  end)

  test("read a ditto -c -k --keepParent app bundle", function()
    assert(verify(TINY):find("rc=0"), verify(TINY))
    local dz = TMP .. "/ditto.zip"
    assert(sh("ditto -c -k --keepParent " .. q(TINY) .. " " .. q(dz)))
    local list = zip.open(dz)
    local e = by_name(list)
    local cur = e["Tiny.app/Contents/Frameworks/Foo.framework/Versions/Current"]
    assert(cur and cur.type == "symlink" and cur.linkname == "A")
    local top = e["Tiny.app/Contents/Frameworks/Foo.framework/Foo"]
    assert(top and top.type == "symlink" and top.linkname == "Versions/Current/Foo")
    local exe = e["Tiny.app/Contents/MacOS/Tiny"]
    assert(exe and exe.mode == 493 and bit.band(exe.flags, 8) ~= 0) -- ditto writes data descriptors
    assert(e["Tiny.app/Contents/Resources/run.sh"].mode == 493)
    local files = 0
    for _, x in ipairs(list) do
      if x.type == "file" then
        assert(#x:data() == x.size) -- data() checks size and CRC
        files = files + 1
      end
    end
    assert(files >= 6, files)
    local ad = 0
    for _, x in ipairs(list) do if zip.is_appledouble(x) then ad = ad + 1 end end
    assert(ad > 0, "expected ditto to store AppleDouble entries")
    list:close()
    local dk = TMP .. "/x6k"
    zip.extract(dz, dk, { appledouble = true })
    assert(zip.lstat(dk .. "/Tiny.app/Contents/._Info.plist"))
    local d = TMP .. "/x6"
    zip.extract(dz, d)
    assert_same(TINY, d .. "/Tiny.app")
    assert(verify(d .. "/Tiny.app"):find("rc=0"), verify(d .. "/Tiny.app"))
  end)

  test("signed bundle via add_tree survives ditto -x -k: codesign --verify --deep --strict", function()
    local cz = TMP .. "/tiny.zip"
    zip_tree(TINY, cz)
    assert(sh("unzip -tq " .. q(cz)))
    local d = TMP .. "/x7"
    assert(sh("ditto -x -k " .. q(cz) .. " " .. q(d)))
    assert(verify(d .. "/Tiny.app"):find("rc=0"), verify(d .. "/Tiny.app"))
    local d2 = TMP .. "/x7b"
    zip.extract(cz, d2)
    assert(verify(d2 .. "/Tiny.app"):find("rc=0"), verify(d2 .. "/Tiny.app"))
  end)

  -- Any copy of Calculator outside the sealed system volume fails --strict with "resource envelope is obsolete
  -- (custom omit rules)" (cp -R does too), so the check is: our round trip verifies exactly like cp -R.
  test("Calculator.app via add_tree + ditto -x -k verifies like a cp -R copy", function()
    local ref = TMP .. "/calc-ref"
    assert(sh("mkdir -p " .. q(ref) .. " && cp -R /System/Applications/Calculator.app " .. q(ref)))
    local cz = TMP .. "/calc.zip"
    zip_tree("/System/Applications/Calculator.app", cz)
    assert(sh("unzip -tq " .. q(cz)))
    local d, d2 = TMP .. "/x8", TMP .. "/x8b"
    assert(sh("ditto -x -k " .. q(cz) .. " " .. q(d)))
    zip.extract(cz, d2)
    local function norm(s, dir) return (s:gsub(dir:gsub("%p", "%%%0"), "<dir>")) end
    local want = norm(verify(ref .. "/Calculator.app"), ref)
    assert(norm(verify(d .. "/Calculator.app"), d) == want, verify(d .. "/Calculator.app"))
    assert(norm(verify(d2 .. "/Calculator.app"), d2) == want, verify(d2 .. "/Calculator.app"))
    assert_same(ref .. "/Calculator.app", d .. "/Calculator.app")
  end)

  -- A real third-party app with Sparkle.framework, if one is installed (or ZIP_TEST_APP=/path/App.app).
  local real
  for _, p in ipairs({ os.getenv("ZIP_TEST_APP") or "", "/Applications/KeepingYouAwake.app",
    "/Applications/LidRun.app", "/Applications/Pearcleaner.app" }) do
    if p ~= "" and zip.lstat(p) then real = p; break end
  end
  if real then
    test("installed app " .. real .. " via add_tree + ditto -x -k passes codesign --strict", function()
      local cz = TMP .. "/real.zip"
      zip_tree(real, cz)
      local d = TMP .. "/x9"
      assert(sh("ditto -x -k " .. q(cz) .. " " .. q(d)))
      local app = d .. "/" .. real:match("([^/]+)$")
      assert(verify(app):find("rc=0"), verify(app))
    end)
  end
end

os.execute("rm -rf " .. q(TMP))
if failed > 0 then
  print(failed .. " of " .. count .. " tests failed")
  os.exit(1)
end
print("ok " .. count .. " tests")
