package.path = "lib/?.lua;" .. package.path
local fs = require("fs")
local n = 0
local function eq(a, b, msg) n = n + 1; if a ~= b then error((msg or "") .. ": got " .. tostring(a) .. " want " .. tostring(b), 2) end end
local function sh(cmd) local p = io.popen(cmd); local s = p:read("*a"); p:close(); return (s:gsub("\n$", "")) end

local root = assert(fs.mkdtemp("fs-test"))
eq(fs.isdir(root), true, "mkdtemp")
eq(fs.stat(root).mode, 448, "mkdtemp is 0700")

-- mkdir_p, write, read, stat
assert(fs.mkdir_p(root .. "/a/b/c"))
eq(fs.isdir(root .. "/a/b/c"), true)
assert(fs.write(root .. "/a/file.txt", "hello\n", { mode = 493 }))
eq(fs.read(root .. "/a/file.txt"), "hello\n")
local st = fs.stat(root .. "/a/file.txt")
eq(st.type, "file"); eq(st.size, 6); eq(st.mode, 493, "mode 0755")
eq(st.mode, tonumber(sh("stat -f %Lp " .. root .. "/a/file.txt"), 8), "mode matches stat(1)")
eq(math.floor(st.mtime), tonumber(sh("stat -f %m " .. root .. "/a/file.txt")), "mtime matches stat(1)")
eq(st.ino, tonumber(sh("stat -f %i " .. root .. "/a/file.txt")), "inode matches stat(1)")
assert(fs.append(root .. "/a/file.txt", "more\n"))
eq(fs.read(root .. "/a/file.txt"), "hello\nmore\n")
assert(fs.write(root .. "/a/atomic.txt", "x", { atomic = true }))
eq(fs.read(root .. "/a/atomic.txt"), "x")
eq(#fs.list(root .. "/a"), 3, "no temp file left by atomic write")

-- links
assert(fs.symlink("file.txt", root .. "/a/link"))
eq(fs.islink(root .. "/a/link"), true); eq(fs.isfile(root .. "/a/link"), true, "follows")
eq(fs.lstat(root .. "/a/link").type, "link"); eq(fs.readlink(root .. "/a/link"), "file.txt")
eq(fs.realpath(root .. "/a/link"), fs.realpath(root) .. "/a/file.txt")

-- errors
local ok, err = fs.stat(root .. "/nope"); eq(ok, nil); n = n + 1; assert(err:match("No such file"), err)
eq(fs.exists(root .. "/nope"), false)
ok, err = fs.mkdir(root .. "/a"); eq(ok, nil); n = n + 1; assert(err:match("exists"), err)

-- list, walk, find, prune
fs.write(root .. "/a/b/one.lua", "1"); fs.write(root .. "/a/b/c/two.lua", "2"); fs.mkdir_p(root .. "/a/node_modules/x")
fs.write(root .. "/a/node_modules/x/skip.lua", "")
eq(table.concat(fs.list(root .. "/a"), ","), "atomic.txt,b,file.txt,link,node_modules")
local found = fs.find(root, "%.lua$", { prune = function(_, name) return name == "node_modules" end })
eq(#found, 2, "find with prune"); eq(found[1], root .. "/a/b/c/two.lua", "depth-first sorted")
eq(#fs.find(root, "%.lua$"), 3, "find without prune")
local count = 0
for _ in fs.walk(root) do count = count + 1 end
eq(count, tonumber(sh("find " .. root .. " -mindepth 1 | wc -l")), "walk visits what find(1) does")

-- copy (clone on APFS), utime, chmod, rename
assert(fs.utime(root .. "/a/file.txt", 1700000000.5))
eq(math.floor(fs.stat(root .. "/a/file.txt").mtime), 1700000000)
assert(fs.copy(root .. "/a/file.txt", root .. "/copy.txt"))
eq(fs.read(root .. "/copy.txt"), "hello\nmore\n"); eq(fs.stat(root .. "/copy.txt").mode, 493, "copy keeps mode")
eq(math.floor(fs.stat(root .. "/copy.txt").mtime), 1700000000, "copy keeps mtime")
assert(fs.chmod(root .. "/copy.txt", 384)); eq(fs.stat(root .. "/copy.txt").mode, 384)
assert(fs.rename(root .. "/copy.txt", root .. "/moved.txt")); eq(fs.exists(root .. "/copy.txt"), false)

-- paths
eq(fs.join("a", "b/", "c"), "a/b/c"); eq(fs.join("a", "/abs", "x"), "/abs/x"); eq(fs.join("a", "", "b"), "a/b")
eq(fs.dirname("/x/y/z.txt"), "/x/y"); eq(fs.dirname("z.txt"), "."); eq(fs.dirname("/z"), "/"); eq(fs.dirname("a/b/"), "a")
eq(fs.basename("/x/y/z.txt"), "z.txt"); eq(fs.basename("/x/y/"), "y"); eq(fs.ext("App.tar.gz"), ".gz"); eq(fs.ext(".zshrc"), "")
local here = fs.cwd(); assert(fs.chdir(root)); eq(fs.cwd(), fs.realpath(root)); eq(fs.abspath("q"), fs.realpath(root) .. "/q"); fs.chdir(here)

-- rm_rf does not follow links out of the tree
local outside = assert(fs.mkdtemp("fs-outside")); fs.write(outside .. "/keep", "k")
fs.symlink(outside, root .. "/a/outlink")
assert(fs.rm_rf(root)); eq(fs.exists(root), false); eq(fs.read(outside .. "/keep"), "k", "rm_rf kept the link target")
fs.rm_rf(outside); eq(fs.rm_rf(outside), true, "rm_rf of missing path is fine")

-- speed: stat vs popen
local t0 = os.clock(); for _ = 1, 10000 do fs.isdir("/usr/bin") end
io.stderr:write(string.format("fs: 10000 isdir in %.1f ms\n", (os.clock() - t0) * 1000))
print("ok " .. n .. " tests")
