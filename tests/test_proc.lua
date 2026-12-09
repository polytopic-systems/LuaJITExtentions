package.path = "lib/?.lua;" .. package.path
local proc, fs = require("proc"), require("fs")
local n = 0
local function eq(a, b, msg) n = n + 1; if a ~= b then error((msg or "") .. ": got " .. tostring(a) .. " want " .. tostring(b), 2) end end

local r = proc.run({ "echo", "hello", "a b" })
eq(r.ok, true); eq(r.code, 0); eq(r.stdout, "hello a b\n"); eq(r.stderr, "")
r = proc.run({ "sh", "-c", "echo out; echo err >&2; exit 3" })
eq(r.ok, false); eq(r.code, 3); eq(r.stdout, "out\n"); eq(r.stderr, "err\n")
r = proc.run({ "sh", "-c", "echo out; echo err >&2" }, { merge = true }); eq(r.stdout, "out\nerr\n", "merge")
-- arguments are passed as-is: no shell expansion
eq(proc.output({ "printf", "%s|", "$HOME", "*", "it's" }), "$HOME|*|it's|", "no shell")
-- stdin, large in and out (pipe buffers are 64 KB: needs the poll loop to avoid deadlock)
local big = string.rep("0123456789abcdef", 200000) -- 3.2 MB
r = proc.run({ "cat" }, { stdin = big }); eq(r.stdout == big, true, "3.2 MB through cat"); eq(#r.stdout, #big)
eq(proc.run({ "cat" }).stdout, "", "default stdin is /dev/null")
r = proc.run({ "head", "-c", "10" }, { stdin = big }); eq(r.stdout, "0123456789", "early exit while feeding stdin")
-- env, cwd
eq(proc.output({ "sh", "-c", "echo $FOO" }, { env = { FOO = "bar" } }), "bar")
eq(proc.output({ "sh", "-c", "echo ${HOME:+set}" }, { env = { HOME = false } }), "", "env false removes")
eq(proc.output({ "/usr/bin/env" }, { env_clear = true, env = { ONLY = "1" } }), "ONLY=1")
eq(proc.output({ "pwd" }, { cwd = "/usr/bin" }), "/usr/bin")
eq(proc.environ().PATH ~= nil, true, "environ")
-- errors
r = proc.run({ "definitely-not-a-program-xyz" }); eq(r.ok, false); eq(r.code, 127); n = n + 1; assert(r.stderr:match("No such file"))
local ok, e = pcall(proc.output, { "sh", "-c", "echo nope >&2; exit 2" }); eq(ok, false); n = n + 1; assert(e:match("exited 2: nope"), e)
r = proc.run({ "sh", "-c", "kill -9 $$" }); eq(r.signal, 9); eq(r.code, 137)
-- timeout
local t0 = os.time()
r = proc.run({ "sleep", "30" }, { timeout = 0.5 }); eq(r.timed_out, true); eq(r.signal, 15); eq(os.time() - t0 < 5, true, "timeout fast")
-- on_output streaming
local chunks = {}
proc.run({ "sh", "-c", "echo a; echo b >&2" }, { on_output = function(c, s) chunks[#chunks + 1] = s .. ":" .. c end })
table.sort(chunks); eq(table.concat(chunks), "stderr:b\nstdout:a\n")
-- inherit
eq(proc.run({ "true" }, { inherit = true }).ok, true, "inherit")
-- run_many: parallel really overlaps (8 x 0.5 s sleeps with parallel 8 finish well under 4 s)
local jobs = {}
for i = 1, 8 do jobs[i] = { argv = { "sh", "-c", "sleep 0.5; echo " .. i } } end
local wall0 = tonumber(proc.output({ "perl", "-MTime::HiRes=time", "-e", "printf q(%.3f), time" }))
local done_order = {}
local res = proc.run_many(jobs, { parallel = 8, on_done = function(i) done_order[#done_order + 1] = i end })
local wall = tonumber(proc.output({ "perl", "-MTime::HiRes=time", "-e", "printf q(%.3f), time" })) - wall0
for i = 1, 8 do eq(res[i].stdout, i .. "\n", "result order " .. i) end
eq(#done_order, 8); eq(wall < 2, true, string.format("parallel wall time %.2fs", wall))
-- run_many with a small limit still finishes all, in order, and mixes failures
jobs = {}
for i = 1, 20 do jobs[i] = { "sh", "-c", "exit " .. (i % 3) } end
res = proc.run_many(jobs, { parallel = 3 })
for i = 1, 20 do eq(res[i].code, i % 3) end
-- shell helpers
eq(proc.quote("simple-1.0"), "simple-1.0"); eq(proc.quote("it's here"), "'it'\\''s here'")
eq(proc.shell("echo " .. proc.quote("it's") .. " | tr a-z A-Z").stdout, "IT'S\n")
eq(proc.which("sh"), "/bin/sh"); eq(proc.which("no-such-tool-xyz"), nil)
-- speed: spawn cost vs io.popen
local N = 200
local c0 = tonumber(proc.output({ "perl", "-MTime::HiRes=time", "-e", "printf q(%.4f), time" }))
for _ = 1, N do proc.run({ "true" }) end
local c1 = tonumber(proc.output({ "perl", "-MTime::HiRes=time", "-e", "printf q(%.4f), time" }))
for _ = 1, N do local p = io.popen("true"); p:read("*a"); p:close() end
local c2 = tonumber(proc.output({ "perl", "-MTime::HiRes=time", "-e", "printf q(%.4f), time" }))
io.stderr:write(string.format("proc: spawn %.2f ms each, io.popen %.2f ms each\n", (c1 - c0) * 1000 / N, (c2 - c1) * 1000 / N))
print("ok " .. n .. " tests")
