-- Run every tests/test_*.lua (each in its own luajit process, several at once) and report.
--   luajit tests/run.lua [name ...]      e.g. luajit tests/run.lua plist zip
package.path = "lib/?.lua;" .. package.path
local proc, fs = require("proc"), require("fs")

local names = {}
if #arg > 0 then
  for _, n in ipairs(arg) do names[#names + 1] = "tests/test_" .. n .. ".lua" end
else
  for _, e in ipairs(fs.list("tests")) do
    if e:match("^test_.*%.lua$") then names[#names + 1] = "tests/" .. e end
  end
  table.sort(names)
end

local jobs = {}
for i, n in ipairs(names) do jobs[i] = { argv = { arg[-1] or "luajit", n } } end
local results = proc.run_many(jobs, { parallel = 4 })
local failed = 0
for i, r in ipairs(results) do
  local last = (r.stdout:match("([^\n]*)\n?$") or "")
  if r.ok then
    print(string.format("PASS  %-28s %s", names[i], last))
  else
    failed = failed + 1
    print(string.format("FAIL  %-28s exit %s", names[i], tostring(r.code)))
    io.write(r.stdout, r.stderr)
  end
end
print(failed == 0 and "all passed" or failed .. " failed")
os.exit(failed == 0 and 0 or 1)
