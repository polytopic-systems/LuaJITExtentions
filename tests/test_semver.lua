package.path = "lib/?.lua;" .. package.path
local sv = require("semver")
local n = 0
local function eq(a, b, msg) n = n + 1; if a ~= b then error((msg or "") .. ": got " .. tostring(a) .. " want " .. tostring(b), 2) end end

local v = sv.parse("v1.4.0-beta.2+build.7")
eq(v.major, 1); eq(v.minor, 4); eq(v.patch, 0); eq(v.pre[1], "beta"); eq(v.pre[2], 2); eq(v.build, "build.7")
eq(tostring(v), "1.4.0-beta.2+build.7")
eq(tostring(sv.parse("1.4")), "1.4.0"); eq(sv.parse("1.4", true), nil, "strict"); eq(sv.parse("01.2.3"), nil, "leading 0")
eq(sv.parse("1.2.3-"), nil); eq(sv.parse("1.2.3.4"), nil); eq(sv.parse("abc"), nil); eq(sv.parse("1.2.3-a..b"), nil)

-- SemVer 2.0 spec section 11 ordering
local order = { "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11",
  "1.0.0-rc.1", "1.0.0", "1.0.1", "1.1.0", "1.10.0", "2.0.0" }
for i = 1, #order - 1 do
  eq(sv.compare(order[i], order[i + 1]), -1, order[i] .. " < " .. order[i + 1])
  eq(sv.compare(order[i + 1], order[i]), 1)
end
eq(sv.compare("1.0.0+a", "1.0.0+b"), 0, "build ignored")
local shuffled = { "1.10.0", "1.0.0-beta", "2.0.0", "1.0.0", "1.0.0-alpha", "1.1.0" }
sv.sort(shuffled); eq(table.concat(shuffled, ","), "1.0.0-alpha,1.0.0-beta,1.0.0,1.1.0,1.10.0,2.0.0")
eq(sv.max({ "1.2.0", "1.10.0", "1.9.9" }), "1.10.0")
eq(sv.lt("1.4.0", "1.4.1"), true); eq(sv.eq("1.4", "1.4.0"), true); eq(sv.ge("2.0.0", "2.0.0-rc.1"), true)

eq(sv.bump("1.4.1", "patch"), "1.4.2"); eq(sv.bump("1.4.1", "minor"), "1.5.0"); eq(sv.bump("1.4.1", "major"), "2.0.0")
eq(sv.bump("1.4.1", "pre"), "1.4.2-beta.1"); eq(sv.bump("1.4.2-beta.1", "pre"), "1.4.2-beta.2")
eq(sv.bump("1.4.2-rc", "pre"), "1.4.2-rc.1"); eq(sv.bump("1.4.2-beta.3", "patch"), "1.4.2")
eq(sv.bump("2.0.0-rc.1", "major"), "2.0.0"); eq(sv.bump("1.4.1", "pre", "rc"), "1.4.2-rc.1")

-- ranges (cases checked against npm semver's documented behaviour)
local R = {
  { "1.4.2", ">=1.4.0 <2.0.0", true }, { "2.0.0", ">=1.4.0 <2.0.0", false },
  { "1.9.0", "^1.4.0", true }, { "2.0.0", "^1.4.0", false }, { "0.2.5", "^0.2.3", true }, { "0.3.0", "^0.2.3", false },
  { "0.0.4", "^0.0.3", false }, { "1.4.9", "~1.4.1", true }, { "1.5.0", "~1.4.1", false }, { "1.4.0", "~1.4.1", false },
  { "1.7.3", "1.x", true }, { "2.0.0", "1.x", false }, { "1.2.9", "1.2", true }, { "3.0.0", "*", true },
  { "1.2.3", "=1.2.3", true }, { "1.2.4", "1.2.3", false }, { "1.5.0", "1.2.3 - 1.5", true }, { "1.6.0", "1.2.3 - 1.5", false },
  { "3.1.0", "<1.0.0 || >=3.0.0", true }, { "2.1.0", "<1.0.0 || >=3.0.0", false }, { "1.3.0", ">1.2", true },
  { "1.2.9", ">1.2", false }, { "1.2.9", "<=1.2", true }, { "1.3.0", "<=1.2", false }, { "1.2.0", ">= 1.2.0", true },
  { "1.4.0-beta.1", "^1.3.0", false }, { "1.4.0-beta.2", ">=1.4.0-beta.1", true }, { "1.5.0-beta.2", ">=1.4.0-beta.1", false },
  { "1.4.0-beta.1", "^1.3.0", true, { include_prerelease = true } },
}
for _, c in ipairs(R) do eq(sv.satisfies(c[1], c[2], c[4]), c[3], c[1] .. " in " .. c[2]) end

eq(sv.compare_dotted("27.1", "27.0.3"), 1); eq(sv.compare_dotted("1.4.1.138", "1.4.1.138"), 0)
eq(sv.compare_dotted("202612091200", "202612091159"), 1); eq(sv.compare_dotted("1.10", "1.9"), 1); eq(sv.compare_dotted("2", "2.0.0"), 0)
local ok = pcall(sv.compare, "nope", "1.0.0"); eq(ok, false, "compare raises on bad input")

-- sort: the fast numeric key (releases) mixed with full comparisons (pre-releases, parts past 65535), stable for equals
local mixed = { "1.0.0", "70000.0.0", "1.0.0-rc.1", "v1.0", "0.70000.1", "1.0.0+b2", "0.9.9", "1.0.0-beta", "65535.65535.65535" }
sv.sort(mixed)
eq(table.concat(mixed, " "), "0.9.9 0.70000.1 1.0.0-beta 1.0.0-rc.1 1.0.0 v1.0 1.0.0+b2 65535.65535.65535 70000.0.0",
  "sort mixes key and full comparisons, keeps equal versions in order")
eq(sv.parse("1.02.3"), nil, "fast path still rejects leading zeros")
eq(sv.max({ "1.0.0-rc.1", "1.0.0", "0.9.0" }), "1.0.0")
ok = pcall(sv.sort, { "1.0.0", "junk" }); eq(ok, false, "sort raises on bad input")
print("ok " .. n .. " tests")
