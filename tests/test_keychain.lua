-- Uses throwaway items named luajitext-test.* in the login keychain and deletes them. Saves and restores the
-- clipboard. Never prints secret values.
package.path = "lib/?.lua;" .. package.path
local keychain, proc = require("keychain"), require("proc")
local n = 0
local function eq(a, b, msg) n = n + 1; if a ~= b then error((msg or "") .. ": got " .. tostring(a) .. " want " .. tostring(b), 2) end end

local saved_clip = keychain.clipboard.get()
local ok_all, err_all = pcall(function()
  local S, A = "luajitext-test.cli", "TEST_KEY"
  keychain.delete(S, A)
  eq(keychain.get(S, A), nil, "missing"); eq(select(2, keychain.get(S, A)), "not found")
  eq(keychain.exists(S, A), false)
  for _, v in ipairs({ "s3cr3t", 'quote" back\\slash $HOME `x`', "ünïcødé ✓", "\0\1\2binary\255", "" }) do
    assert(keychain.set(S, A, v))
    eq(keychain.get(S, A), v, "cli round trip")
  end
  assert(keychain.set(S, A, "v2"))
  -- the same item, read by security(1) directly (what other scripts do)
  eq(proc.output({ "security", "find-generic-password", "-s", S, "-a", A, "-w" }), "v2", "readable by security -w")
  -- the secret never appears in an argument list: set runs `security -i` with the command on stdin
  eq(keychain.delete(S, A), true); eq(keychain.get(S, A), nil, "deleted"); eq(select(2, keychain.delete(S, A)), "not found")
  local okq = pcall(keychain.get, "", A); eq(okq, false, "empty service rejected")

  -- ffi backend, on its own items
  keychain.use("ffi"); eq(keychain.backend, "ffi")
  local F = "luajitext-test.ffi"
  keychain.delete(F, A)
  eq(keychain.get(F, A), nil)
  for _, v in ipairs({ "abc", "multi\nline\nsecret", "\0\255", string.rep("x", 5000) }) do
    assert(keychain.set(F, A, v)); eq(keychain.get(F, A), v, "ffi round trip")
  end
  local t0 = os.clock(); for _ = 1, 50 do keychain.get(F, A) end
  local ffi_ms = (os.clock() - t0) * 1000 / 50
  eq(keychain.delete(F, A), true); eq(keychain.get(F, A), nil)
  keychain.use("security")
  io.stderr:write(string.format("keychain: ffi get %.2f ms (CPU)\n", ffi_ms))

  -- clipboard
  local cb = keychain.clipboard
  local cc = cb.change_count()
  assert(cb.set("clip ✓ text")); eq(cb.get(), "clip ✓ text"); eq(cb.change_count() > cc, true, "change count moves")
  eq(proc.output({ "pbpaste" }, { env = { LANG = "en_US.UTF-8" } }), "clip ✓ text", "pbpaste sees it")
  proc.run({ "pbcopy" }, { stdin = "from pbcopy ✓", env = { LANG = "en_US.UTF-8" } }); eq(cb.get(), "from pbcopy ✓", "we see pbcopy")
  cb.clear(); eq(cb.get(), nil, "cleared")

  -- from_clipboard: saves, clears clipboard
  local K = "luajitext-test.clip"
  keychain.delete(K, A)
  cb.set("  pasted-secret\n")
  eq(keychain.from_clipboard(K, A), "pasted-secret", "trimmed"); eq(cb.get(), nil, "clipboard cleared after save")
  eq(keychain.get(K, A), "pasted-secret")
  eq(keychain.require(K, A), "pasted-secret", "require returns the saved one without waiting")
  keychain.delete(K, A)
  eq(select(2, keychain.from_clipboard(K, A)), "clipboard: empty")
end)
-- restore the clipboard whatever happened
if saved_clip then keychain.clipboard.set(saved_clip) else keychain.clipboard.clear() end
for _, s in ipairs({ "luajitext-test.cli", "luajitext-test.ffi", "luajitext-test.clip" }) do pcall(keychain.delete, s, "TEST_KEY") end
if not ok_all then error(err_all, 0) end
print("ok " .. n .. " tests")
