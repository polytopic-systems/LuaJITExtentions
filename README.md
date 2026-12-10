# LuaJITExtentions

Small libraries for LuaJIT, built on its FFI and the system's own C libraries. No C compiler or build step needed.
Each module is a single file in `lib/`. Copy it into your project, or add `lib/` to `package.path`. A few use
another: `appcast` needs `crypto` and `base64`, `keychain` needs `proc`, and `zip` needs `zlib`.

## Modules

### `curl` — HTTP client over libcurl

Binds the system libcurl (`ffi.load("curl")`; macOS ships it, and on Linux install `libcurl4`). Each handle has its
own in-memory cookie engine, so a login and the requests after it share cookies.

```lua
local curl = require("curl")
local h = curl.easy({ timeout = 30, useragent = "my-tool/1.0" })

local status, body = h:request({
  method = "POST",                         -- GET (default), POST, PUT, DELETE, ...
  url = "https://httpbin.org/post",
  headers = { "Content-Type: application/json" },
  body = '{"hello":"world"}',
  follow = true,                           -- follow redirects
})

for _, c in ipairs(h:cookies()) do print(c.domain, c.name, c.value) end
h:add_cookie("example.com", "session", "abc")   -- seed a cookie
print(h:escape("a b&c"))                        -- URL-encode
```

`request` returns the status code and the body. It raises an error on transport failures (DNS, TLS, timeout),
not on HTTP error statuses. Handles are freed by the garbage collector.

Run the example from the repo root:

```bash
luajit examples/get.lua https://example.com
```

### `hash`: SHA-256

CommonCrypto on macOS (no library to load), libcrypto (OpenSSL) elsewhere.

```lua
local hash = require("hash")
hash.sha256_hex("abc")             -- "ba7816bf..."
hash.sha256("abc")                 -- 32 raw bytes
hash.sha256_file("big.iso")        -- hex digest, read in 1 MB chunks
local h = hash.sha256_new(); h:update("a"); h:update("bc"); print(h:hex())
```

### `zlib`: gzip, zlib and raw deflate

Binds the system zlib (`libz`, on macOS and nearly every Linux).

```lua
local zlib = require("zlib")
local gz = zlib.gzip(data, 9)      -- gzip file bytes (level 0-9, default 6)
local data = zlib.gunzip(gz)       -- gzip or zlib input; concatenated gzip members are joined
zlib.deflate(data, 6, -15)         -- window bits: 15 zlib, -15 raw deflate, 31 gzip
zlib.inflate(raw, -15)             -- 47 detects gzip or zlib
```

### `tar`: read and write tar archives

Pure Lua. Writes ustar headers and adds a PAX header when a path is too long for ustar. Owner is 0/0 with empty
user and group names unless given. Reads ustar, PAX (`path`, `linkpath`) and GNU long names.

```lua
local tar, zlib = require("tar"), require("zlib")
local w = tar.writer()
w:dir("app")                                         -- mode 0755
w:file("app/run.sh", "#!/bin/sh\n", { mode = 493, mtime = os.time() })
w:symlink("app/latest", "run.sh")
local tgz = zlib.gzip(w:finish())

for _, e in ipairs(tar.read(zlib.gunzip(tgz))) do
  print(e.type, e.name, e.size)                      -- e.data holds the bytes of a file
end
```

`luajit examples/targz.lua out.tar.gz` makes a small archive with all three and reads it back.

### `fs`: files and directories

libc over FFI: `stat`, `opendir`, `mkdir` and friends without a shell. `fs.isdir` takes about 1 µs; the
`io.popen("test -d ...")` it replaces takes 6–9 ms.

```lua
local fs = require("fs")
local st = fs.stat("App.app")           -- { type = "dir", mode = 493, size, mtime, ... } or nil, err
fs.mkdir_p("build/out"); fs.rm_rf("build/tmp")
fs.write("version.txt", "1.4.1\n", { atomic = true })
for path, st in fs.walk("Sources", { prune = function(_, name) return name == ".build" end }) do print(path) end
fs.find(".", "%.swift$", { prune = function(_, n) return n == "node_modules" or n == ".git" end })
fs.copy("big.dmg", "copy.dmg")          -- APFS clone on macOS (like cp -c), keeps mode and times
local tmp = fs.mkdtemp("release")       -- private temp directory
```

Also `lstat`, `exists`, `isfile`, `islink`, `list`, `symlink`, `readlink`, `realpath`, `rename`, `chmod`, `utime`,
`cwd`, `chdir`, `join`, `dirname`, `basename`, `ext`, `abspath`. Calls that can fail return `nil, err`.

### `proc`: run programs, many at once

`posix_spawn` over FFI: arguments are passed as-is (no shell quoting), stdout and stderr are captured separately,
and `run_many` drives any number of programs from one `poll()` loop, which is how LuaJIT does work in parallel
without threads. Spawning takes about 2.7 ms against 5.4 ms for `io.popen`.

```lua
local proc = require("proc")
local r = proc.run({ "codesign", "--verify", "--deep", "--strict", "App.app" })
if not r.ok then io.stderr:write(r.stderr) end              -- r.code, r.signal, r.stdout, r.stderr
local sdk = proc.output({ "xcrun", "--show-sdk-path" })      -- raises with stderr if the exit code isn't 0
proc.run({ "xcodebuild", "-scheme", "App" }, { cwd = "App", env = { NSUnbufferedIO = "YES" },
  on_output = function(chunk) io.write(chunk) end, timeout = 1800 })
proc.run({ "wrangler", "secret", "put", "KEY" }, { stdin = secret })   -- secrets on stdin, never in argv
local results = proc.run_many({                                         -- results come back in job order
  { argv = { "codesign", "--verify", "A.app" } },
  { argv = { "codesign", "--verify", "B.app" } },
}, { parallel = 8 })
```

Also `merge` (stderr into stdout), `inherit` (share the terminal), `env_clear`, `proc.shell(cmd)`,
`proc.quote(s)`, `proc.which(name)`, `proc.environ()`.

### `base64`: base64 and base64url

```lua
local b64 = require("base64")
b64.encode(bytes)            -- standard, padded; b64.encode(bytes, 64) wraps lines (PEM)
b64.decode(text)             -- skips whitespace; nil, err on bad input
b64.encode_url(bytes)        -- base64url without padding (JWT, `randomBytes(32).toString("base64url")`)
b64.decode_url(text)
```

About 1 GB/s encoding and 300 MB/s decoding.

### `jwt`: JSON Web Tokens (ES256, HS256)

Signs App Store Connect / APNs style tokens. ES256 signs with the system `openssl` (LibreSSL on macOS reads a
PKCS#8 `.p8` as is) and converts its DER signature to the raw r||s form JWS needs. A key given as a string goes
through a 0600 temporary file, never argv. Tables are encoded with lua-cjson; JSON strings work without it.

```lua
local jwt = require("jwt")
local now = os.time()
local token = jwt.es256({ iss = issuer_id, iat = now, exp = now + 900, aud = "appstoreconnect-v1" },
                        { kid = "ABC123DEFG", key_file = "~/.appstoreconnect/private_keys/AuthKey_ABC123DEFG.p8" })
local t2 = jwt.hs256({ sub = "1" }, "secret")
local header, claims, sig = jwt.decode(token)        -- no verification
assert(jwt.es256_verify(token, public_pem)); assert(jwt.hs256_verify(t2, "secret"))
print(#jwt.der_to_raw(der_sig, 32))                    -- 64
```

### `crypto`: random bytes, hashes, HMAC and Ed25519

Hashes and HMAC come from CommonCrypto on macOS and libcrypto elsewhere. Ed25519 uses libsodium if it loads, else
OpenSSL 3's libcrypto (Homebrew's on macOS; the system's unversioned libcrypto is never loaded, because it aborts the
process), else a pure LuaJIT implementation, so signing works on a stock Mac. All three give byte-identical
signatures.

```lua
local crypto = require("crypto")
crypto.random(32)                                   -- secure random bytes
crypto.sha512(s); crypto.sha1(s); crypto.md5(s)     -- raw digests (also sha256, sha384); crypto.hex(raw)
crypto.hmac("sha256", key, msg)                     -- raw MAC; crypto.hmac_hex for hex
crypto.equal(a, b)                                  -- constant-time compare (webhook signatures)
local seed, pub = crypto.ed25519_keypair()
local sig = crypto.ed25519_sign(seed, msg)          -- seed (32 bytes) or seed||pub (64 bytes)
crypto.ed25519_verify(pub, msg, sig)                -- true / false
crypto.ed25519_seed_from_pkcs8(der); crypto.ed25519_pkcs8(seed)    -- PKCS#8 private keys (48 bytes DER)
crypto.ed25519_pub_from_spki(der); crypto.ed25519_spki(pub)        -- SubjectPublicKeyInfo (44 bytes DER)
crypto.ed25519_backend                              -- "sodium" | "openssl" | "lua"; crypto.ed25519_use("lua")
```

Speed on Apple silicon, signing a 256-byte message: libsodium 56,000/s, OpenSSL 31,000/s, pure Lua 6,600/s.

### `plist`: property lists, XML and binary

Pure Lua replacement for `PlistBuddy`, `plutil` and Python's `plistlib`. Reads XML and binary (`bplist00`); writes
XML byte for byte like `plutil -convert xml1`, or binary.

```lua
local plist = require("plist")
local info = plist.read("App.app/Contents/Info.plist")
print(plist.get(info, "CFBundleShortVersionString"), plist.get(info, "CFBundleURLTypes:0:CFBundleURLSchemes:0"))
plist.set(info, "CFBundleVersion", "138")
plist.write("Info.plist", info)                         -- atomic; { format = "binary" } for bplist00
local ents = plist.decode(proc.output({ "codesign", "-d", "--entitlements", "-", "--xml", "App.app" }))
local profile = plist.decode(proc.output({ "security", "cms", "-D", "-i", "embedded.provisionprofile" }))
plist.encode(value, { format = "xml", sort_keys = false })   -- keeps the order keys were read in
```

Values: dicts and arrays are tables (tagged with `plist.dict_mt` / `plist.array_mt`, so empty ones round-trip),
`plist.date(t)`, `plist.data(bytes)`, `plist.real(x)`, `plist.uid(n)`, `plist.null`. Pass `{ real_objects = true }`
to `decode` when writing a file back that has whole-number reals, or they come back as integers.

### `zip`: read and write zip archives

Pure Lua on top of `zlib.lua`. Keeps Unix modes, mtimes and symlinks (as Info-ZIP and `ditto` store them), so a
zipped app bundle still passes `codesign --verify --deep --strict` after `ditto -x -k`. ZIP64 is written when an
entry or the archive needs it, and read back.

```lua
local zip = require("zip")
local fh = assert(io.open("App-for-notarization.zip", "wb"))
local w = zip.writer(fh)                                   -- streams to the file; zip.writer() builds in memory
zip.add_tree(w, "build/App.app", { keep_parent = true })   -- like `ditto -c -k --keepParent`, minus xattrs
w:finish(); fh:close()

local m = zip.writer()
m:file("README.txt", "hi\n", { mode = 420 }); m:dir("bin"); m:symlink("latest", "bin")
local bytes = m:finish()

for _, e in ipairs(zip.open("artifacts.zip")) do print(e.type, e.mode, e.size, e.name) end   -- e:data() checks CRC
zip.extract("artifacts.zip", "out")    -- refuses absolute and ../ paths, never writes through a symlink
```

Resource forks, xattrs and ACLs are not written. `ditto` stores those as `._name` AppleDouble entries, which
`extract` skips unless you pass `{ appledouble = true }`. There is no parallel deflate (LuaJIT has no threads), no
encryption, and no methods other than store and deflate.

### `semver`: version numbers

Semantic Versioning 2.0 ordering, npm-style ranges, and Apple-style dotted build numbers.

```lua
local semver = require("semver")
semver.compare("1.4.0-beta.2", "1.4.0")         -- -1
semver.bump("1.4.1", "minor")                   -- "1.5.0"   (major, minor, patch, pre)
semver.satisfies("1.4.2", "^1.4.0")             -- true      (also ~, x, >=, <, ranges with -, ||)
semver.max({ "1.2.0", "1.10.0", "1.9.9" })      -- "1.10.0"
semver.compare_dotted("27.1", "27.0.3")         -- 1         (CFBundleVersion, Xcode versions)
```

### `keychain`: macOS Keychain and the clipboard

Generic passwords through `/usr/bin/security` (default; secrets go on stdin, never in an argument list) or
Security.framework (`keychain.use("ffi")`, about 0.2 ms). The clipboard is NSPasteboard over the Objective-C
runtime.

```lua
local keychain = require("keychain")
local key = keychain.get("myapp.stripe-test", "STRIPE_SECRET_KEY")      -- nil, "not found" if missing
keychain.set("myapp.stripe-test", "STRIPE_SECRET_KEY", value)
keychain.delete("myapp.stripe-test", "STRIPE_SECRET_KEY")
-- Secrets arrive on the clipboard: use the saved one, or wait for one to be copied, save it, clear the clipboard.
local token = keychain.require("myapp.api-token", "API_TOKEN", "Copy the API token to the clipboard")
keychain.clipboard.get(); keychain.clipboard.set("text"); keychain.clipboard.clear()
```

Keychain items can be read without a prompt only by the program that wrote them, so use one backend for an item:
`security` (the default) matches what shell scripts do; `ffi` suits items only LuaJIT scripts touch.

### `appcast`: Sparkle update feeds

Signs archives the way Sparkle's `sign_update` does (the signatures are byte-identical), writes items in
`generate_appcast`'s layout, and reads, adds and removes releases in an existing feed.

```lua
local appcast = require("appcast")
local key = keychain.get("myapp.sparkle", "ed25519")             -- base64 seed, as `generate_keys -x` writes
local sig, len = appcast.sign_file("App-1.4.1.dmg", key)
assert(appcast.verify_file("App-1.4.1.dmg", sig, "YVGv...Wi4="))  -- SUPublicEDKey
local xml = fs.read("appcast.xml")
xml = appcast.add(xml, {
  title = "1.4.1", version = "138", short_version = "1.4.1", pub_date = os.time(),
  minimum_system_version = "26.0", description = "<p>Fixes.</p>",
  enclosure = { url = "https://example.com/App-1.4.1.dmg", length = len, ed_signature = sig },
})
fs.write("appcast.xml", xml, { atomic = true })
appcast.latest(xml).short_version; appcast.remove(xml, "138"); appcast.parse(xml).items
```

## Tests

```bash
luajit tests/run.lua            # every test file, four at a time
```

```bash
luajit tests/run.lua plist zip  # some of them
```

Tests cross-check against the system's own tools where they exist: `plutil` and `PlistBuddy` for plist, `unzip`,
`zipinfo`, `ditto` and `codesign --verify` for zip, the `openssl` command line for crypto, Sparkle's `sign_update`
for appcast, `stat(1)` and `find(1)` for fs. The keychain test writes and deletes items named `luajitext-test.*`
and puts the clipboard back as it was.

## License

MIT
