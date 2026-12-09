# LuaJITExtentions

Small libraries for LuaJIT, built on its FFI and the system's own C libraries. No C compiler or build step needed.
Each module is a single file in `lib/`. Copy it into your project, or add `lib/` to `package.path`.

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

## License

MIT
