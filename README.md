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

## License

MIT
