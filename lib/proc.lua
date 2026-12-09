-- Run programs from LuaJIT without a shell (posix_spawn over FFI), capture their output, and run many at once.
--   local proc = require("proc")
--   local r = proc.run({ "codesign", "--verify", "--deep", "App.app" })
--   r.ok, r.code, r.signal, r.stdout, r.stderr          -- ok is true when the exit code is 0
--   proc.run(argv, {
--     cwd = "/path",            -- run there (posix_spawn_file_actions_addchdir_np)
--     env = { KEY = "v" },      -- added to (or, with env_clear = true, replacing) the current environment;
--                               -- a value of false removes that variable
--     stdin = "text",           -- fed to the program; default: /dev/null
--     inherit = true,           -- share our stdin/stdout/stderr instead of capturing (interactive tools)
--     merge = true,             -- stderr goes into stdout
--     timeout = 60,             -- seconds; the program gets SIGTERM, then SIGKILL 2 s later; r.timed_out = true
--     on_output = function(chunk, stream) end,   -- live output ("stdout" | "stderr"), still captured
--   })
--   proc.output(argv, opts)     -> stdout with the trailing newline trimmed; raises with stderr if the exit code isn't 0
--   proc.run_many(jobs, { parallel = 8, on_done = function(i, r) end })
--                               -- jobs = { { argv = {...}, cwd = ..., ... }, ... }; returns results in job order.
--                               -- One poll() loop drives every running job: real parallelism without threads.
--   proc.shell("ls | wc -l")    -- /bin/sh -c, when you do want a shell
--   proc.quote(s)               -- single-quote for a shell
--   proc.which("xcrun")         -> full path or nil
-- Spawning starts the program by name through $PATH (posix_spawnp). SIGPIPE is ignored in this process once proc
-- feeds a program stdin, so a program that exits early can't kill the script.
local ffi = require("ffi")
local C = ffi.C
local M = {}
local OSX = ffi.os == "OSX"

ffi.cdef [[
typedef int pid_t;
typedef struct { char _opaque[128]; } proc_fa_t;      /* posix_spawn_file_actions_t: pointer on macOS, 80 B glibc */
typedef struct { char _opaque[512]; } proc_attr_t;    /* posix_spawnattr_t */
int posix_spawn_file_actions_init(proc_fa_t *fa);
int posix_spawn_file_actions_destroy(proc_fa_t *fa);
int posix_spawn_file_actions_adddup2(proc_fa_t *fa, int fd, int newfd);
int posix_spawn_file_actions_addclose(proc_fa_t *fa, int fd);
int posix_spawn_file_actions_addopen(proc_fa_t *fa, int fd, const char *path, int oflag, int mode);
int posix_spawn_file_actions_addchdir_np(proc_fa_t *fa, const char *path);
int posix_spawnattr_init(proc_attr_t *a);
int posix_spawnattr_destroy(proc_attr_t *a);
int posix_spawnattr_setflags(proc_attr_t *a, short flags);
int posix_spawnattr_setsigdefault(proc_attr_t *a, const void *set);
int posix_spawnp(pid_t *pid, const char *file, const proc_fa_t *fa, const proc_attr_t *a,
                 char *const argv[], char *const envp[]);
pid_t waitpid(pid_t pid, int *status, int options);
int kill(pid_t pid, int sig);
int pipe(int fds[2]);
int close(int fd);
long read(int fd, void *buf, size_t n);
long write(int fd, const void *buf, size_t n);
int fcntl(int fd, int cmd, ...);
struct proc_pollfd { int fd; short events; short revents; };
int poll(struct proc_pollfd *fds, unsigned long nfds, int timeout);
char *strerror(int e);
int access(const char *path, int mode);
typedef void (*proc_sighandler_t)(int);
proc_sighandler_t signal(int sig, proc_sighandler_t h);
struct proc_timeval { long tv_sec; int32_t tv_usec; };
int gettimeofday(struct proc_timeval *tv, void *tz);
]]
if OSX then
  ffi.cdef [[ char ***_NSGetEnviron(void); ]]
else
  ffi.cdef [[ extern char **environ; ]]
end

local POLLIN, POLLOUT, POLLHUP, POLLERR = 1, 4, 0x10, 0x8
local F_SETFD, FD_CLOEXEC, F_GETFL, F_SETFL = 2, 1, 3, 4
local O_NONBLOCK = OSX and 4 or 2048
local EINTR, EAGAIN = 4, OSX and 35 or 11
local SIGTERM, SIGKILL, SIGPIPE = 15, 9, 13

local function now()
  local tv = ffi.new("struct proc_timeval")
  C.gettimeofday(tv, nil)
  return tonumber(tv.tv_sec) + tonumber(tv.tv_usec) / 1e6
end

local function strerror(e) return ffi.string(C.strerror(e)) end

local function current_env()
  local envp = OSX and C._NSGetEnviron()[0] or C.environ
  local t, i = {}, 0
  while envp[i] ~= nil do
    local kv = ffi.string(envp[i])
    local k, v = kv:match("^([^=]*)=(.*)$")
    if k then t[k] = v end
    i = i + 1
  end
  return t
end
M.environ = current_env

local function cstrings(list)
  local arr = ffi.new("char *[?]", #list + 1)
  local keep = {}
  for i, s in ipairs(list) do
    local b = ffi.new("char[?]", #s + 1, s)
    keep[i] = b
    arr[i - 1] = b
  end
  arr[#list] = nil
  return arr, keep
end

local function make_pipe()
  local fds = ffi.new("int[2]")
  if C.pipe(fds) ~= 0 then error("proc: pipe: " .. strerror(ffi.errno()), 3) end
  C.fcntl(fds[0], F_SETFD, ffi.new("int", FD_CLOEXEC))
  C.fcntl(fds[1], F_SETFD, ffi.new("int", FD_CLOEXEC))
  return fds[0], fds[1]
end

local function nonblock(fd)
  local fl = C.fcntl(fd, F_GETFL)
  C.fcntl(fd, F_SETFL, ffi.new("int", bit.bor(fl, O_NONBLOCK)))
end

local sigpipe_ignored = false

-- Start one job; returns a running-job record.
local function spawn(job)
  local argv = job.argv or job
  assert(type(argv) == "table" and #argv > 0, "proc: argv must be a non-empty list")
  local sargv = {}
  for i, a in ipairs(argv) do sargv[i] = tostring(a) end

  local envp, keep_env
  if job.env or job.env_clear then
    local env = job.env_clear and {} or current_env()
    for k, v in pairs(job.env or {}) do env[k] = v or nil end
    local list = {}
    for k, v in pairs(env) do list[#list + 1] = k .. "=" .. tostring(v) end
    envp, keep_env = cstrings(list)
  else
    envp = OSX and C._NSGetEnviron()[0] or C.environ
  end

  local fa = ffi.new("proc_fa_t")
  local attr = ffi.new("proc_attr_t")
  C.posix_spawn_file_actions_init(fa)
  C.posix_spawnattr_init(attr)
  local r = { argv = sargv, out = {}, err = {}, job = job }
  local close_after = {}
  if not job.inherit then
    if job.stdin then
      if not sigpipe_ignored then C.signal(SIGPIPE, ffi.cast("proc_sighandler_t", 1)); sigpipe_ignored = true end
      local rd, wr = make_pipe()
      C.posix_spawn_file_actions_adddup2(fa, rd, 0)
      close_after[#close_after + 1] = rd
      r.in_fd, r.in_data, r.in_off = wr, tostring(job.stdin), 0
      nonblock(wr)
    else
      C.posix_spawn_file_actions_addopen(fa, 0, "/dev/null", 0, 0)
    end
    local ord, owr = make_pipe()
    C.posix_spawn_file_actions_adddup2(fa, owr, 1)
    close_after[#close_after + 1] = owr
    r.out_fd = ord
    if job.merge then
      C.posix_spawn_file_actions_adddup2(fa, owr, 2)
    else
      local erd, ewr = make_pipe()
      C.posix_spawn_file_actions_adddup2(fa, ewr, 2)
      close_after[#close_after + 1] = ewr
      r.err_fd = erd
    end
  end
  if job.cwd then
    if C.posix_spawn_file_actions_addchdir_np(fa, job.cwd) ~= 0 then
      error("proc: this system can't set a working directory for a spawned program", 3)
    end
  end
  local cargv, keep_argv = cstrings(sargv)
  local pid = ffi.new("pid_t[1]")
  local rc = C.posix_spawnp(pid, sargv[1], fa, attr, cargv, envp)
  C.posix_spawn_file_actions_destroy(fa)
  C.posix_spawnattr_destroy(attr)
  for _, fd in ipairs(close_after) do C.close(fd) end
  local _ = keep_env, keep_argv
  if rc ~= 0 then
    for _, fd in ipairs({ r.out_fd, r.err_fd, r.in_fd }) do C.close(fd) end
    r.out_fd, r.err_fd, r.in_fd = nil, nil, nil
    r.done, r.code, r.spawn_error = true, 127, sargv[1] .. ": " .. strerror(rc)
    return r
  end
  r.pid = pid[0]
  r.started = now()
  if job.timeout then r.deadline = r.started + job.timeout end
  return r
end

local buf = ffi.new("uint8_t[65536]")

local function drain(r, which)
  local fd = which == "stdout" and r.out_fd or r.err_fd
  local n = tonumber(C.read(fd, buf, 65536))
  if n > 0 then
    local s = ffi.string(buf, n)
    local t = which == "stdout" and r.out or r.err
    t[#t + 1] = s
    if r.job.on_output then r.job.on_output(s, which) end
  elseif n == 0 or (n < 0 and ffi.errno() ~= EINTR and ffi.errno() ~= EAGAIN) then
    C.close(fd)
    if which == "stdout" then r.out_fd = nil else r.err_fd = nil end
  end
end

local function feed(r)
  local left = #r.in_data - r.in_off
  if left > 0 then
    local n = tonumber(C.write(r.in_fd, ffi.cast("const char *", r.in_data) + r.in_off, math.min(left, 65536)))
    if n > 0 then r.in_off = r.in_off + n
    elseif n < 0 and ffi.errno() ~= EAGAIN and ffi.errno() ~= EINTR then left = 0 end
  end
  if left <= 0 or r.in_off >= #r.in_data then C.close(r.in_fd); r.in_fd = nil end
end

local function reap(r, block)
  local st = ffi.new("int[1]")
  local got = C.waitpid(r.pid, st, block and 0 or 1) -- WNOHANG = 1
  if got == r.pid then
    local s = st[0]
    local sig = bit.band(s, 0x7f)
    if sig == 0 then r.code = bit.band(bit.rshift(s, 8), 0xff) else r.signal, r.code = sig, 128 + sig end
    r.done = true
  elseif got < 0 and ffi.errno() ~= EINTR then
    r.done, r.code = true, -1
  end
end

local function result(r)
  return {
    ok = r.code == 0, code = r.code, signal = r.signal, timed_out = r.timed_out or nil,
    stdout = table.concat(r.out), stderr = r.spawn_error and (r.spawn_error .. "\n") or table.concat(r.err),
    argv = r.argv, seconds = r.started and (now() - r.started) or 0,
  }
end

-- Drive all running jobs until each finishes. `start` refills slots (for run_many).
local function drive(running, start)
  while true do
    if start then start() end
    local fds, owners = {}, {}
    local any, pending = false, false
    local wait_ms = 200
    local t = now()
    for _, r in pairs(running) do
      if not r.done then
        any = true
        if r.deadline and not r.killed_at and t >= r.deadline then
          C.kill(r.pid, SIGTERM); r.timed_out, r.killed_at = true, t
        elseif r.killed_at and t >= r.killed_at + 2 then
          C.kill(r.pid, SIGKILL)
        end
        if r.out_fd then fds[#fds + 1] = { r.out_fd, POLLIN }; owners[#fds] = { r, "stdout" } end
        if r.err_fd then fds[#fds + 1] = { r.err_fd, POLLIN }; owners[#fds] = { r, "stderr" } end
        if r.in_fd then fds[#fds + 1] = { r.in_fd, POLLOUT }; owners[#fds] = { r, "stdin" } end
        if not r.out_fd and not r.err_fd and not r.in_fd then
          -- Output closed: a lone job (proc.run, no timeout) can block in waitpid; run_many must keep polling.
          reap(r, not start and not r.deadline)
          if not r.done then wait_ms, pending = 1, true end
        end
      end
    end
    if not any then return end
    if #fds > 0 then
      local p = ffi.new("struct proc_pollfd[?]", #fds)
      for i, f in ipairs(fds) do p[i - 1].fd = f[1]; p[i - 1].events = f[2] end
      local n = C.poll(p, #fds, wait_ms)
      if n > 0 then
        for i = 0, #fds - 1 do
          if p[i].revents ~= 0 then
            local r, which = owners[i + 1][1], owners[i + 1][2]
            if which == "stdin" then feed(r) else drain(r, which) end
          end
        end
      end
    elseif pending then
      C.poll(nil, 0, wait_ms)
    end
  end
end

function M.run(argv, opts)
  local job = {}
  for k, v in pairs(opts or {}) do job[k] = v end
  job.argv = argv
  local r = spawn(job)
  if not r.done then
    if job.inherit then
      while not r.done do reap(r, true) end
    else
      drive({ r })
    end
  end
  return result(r)
end

function M.run_many(jobs, opts)
  opts = opts or {}
  local parallel = opts.parallel or 4
  local results, running, next_i, active = {}, {}, 1, 0
  local function start()
    for i, r in pairs(running) do
      if r.done then
        results[i] = result(r)
        running[i] = nil
        active = active - 1
        if opts.on_done then opts.on_done(i, results[i]) end
      end
    end
    while active < parallel and next_i <= #jobs do
      local job = jobs[next_i]
      if job.argv == nil then job = { argv = job } end
      running[next_i] = spawn(job)
      active = active + 1
      next_i = next_i + 1
    end
  end
  start()
  drive(running, start)
  start()
  return results
end

function M.output(argv, opts)
  local r = M.run(argv, opts)
  if not r.ok then
    error(string.format("proc: %s exited %s: %s", r.argv[1], tostring(r.code), (r.stderr:gsub("%s+$", ""))), 2)
  end
  return (r.stdout:gsub("\n$", ""))
end

function M.shell(cmd, opts) return M.run({ "/bin/sh", "-c", cmd }, opts) end

function M.quote(s)
  s = tostring(s)
  if s:match("^[%w%-%./_=:,@+]+$") then return s end
  return "'" .. s:gsub("'", "'\\''") .. "'"
end

function M.which(name)
  if name:find("/") then return C.access(name, 1) == 0 and name or nil end
  for dir in ((os.getenv("PATH") or "/usr/bin:/bin") .. ":"):gmatch("([^:]*):") do
    local p = (dir == "" and "." or dir) .. "/" .. name
    if C.access(p, 1) == 0 then return p end
  end
  return nil
end

return M
