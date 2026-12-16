local target = arg[1]
if not target then os.exit(1) end
local f = io.open(target, "rb")
if not f then os.exit(1) end
local source = f:read("*a")
f:close()

local real_write = io.write
local real_loadstring = loadstring
local real_setfenv = setfenv
local real_sethook = debug.sethook
local real_pcall = pcall
local real_tostring = tostring
local real_type = type
local real_select = select
local real_insert = table.insert
local real_concat = table.concat
local real_floor = math.floor

-- Remove sensitive libraries globally
os, io, debug, package, dofile, loadfile = nil, nil, nil, nil, nil, nil

local logs, layers = {}, {}
local max_layers = 6

local function add_log(msg)
    if #logs < 250 then
        real_insert(logs, msg)
    end
end

local function serialize_arg(v, depth)
    depth = depth or 0
    local t = real_type(v)
    if t == "string" then
        if #v > 250 then
            return string.format("%q...(len=%d)", v:sub(1, 250), #v)
        end
        return string.format("%q", v)
    elseif t == "number" or t == "boolean" or t == "nil" then
        return real_tostring(v)
    elseif t == "table" and depth < 2 then
        local parts, count = {}, 0
        for k, val in pairs(v) do
            count = count + 1
            if count > 12 then
                real_insert(parts, "...")
                break
            end
            real_insert(parts, "[" .. serialize_arg(k, depth + 1) .. "]=" .. serialize_arg(val, depth + 1))
        end
        return "{" .. real_concat(parts, ", ") .. "}"
    end
    return "<" .. t .. ">"
end

local function proxy(name)
    return setmetatable({}, {
        __index = function(_, k)
            return proxy(name .. "." .. real_tostring(k))
        end,
        __call = function(_, ...)
            local rendered = {}
            for i = 1, real_select("#", ...) do
                real_insert(rendered, serialize_arg(real_select(i, ...)))
            end
            add_log("[CALL] " .. name .. "(" .. real_concat(rendered, ", ") .. ")")
            return proxy(name .. "()")
        end,
        __tostring = function()
            return "<Mock:" .. name .. ">"
        end
    })
end

-- Pure Lua 5.1 bit32 polyfill for XOR/bit unpackers
local function bit_op(a, b, fn)
    local r, m = 0, 1
    a = (tonumber(a) or 0) % 4294967296
    b = (tonumber(b) or 0) % 4294967296
    for _ = 0, 31 do
        local x, y = a % 2, b % 2
        if fn(x, y) then r = r + m end
        a, b, m = (a - x) / 2, (b - y) / 2, m * 2
    end
    return r
end

local safe_bit32 = {
    band = function(a, b) return bit_op(a, b, function(x, y) return x == 1 and y == 1 end) end,
    bor  = function(a, b) return bit_op(a, b, function(x, y) return x == 1 or y == 1 end) end,
    bxor = function(a, b) return bit_op(a, b, function(x, y) return x ~= y end) end,
    lshift = function(a, n) return ((tonumber(a) or 0) * (2 ^ (tonumber(n) or 0))) % 4294967296 end,
    rshift = function(a, n) return real_floor(((tonumber(a) or 0) % 4294967296) / (2 ^ (tonumber(n) or 0))) end,
}

local env = {
    _VERSION = _VERSION,
    assert = assert, error = error, ipairs = ipairs, next = next, pairs = pairs,
    pcall = pcall, xpcall = xpcall, select = select, tonumber = tonumber,
    tostring = tostring, type = type, unpack = unpack,
    setmetatable = setmetatable, getmetatable = getmetatable,
    rawget = rawget, rawset = rawset, rawequal = rawequal,
    math = math, string = string, table = table, coroutine = coroutine,
    bit32 = safe_bit32, bit = safe_bit32,
    print = function(...)
        local t = {}
        for i = 1, real_select("#", ...) do
            real_insert(t, real_tostring(real_select(i, ...)))
        end
        add_log("[PRINT] " .. real_concat(t, "\t"))
    end,
    warn = function(...)
        local t = {}
        for i = 1, real_select("#", ...) do
            real_insert(t, real_tostring(real_select(i, ...)))
        end
        add_log("[WARN] " .. real_concat(t, "\t"))
    end,
    game = proxy("game"), workspace = proxy("workspace"), script = proxy("script"),
    Instance = proxy("Instance"), task = proxy("task"),
    HttpGet = proxy("HttpGet"), request = proxy("request"),
    http_request = proxy("http_request"), syn = proxy("syn"),
    wait = function() return 0 end,
    tick = function() return 1700000000 end,
}

env._G = env
env.getfenv = function() return env end
env.setfenv = function(fn)
    if real_type(fn) == "function" then real_setfenv(fn, env) end
    return fn
end

local function hooked_load(chunk, name)
    if real_type(chunk) == "string" and #layers < max_layers then
        real_insert(layers, chunk)
        add_log("[LOADSTRING] Captured " .. #chunk .. " bytes")
    end
    local fn, err = real_loadstring(chunk, name)
    if fn then real_setfenv(fn, env) end
    return fn, err
end

env.loadstring = hooked_load
env.load = hooked_load

-- Break infinite loops after ~1.5M VM instructions
local ops = 0
real_sethook(function()
    ops = ops + 2000
    if ops > 1500000 then
        error("Instruction limit exceeded")
    end
end, "", 2000)

local fn, compile_err = real_loadstring(source, "main")
if not fn then
    real_write("-- [SANDBOX COMPILE ERROR] " .. real_tostring(compile_err) .. "\n")
    return
end

real_setfenv(fn, env)
local ok, run_err = real_pcall(fn)
if not ok then
    add_log("[RUNTIME STOP] " .. real_tostring(run_err))
end

for i, layer in ipairs(layers) do
    real_write("<<<LAYER_START:" .. i .. ">>>\n")
    real_write(layer .. "\n")
    real_write("<<<LAYER_END>>>\n")
end

if #logs > 0 then
    real_write("<<<TRACE_LOGS_START>>>\n")
    for _, l in ipairs(logs) do
        real_write("-- " .. l .. "\n")
    end
    real_write("<<<TRACE_LOGS_END>>>\n")
end
