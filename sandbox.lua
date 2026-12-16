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

os, io, debug, package, dofile, loadfile = nil, nil, nil, nil, nil, nil

local logs, layers = {}, {}
local max_layers = 6
local proxy_names = setmetatable({}, { __mode = "k" })

local function add_log(msg)
    if #logs < 250 then
        real_insert(logs, msg)
    end
end

local function quote_str(s)
    local esc = s:gsub("\\", "\\\\"):gsub("\n", "\\n"):gsub("\r", "\\r"):gsub("\t", "\\t"):gsub('"', '\\"')
    return '"' .. esc .. '"'
end

local function serialize_arg(v, depth)
    depth = depth or 0
    local t = real_type(v)
    if t == "string" then
        if #v > 250 then
            return quote_str(v:sub(1, 250)) .. " --[[ len=" .. #v .. " ]]"
        end
        return quote_str(v)
    elseif t == "number" or t == "boolean" or t == "nil" then
        return real_tostring(v)
    elseif t == "table" then
        if proxy_names[v] then
            return proxy_names[v]
        end
        if depth < 2 then
            local parts, count = {}, 0
            for k, val in pairs(v) do
                count = count + 1
                if count > 12 then
                    real_insert(parts, "...")
                    break
                end
                if real_type(k) == "string" and k:match("^[A-Za-z_][A-Za-z0-9_]*$") then
                    real_insert(parts, k .. " = " .. serialize_arg(val, depth + 1))
                else
                    real_insert(parts, "[" .. serialize_arg(k, depth + 1) .. "] = " .. serialize_arg(val, depth + 1))
                end
            end
            return "{ " .. real_concat(parts, ", ") .. " }"
        end
    end
    return "<" .. t .. ">"
end

local function proxy(full_name, parent_name, method_name)
    local tbl = {}
    proxy_names[tbl] = full_name
    return setmetatable(tbl, {
        __index = function(_, k)
            local key_str = real_tostring(k)
            return proxy(full_name .. "." .. key_str, full_name, key_str)
        end,
        __call = function(_, ...)
            local argc = real_select("#", ...)
            local start_idx = 1
            local call_prefix = full_name
            if argc >= 1 and parent_name and method_name then
                local first = real_select(1, ...)
                if proxy_names[first] == parent_name then
                    call_prefix = parent_name .. ":" .. method_name
                    start_idx = 2
                end
            end
            local rendered = {}
            for i = start_idx, argc do
                real_insert(rendered, serialize_arg(real_select(i, ...)))
            end
            add_log(call_prefix .. "(" .. real_concat(rendered, ", ") .. ")")
            return proxy(full_name .. "()")
        end,
        __tostring = function()
            return full_name
        end
    })
end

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

local function format_call_args(...)
    local t = {}
    for i = 1, real_select("#", ...) do
        real_insert(t, serialize_arg(real_select(i, ...)))
    end
    return real_concat(t, ", ")
end

local env = {
    _VERSION = _VERSION,
    assert = assert, error = error, ipairs = ipairs, next = next, pairs = pairs,
    pcall = pcall, xpcall = xpcall, select = select, tonumber = tonumber,
    tostring = tostring, type = type, unpack = unpack,
    setmetatable = setmetatable, getmetatable = getmetatable,
    rawget = rawget, rawset = rawset, rawequal = rawequal,
    math = math, string = string, table = table, coroutine = coroutine,
    bit32 = safe_bit32, bit = safe_bit32,
    print = function(...) add_log("print(" .. format_call_args(...) .. ")") end,
    warn  = function(...) add_log("warn(" .. format_call_args(...) .. ")") end,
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
    end
    local fn, err = real_loadstring(chunk, name)
    if fn then real_setfenv(fn, env) end
    return fn, err
end

env.loadstring = hooked_load
env.load = hooked_load

local ops = 0
real_sethook(function()
    ops = ops + 2000
    if ops > 1500000 then
        error("Instruction limit exceeded")
    end
end, "", 2000)

local fn, compile_err = real_loadstring(source, "main")
if not fn then
    real_write("<<<ERROR>>>" .. real_tostring(compile_err) .. "\n")
    return
end

real_setfenv(fn, env)
local ok, run_err = real_pcall(fn)
if not ok then
    add_log("-- [Stopped: " .. real_tostring(run_err) .. "]")
end

for i, layer in ipairs(layers) do
    real_write("<<<LAYER_START:" .. i .. ">>>\n")
    real_write(layer .. "\n")
    real_write("<<<LAYER_END>>>\n")
end

if #logs > 0 then
    real_write("<<<TRACE_LOGS_START>>>\n")
    for _, l in ipairs(logs) do
        real_write(l .. "\n")
    end
    real_write("<<<TRACE_LOGS_END>>>\n")
end
