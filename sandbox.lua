local target = arg[1]
if not target then os.exit(1) end
local f = io.open(target, "rb")
if not f then os.exit(1) end
local source = f:read("*a")
f:close()

local real_loadstring = loadstring
local real_setfenv = setfenv
local real_pcall = pcall
local real_tostring = tostring
local real_insert = table.insert
local real_concat = table.concat

os, io, debug, package = nil, nil, nil, nil

local logs, layers = {}, {}

local function proxy(name)
    return setmetatable({}, {
        __index = function(_, k) return proxy(name.."."..real_tostring(k)) end,
        __call = function(...) real_insert(logs, "[CALL] "..name.."()") return proxy(name) end,
        __tostring = function() return "<Mock:"..name..">" end
    })
end

local env = {
    print = function(...)
        local t = {}
        for i=1,select("#", ...) do real_insert(t, real_tostring(select(i, ...))) end
        real_insert(logs, "[PRINT] "..real_concat(t, "\t"))
    end,
    game = proxy("game"), workspace = proxy("workspace"), script = proxy("script"),
    Instance = proxy("Instance"), task = proxy("task"), bit32 = proxy("bit32")
}
env._G = env
env.getfenv = function() return env end
env.setfenv = function(fn) if type(fn)=="function" then real_setfenv(fn, env) end return fn end

env.loadstring = function(chunk, name)
    if type(chunk) == "string" then real_insert(layers, chunk) end
    local fn = real_loadstring(chunk, name)
    if fn then real_setfenv(fn, env) end
    return fn
end
env.load = env.loadstring

local fn, err = real_loadstring(source, "main")
if not fn then
    print("-- [SANDBOX COMPILE ERROR]: " .. real_tostring(err))
    return
end
real_setfenv(fn, env)
real_pcall(fn)

if #layers > 0 then
    print("-- === UNPACKED LOADSTRING LAYERS ===")
    for i, l in ipairs(layers) do print(string.format("-- [Layer %d]\n%s\n", i, l)) end
end
if #logs > 0 then
    print("-- === EXECUTION TRACE LOGS ===")
    for _, l in ipairs(logs) do print("-- " .. l) end
end
