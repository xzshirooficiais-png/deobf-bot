async def run_routed_pipeline(
    raw_code: str,
    detection: dict,
    mode: str = "auto",
    readable_only: bool = True,
) -> str:
    pipeline = detection.get("pipeline", "auto") if mode == "auto" else mode
    obs_name = detection.get("name", "").lower()
    
    # Force devirt if detector matches OR raw code contains paid obfuscator signatures/keywords
    code_lower = raw_code.lower()
    is_paid_vm = (
        any(paid in obs_name for paid in ["luraph", "moonsec", "ironbrew", "luarmor", "psu", "synapse"]) or
        "lph_" in code_lower or "luraph" in code_lower or "moonsec" in code_lower or "ironbrew" in code_lower
    )

    if is_paid_vm:
        devirt = VMBytecodeDevirtualizer(raw_code)
        return await asyncio.to_thread(devirt.unroll_dispatcher)

    if mode == "static" or pipeline == "static_clean":
        static_res = await asyncio.to_thread(static_pipeline, raw_code)
        return static_res

    if pipeline in ("unpack_iterative", "static_plus_trace"):
        static_res = await asyncio.to_thread(static_pipeline, raw_code)
        trace = await run_sandbox(static_res)
        if not trace["layers"] and not trace["logs"] and static_res != raw_code:
            trace = await run_sandbox(raw_code)

        cleaned_layers = []
        for l in trace["layers"]:
            cl = await asyncio.to_thread(static_pipeline, l)
            if cl.strip():
                cleaned_layers.append(cl)

        if readable_only and (cleaned_layers or trace["logs"]):
            out = []
            if trace["logs"]:
                out.append(trace["logs"])
            out.extend(cleaned_layers)
            return "\n\n".join(out)

        out = [static_res]
        if trace["logs"]:
            out.append(trace["logs"])
        out.extend(cleaned_layers)
        return "\n\n".join(out)

    # VM / Flattened / Trace route
    folded_res = await asyncio.to_thread(static_pipeline, raw_code)
    pool_map, fn_name = await decrypt_prometheus_pool(folded_res)
    trace = await run_sandbox(raw_code)

    cleaned_layers = []
    for l in trace["layers"]:
        cl = await asyncio.to_thread(static_pipeline, l)
        if cl.strip():
            cleaned_layers.append(cl)

    if readable_only:
        out = []
        if trace["logs"] or cleaned_layers:
            if trace["logs"]:
                out.append(trace["logs"])
            out.extend(cleaned_layers)
            return "\n\n".join(out)

        if trace["error"]:
            out.append(f"-- Sandbox could not run script ({trace['error']})")
        clean_strings = filter_clean_strings(pool_map)
        if clean_strings:
            out.append("-- Extracted readable strings:")
            out.extend(clean_strings)
            return "\n".join(out)

        out.append("-- No runtime calls or plain readable strings could be extracted from this VM.")
        return "\n".join(out)

    out = []
    if pool_map:
        out.append(f"-- === DECODED STRING POOL ({len(pool_map)} strings) ===")
        for k, v in pool_map.items():
            out.append(f"-- [{k}] = {v}")
        folded_res = replace_pool_calls_and_strip_header(folded_res, fn_name, pool_map)
    else:
        lifter = VMLifterFramework(raw_code)
        out.append(await asyncio.to_thread(lifter.lift))

    if trace["logs"]:
        out.append("\n-- === RECONSTRUCTED RUNTIME CALLS ===\n" + trace["logs"])
    for cl in cleaned_layers:
        out.append("\n" + cl)
    out.append("\n-- === CLEANED CODE ===\n" + folded_res)
    return "\n".join(out).lstrip("\n")
