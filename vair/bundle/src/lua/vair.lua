-- Vair's own desync functions, loaded after zapret2's standard Lua.
--
-- Written for Vair, not taken from anywhere: each function here does exactly
-- what a strategy Vair carries over from another project expects of a function
-- of the same name, so the strategy can be carried over unchanged without that
-- project's Lua. Only zapret2's own helpers are used (zapret-lib.lua,
-- zapret-antidpi.lua and the engine's built-ins), and nothing here reads or
-- writes files, the environment or the network beyond the packet it is given.

-- hostfakesplit_multi: as zapret2's hostfakesplit, with several fake host names
-- in place of one, and every fake sent before the real host name — the
-- function Zapret GUI's strategies (loop-uh, MIT) call by this name.
--
-- The ClientHello (or HTTP request) goes out as: the part before the host
-- name; one fake host part per name in "hosts", each the length of the real
-- one, with the fooling options (tcp_md5, tcp_ts, ...) and "repeats"; the real
-- host name (split at "midhost" when it is given and inside the name); the
-- rest. The original packet is dropped. No fake follows the real name, unlike
-- hostfakesplit.
--
-- standard args : direction, payload, fooling, ip_id, rawsend, reconstruct
-- arg : hosts=<name,name,...> . the fake host names, default google.com,vimeo.com,amazon.com
-- arg : midhost=<posmarker> . split the real host name here as well
-- arg : blob=<blob> - use this data instead of reasm_data
-- arg : nodrop - do not drop current dissect
function hostfakesplit_multi(ctx, desync)
	if not desync.dis.tcp then
		instance_cutoff_shim(ctx, desync)
		return
	end
	direction_cutoff_opposite(ctx, desync)
	local data = blob_or_def(desync, desync.arg.blob) or desync.reasm_data or desync.dis.payload
	if #data>0 and direction_check(desync) and payload_check(desync) then
		if replay_first(desync) then
			local pos = resolve_range(data, desync.l7payload, "host,endhost-1", true)
			if pos then
				if b_debug then DLOG("hostfakesplit_multi: resolved host range: "..table.concat(zero_based_pos(pos)," ")) end
				local hostlen = pos[2]-pos[1]+1
				local hosts = {}
				for h in string.gmatch(desync.arg.hosts or "google.com,vimeo.com,amazon.com", "([^,]+)") do
					hosts[#hosts+1] = h
				end

				-- fooling (and ipfrag) only for the fakes; the real parts carry
				-- just tcp_ts_up and the ip_id, as hostfakesplit's do
				local opts_orig = {rawsend = rawsend_opts_base(desync), reconstruct = {}, ipfrag = {}, ipid = desync.arg, fooling = {tcp_ts_up = desync.arg.tcp_ts_up}}
				local opts_fake = {rawsend = rawsend_opts(desync), reconstruct = reconstruct_opts(desync), ipfrag = {}, ipid = desync.arg, fooling = desync.arg}

				local part = string.sub(data,1,pos[1]-1)
				if b_debug then DLOG("hostfakesplit_multi: sending before_host part len="..#part) end
				if not rawsend_payload_segmented(desync,part,0,opts_orig) then return VERDICT_PASS end

				for i,h in ipairs(hosts) do
					local fakehost = genhost(hostlen, h)
					if b_debug then DLOG("hostfakesplit_multi: sending fake host "..i.." ("..h..") : "..fakehost) end
					if not rawsend_payload_segmented(desync,fakehost,pos[1]-1,opts_fake) then return VERDICT_PASS end
				end

				local midhost
				if desync.arg.midhost then
					midhost = resolve_pos(data,desync.l7payload,desync.arg.midhost)
					if midhost and (midhost<=pos[1] or midhost>pos[2]) then
						DLOG("hostfakesplit_multi: midhost is not inside the host range")
						midhost = nil
					end
				end
				if midhost then
					part = string.sub(data,pos[1],midhost-1)
					if not rawsend_payload_segmented(desync,part,pos[1]-1,opts_orig) then return VERDICT_PASS end
					part = string.sub(data,midhost,pos[2])
					if not rawsend_payload_segmented(desync,part,midhost-1,opts_orig) then return VERDICT_PASS end
				else
					part = string.sub(data,pos[1],pos[2])
					if not rawsend_payload_segmented(desync,part,pos[1]-1,opts_orig) then return VERDICT_PASS end
				end

				part = string.sub(data,pos[2]+1)
				if b_debug then DLOG("hostfakesplit_multi: sending after_host part len="..#part) end
				if not rawsend_payload_segmented(desync,part,pos[2],opts_orig) then return VERDICT_PASS end

				replay_drop_set(desync)
				return desync.arg.nodrop and VERDICT_PASS or VERDICT_DROP
			else
				DLOG("hostfakesplit_multi: host range cannot be resolved")
			end
		else
			DLOG("hostfakesplit_multi: not acting on further replay pieces")
		end
		if replay_drop(desync) then
			return desync.arg.nodrop and VERDICT_PASS or VERDICT_DROP
		end
	end
end
