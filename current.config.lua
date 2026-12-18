local PDNSMOS = require("pdnsmos")
local settings = PDNSMOS.ConfigureListeners()

local POOLS = { "default", "cn", "un", "uncn" }

PDNSMOS.AddPublicUpstream("1.1.1.1:443", "cloudflare-dns.com", "cloudflare", "default")
PDNSMOS.AddPublicUpstream("223.5.5.5:443", "dns.alidns.com", "alidns", "cn")
PDNSMOS.AddPublicUpstream("8.8.8.8:443", "dns.google", "google", "un")
PDNSMOS.AddPublicUpstream("8.8.4.4:443", "dns.google", "google_ecs", "uncn", settings.useECS)

-- The mDNS bridge only serves .local names and has no packet cache.
local mdns = newServer({
	address = "127.0.0.1:5300",
	name = "mdns",
	pool = "mdns",
	healthCheckMode = "lazy",
	checkName = settings.mdnsCheckName or "local.",
	mustResolve = true,
})
if not settings.mdnsCheckName then
	mdns:setUp()
end

for _, pool in ipairs(POOLS) do
	getPool(pool):setCache(newPacketCache(
		65535,
		{ maxTTL = 86400, minTTL = 0, temporaryFailureTTL = 60, staleTTL = 60, parseECS = pool == "uncn" and not not settings.useECS, dontAge = false, shuffle = false }
	))
end

local function makeForInPoolRule(f)
	local rules = {}
	for _, pool in ipairs(POOLS) do
		table.insert(rules, f(pool))
	end
	return rules
end

-- logAddress ("host:port", any reachable address) takes precedence over the loopback-only logPort.
local logAddress = settings.logAddress or (settings.logPort and ("127.0.0.1:" .. settings.logPort))
local remoteLogger = logAddress and newRemoteLogger(logAddress, 5, 1024)
local remoteLoggerOptions = {
	serverID = "main",
	exportTags = "*",
}

local mdnsRule = SuffixMatchNodeRule("local.")

local trivialQueryFilter = AndRule({
	RDRule(),
	OrRule({ QTypeRule(DNSQType.A), QTypeRule(DNSQType.AAAA), QTypeRule(DNSQType.HTTPS) }),
})


local function newSpoofServiceRule(rule, ip4, ip6, displayName)
	local name = displayName or tostring(rule)
	local tys = {}
	local ips = {}
	if ip4 then
		table.insert(tys, QTypeRule(DNSQType.A))
		table.insert(ips, ip4)
	end
	if ip6 then
		table.insert(tys, QTypeRule(DNSQType.AAAA))
		table.insert(ips, ip6)
	end
	local rules = {}
	if #ips > 0 then
		table.insert(rules, { "Spoof " .. name, AndRule({ rule, OrRule(tys) }), SpoofAction(ips) })
	end
	table.insert(rules, {
		"Spoof " .. name .. " NODATA",
		rule,
		NegativeAndSOAAction(false, ".", 60, "invalid.", "invalid.", 1, 3600, 600, 86400, 60,
			{ aa = true, soaInAuthoritySection = true })
	})
	return rules
end

local function newGeositePoolRule(geoclass, pool)
	local rule = AllRule()
	local name = "default"
	if type(geoclass) == "string" then
		rule = PDNSMOS.GeoSiteRule(geoclass)
		name = geoclass
	end
	return {
		"Set Sites " .. name .. " to " .. pool,
		AndRule({ NotRule(TagRule("pool")), rule }),
		SetTagAction("pool", pool)
	}
end
-- Response carries at least one address record in the answer section.
-- NODATA / CNAME-only answers (e.g. AAAA for v4-only CN services) must not count as "not CN",
-- otherwise they fall back to the un pool (8.8.8.8, no ECS) and get overseas nodes.
local hasAddressAnswer = OrRule({
	RecordsTypeCountRule(DNSSection.Answer, DNSQType.A, 1, 65535),
	RecordsTypeCountRule(DNSSection.Answer, DNSQType.AAAA, 1, 65535),
})
local function newGeoipTransRule(ipclass, revert, from, to)
	local rule = PDNSMOS.GeoIPRule(ipclass)
	local name = ipclass
	if revert then
		rule = AndRule({ hasAddressAnswer, NotRule(rule) })
		name = "not!" .. name
	end
	return {
		"Transform Request With " .. name .. " From " .. from .. " To " .. to,
		AndRule({ TagRule("restartable", "1"), NotRule(TagRule("originPool")), NotRule(TagRule("nextPool")),
			TagRule("pool", from), rule }),
		SetTagResponseAction("nextPool", to)
	}
end


local spoofServiceRules = {}
for _, service in ipairs(settings.services or {}) do
	local match = service.suffix and SuffixMatchNodeRule(service.name) or QNameRule(service.name)
	table.insert(spoofServiceRules, newSpoofServiceRule(match, service.ipv4, service.ipv6))
end
-- Ad blocking: sing-geosite category-ads-all (exported to /geosite by the image build).
-- A/AAAA get an unroutable address so clients fail fast; every other type gets NODATA.
local adBlockRules = newSpoofServiceRule(PDNSMOS.GeoSiteRule("category-ads-all.txt"), "0.0.0.0", "::", "AdBlock")
local geositeRules = {
	newGeositePoolRule("steam@cn.txt", "cn"),
	newGeositePoolRule("binance.txt", "uncn"),
	newGeositePoolRule("google.txt", "un"),
	newGeositePoolRule("google@cn.txt", "un"),
	newGeositePoolRule("geolocation-cn.txt", "cn"),
	newGeositePoolRule("geolocation-!cn.txt", "un"),
	newGeositePoolRule(nil, "uncn")
}
local geoipTransRules = {
	newGeoipTransRule("cn.txt", true, "cn", "un"),
	newGeoipTransRule("cn.txt", false, "un", "uncn"),
	newGeoipTransRule("cn.txt", true, "uncn", "un")
}

local servFailFallbacks = {}
for _, route in ipairs({ { "cn", "un" }, { "uncn", "un" }, { "un", "uncn" } }) do
	local from, to = route[1], route[2]
	table.insert(servFailFallbacks, {
		"Retry SERVFAIL from " .. from .. " in " .. to,
		AndRule({ TagRule("restartable", "1"), NotRule(TagRule("originPool")), TagRule("pool", from),
			RCodeRule(DNSRCode.SERVFAIL) }),
		SetTagResponseAction("nextPool", to),
	})
end

local markCN, markUN = PDNSMOS.GeoIPMarkActions()
local markAnswer = AndRule({ NotRule(TagRule("nextPool")), TagRule("pool"), RCodeRule(DNSRCode.NOERROR) })

-- Optional steering (settings.tunnel): answer addresses of the listed GeoSite categories also
-- go into dedicated nftables sets, so the host can route these sites through another tunnel.
-- With ipv4Only, AAAA and HTTPS queries for these names get NODATA, so clients connect over
-- IPv4 when the tunnel carries no IPv6. Clients that follow a CNAME query AAAA for its target
-- separately, so ipv4OnlyNames lists those targets (exact names) to answer with NODATA as well.
local tunnelQueryRules, tunnelMarkRules = {}, {}
if settings.tunnel then
	local tunnel = settings.tunnel
	assert(type(tunnel.geosite) == "table" and #tunnel.geosite > 0, "tunnel.geosite must list GeoSite files")
	assert(type(tunnel.nftset) == "string", "tunnel.nftset must be an nftset target")
	local sites = {}
	for _, path in ipairs(tunnel.geosite) do
		table.insert(sites, PDNSMOS.GeoSiteRule(path))
	end
	local tunnelSite = #sites == 1 and sites[1] or OrRule(sites)
	if tunnel.ipv4Only then
		local ipv6Query = OrRule({ QTypeRule(DNSQType.AAAA), QTypeRule(DNSQType.HTTPS) })
		local ipv4Names = tunnelSite
		if tunnel.ipv4OnlyNames then
			assert(type(tunnel.ipv4OnlyNames) == "table", "tunnel.ipv4OnlyNames must list domain names")
			local names = newDNSNameSet()
			for _, name in ipairs(tunnel.ipv4OnlyNames) do
				names:add(newDNSName(name))
			end
			ipv4Names = OrRule({ tunnelSite, QNameSetRule(names) })
		end
		tunnelQueryRules = newSpoofServiceRule(AndRule({ ipv4Names, ipv6Query }), nil, nil, "Tunnel IPv6")
	end
	tunnelMarkRules = {
		{ "Mark tunnel answer addresses", AndRule({ markAnswer, tunnelSite }),
			PDNSMOS.NftsetResponseAction(tunnel.nftset, true) },
	}
end

local markIpsetRules = {
	tunnelMarkRules,
	{ "Mark CN answer addresses", markAnswer, markCN },
	{ "Mark non-CN answer addresses", markAnswer, markUN },
}

local function applyRules(chainFn, rules)
	for _, rule in ipairs(rules) do
		if type(rule[1]) == "string" then
			chainFn(rule[2], rule[3], { name = rule[1] })
		elseif type(rule[1]) == "table" then
			applyRules(chainFn, rule)
		elseif next(rule) ~= nil then
			error("expected { name, matcher, action } or a group of rules")
		end
	end
end

if remoteLogger then
	addAction(AllRule(), RemoteLogAction(remoteLogger, nil, remoteLoggerOptions, {}), { name = "Log Request" })
end
applyRules(addAction, spoofServiceRules)
applyRules(addAction, adBlockRules)
applyRules(addAction, tunnelQueryRules)
applyRules(addAction, {
	{ "Route mDNS", mdnsRule, PoolAction("mdns") },
	{ "Route Non Trivial Query", NotRule(trivialQueryFilter), PoolAction("default") },
	{ "Set Restartable", AllRule(), PDNSMOS.SetRestartableAction() },
})
applyRules(addAction, {
	geositeRules,
	makeForInPoolRule(function(pool)
		return { "Apply Pool Tag " .. pool, TagRule("pool", pool), PoolAction(pool) }
	end)
})
local publicResponseFilter = PDNSMOS.PublicResponseFilter()
addResponseAction(NotRule(mdnsRule), publicResponseFilter, { name = "Filter public answers" })
addCacheHitResponseAction(NotRule(mdnsRule), publicResponseFilter, { name = "Filter cached public answers" })
applyRules(addResponseAction, {
	servFailFallbacks,
	geoipTransRules,
	markIpsetRules,
	remoteLogger and { "Log Complete Response", NotRule(TagRule("nextPool")),
		RemoteLogResponseAction(remoteLogger, nil, true, remoteLoggerOptions, {}, true) } or {},
	{ "Accept Complete Response", NotRule(TagRule("nextPool")), AllowResponseAction() },

	{ "Roll Pools Tags",          TagRule("nextPool"),          PDNSMOS.Roll3TagsAction("nextPool", "pool", "originPool") },
	{ "Restart Incomplete Response", AllRule(), PDNSMOS.RestartResponseAction() }
})
applyRules(addCacheHitResponseAction, {
	markIpsetRules,
	{ "Tag Cached Response", AllRule(), SetTagResponseAction("type", "cached") },
})
applyRules(addSelfAnsweredResponseAction, {
	{ "Tag Spoofed Response", AllRule(), SetTagResponseAction("type", "spoofed") },
})
if remoteLogger then
	addCacheHitResponseAction(AllRule(), RemoteLogResponseAction(remoteLogger, nil, true, remoteLoggerOptions, {}, true))
	addSelfAnsweredResponseAction(AllRule(), RemoteLogResponseAction(remoteLogger, nil, true, remoteLoggerOptions, {}, true))
end
