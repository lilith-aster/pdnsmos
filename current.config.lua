local PDNSMOS = require("pdnsmos")
local settings = PDNSMOS.ConfigureListeners()
setECSOverride(true)

POOLS = { "default", "cn", "un", "uncn" }

PDNSMOS.AddPublicUpstream("1.1.1.1:443", "cloudflare-dns.com", "cloudflare", "default")
PDNSMOS.AddPublicUpstream("223.5.5.5:443", "dns.alidns.com", "alidns", "cn")
PDNSMOS.AddPublicUpstream("8.8.8.8:443", "dns.google", "google", "un")
PDNSMOS.AddPublicUpstream("8.8.4.4:443", "dns.google", "google_ecs", "uncn", true)

-- .local -> avahi bridge (/config/user-data/mdns-hosts/mdns-dns-bridge), not in POOLS: no shared cache
newServer({ address = "127.0.0.1:5300", name = "mdns", pool = "mdns", healthCheckMode = "lazy" })

for _, pool in ipairs(POOLS) do
	getPool(pool):setCache(newPacketCache(
		65535,
		{ maxTTL = 86400, minTTL = 0, temporaryFailureTTL = 60, staleTTL = 60, parseECS = false, dontAge = false, shuffle = false }
	))
end

local function makeForInPoolRule(f)
	local rules = {}
	for _, pool in ipairs(POOLS) do
		table.insert(rules, f(pool))
	end
	return rules
end

local remoteLogger = settings.logPort and newRemoteLogger("127.0.0.1:" .. settings.logPort, 5, 1024)
local remoteLoggerOptions = {
	serverId = "main",
	exportTags = "*",
	exportTagsKeyOnly = false,
}

local mdnsRule = SuffixMatchNodeRule("local.")

local trivialQueryFilter = AndRule({
	RDRule(),
	OrRule({ QTypeRule(DNSQType.A), QTypeRule(DNSQType.AAAA), QTypeRule(DNSQType.HTTPS) }),
})


local function newSpoofServiceRule(rule, ip4, ip6)
	local name = tostring(rule)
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
			NegativeAndSOAAction(false,
				".", 60, "invalid.", "invalid.", 1, 3600, 600, 86400, 60,
				{
					aa = true,
					soaInAuthoritySection = true,
				}
			)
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

local markIpsetRules = {
	{
		"Mark To UN Ipset",
		AndRule({ NotRule(TagRule("nextPool")), TagRule("pool", "un") }),
		PDNSMOS.NftsetResponseAction(
			"comment:1h:inet,geomark,geosite_un4:inet,geomark,geosite_un6",
			true
		)
	},
	{
		"Mark To CN Ipset",
		AndRule({ NotRule(TagRule("nextPool")), TagRule("pool", "cn") }),
		PDNSMOS.NftsetResponseAction(
			"comment:1h:inet,geomark,geosite_cn4:inet,geomark,geosite_cn6",
			true
		)
	}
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
applyRules(addAction, {
	{ "Set Default ECS 1", AllRule(), SetECSOverrideAction(false) },
	settings.ecs4 and settings.ecs6 and
		{ "Set Default ECS 2", AllRule(), SetECSAction(settings.ecs4, settings.ecs6) } or
		{ "Disable Unconfigured ECS", AllRule(), SetDisableECSAction() },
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
	{ "Tag Cached Response", AllRule(), SetTagResponseAction("type", "cached")},
})
applyRules(addSelfAnsweredResponseAction, {
	{ "Tag Spoofed Response", AllRule(), SetTagResponseAction("type", "spoofed")},
})
if remoteLogger then
	addCacheHitResponseAction(AllRule(), RemoteLogResponseAction(remoteLogger, nil, true, remoteLoggerOptions, {}, true))
	addSelfAnsweredResponseAction(AllRule(), RemoteLogResponseAction(remoteLogger, nil, true, remoteLoggerOptions, {}, true))
end
