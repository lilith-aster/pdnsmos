local pdnsmos = require("pdnsmos")
local settings = pdnsmos.ConfigureListeners()

pdnsmos.AddPublicUpstream("1.1.1.1:443", "cloudflare-dns.com", "cloudflare", "default")
pdnsmos.AddPublicUpstream("223.5.5.5:443", "dns.alidns.com", "alidns", "cn")
pdnsmos.AddPublicUpstream("8.8.8.8:443", "dns.google", "google", "un")
pdnsmos.AddPublicUpstream("8.8.4.4:443", "dns.google", "google_ecs", "uncn", settings.useECS)

for _, pool in ipairs({ "default", "cn", "un", "uncn" }) do
	getPool(pool):setCache(newPacketCache(
		65536,
		{ maxTTL = 86400, minTTL = 0, temporaryFailureTTL = 60, staleTTL = 60, parseECS = pool == "uncn" and not not settings.useECS, dontAge = false, shuffle = false }
	))
end

local publicResponseFilter = pdnsmos.PublicResponseFilter()
addResponseAction(AllRule(), publicResponseFilter)
addCacheHitResponseAction(AllRule(), publicResponseFilter)

local addressQuery = AndRule({
	RDRule(),
	OrRule({ QTypeRule(DNSQType.A), QTypeRule(DNSQType.AAAA) }),
})
addAction(NotRule(addressQuery), PoolAction("default"))
addAction(AllRule(), pdnsmos.SetRestartableAction())

local unclassified = NotRule(TagRule("pool"))
for _, site in ipairs({
	{ "steam@cn.txt", "cn" },
	{ "geolocation-cn.txt", "cn" },
	{ "geolocation-!cn.txt", "un" },
}) do
	addAction(AndRule({ unclassified, pdnsmos.GeoSiteRule(site[1]) }), SetTagAction("pool", site[2]))
end
addAction(unclassified, SetTagAction("pool", "uncn"))
for _, pool in ipairs({ "cn", "un", "uncn" }) do
	addAction(TagRule("pool", pool), PoolAction(pool))
end

local cnIP = pdnsmos.GeoIPRule("cn.txt")
local hasAddressAnswer = OrRule({
	RecordsTypeCountRule(DNSSection.Answer, DNSQType.A, 1, 65535),
	RecordsTypeCountRule(DNSSection.Answer, DNSQType.AAAA, 1, 65535),
})
local restartable = AndRule({ TagRule("restartable", "1"), NotRule(TagRule("originPool")) })
for _, route in ipairs({ { "cn", "un" }, { "un", "uncn" }, { "uncn", "un" } }) do
	local from, to = route[1], route[2]
	local wrongRegion = from == "un" and cnIP or NotRule(cnIP)
	addResponseAction(AndRule({ restartable, TagRule("pool", from),
		OrRule({ RCodeRule(DNSRCode.SERVFAIL), AndRule({ hasAddressAnswer, wrongRegion }) }),
	}), SetTagResponseAction("nextPool", to))
end

local markCN, markUN = pdnsmos.GeoIPMarkActions()
local markAnswer = AndRule({ TagRule("pool"), NotRule(TagRule("nextPool")), RCodeRule(DNSRCode.NOERROR) })
addResponseAction(markAnswer, markCN)
addResponseAction(markAnswer, markUN)
addCacheHitResponseAction(markAnswer, markCN)
addCacheHitResponseAction(markAnswer, markUN)
addResponseAction(NotRule(TagRule("nextPool")), AllowResponseAction())
addResponseAction(TagRule("nextPool"), pdnsmos.Roll3TagsAction("nextPool", "pool", "originPool"))
addResponseAction(AllRule(), pdnsmos.RestartResponseAction())
