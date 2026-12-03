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

local TrivalQuery = function()
	return AndRule({
		RDRule(),
		OrRule({ QTypeRule(DNSQType.A), QTypeRule(DNSQType.AAAA) }),
	})
end
addAction(NotRule(TrivalQuery()), PoolAction("default"))
addResponseAction(NotRule(TrivalQuery()), AllowResponseAction())

addAction(AllRule(), pdnsmos.SetRestartableAction())

addAction(pdnsmos.GeoSiteRule("steam@cn.txt"), SetTagAction("pool", "cn"))
addAction(TagRule("pool", "cn"), SetTagAction("nextpool", "cn"))

local UntagedAndRule = function(inner)
	return AndRule({ NotRule(TagRule("pool")), NotRule(TagRule("nextpool")), inner })
end
addAction(UntagedAndRule(pdnsmos.GeoSiteRule("geolocation-cn.txt")), SetTagAction("pool", "cn"))
addAction(UntagedAndRule(pdnsmos.GeoSiteRule("geolocation-!cn.txt")), SetTagAction("pool", "un"))
addAction(UntagedAndRule(AllRule()), SetTagAction("pool", "uncn"))

addAction(TagRule("pool", "cn"), PoolAction("cn"))
addAction(TagRule("pool", "un"), PoolAction("un"))
addAction(TagRule("pool", "uncn"), PoolAction("uncn"))

local markCNResponseRule, markUNResponseRule = pdnsmos.GeoIPMarkActions()

addResponseAction(TagRule("nextpool", "un"), markUNResponseRule)
addResponseAction(TagRule("nextpool"), markCNResponseRule)

addResponseAction(
	AndRule({
		TagRule("pool", "cn"),
		NotRule(pdnsmos.GeoIPRule("cn.txt")),
	}),
	SetTagResponseAction("nextpool", "un")
)
addResponseAction(
	AndRule({
		TagRule("pool", "un"),
		pdnsmos.GeoIPRule("cn.txt"),
	}),
	SetTagResponseAction("nextpool", "uncn")
)
addResponseAction(
	AndRule({
		TagRule("pool", "uncn"),
		NotRule(pdnsmos.GeoIPRule("cn.txt")),
	}),
	SetTagResponseAction("nextpool", "un")
)

addResponseAction(
	TagRule("nextpool"),
	LuaResponseAction(function(resp)
		resp.pool = resp:getTag("nextpool")
		resp:restart()
		return DNSResponseAction.Drop
	end)
)

local markAnswer = AndRule({ TagRule("pool"), RCodeRule(DNSRCode.NOERROR) })
addResponseAction(markAnswer, markCNResponseRule)
addResponseAction(markAnswer, markUNResponseRule)
addCacheHitResponseAction(markAnswer, markCNResponseRule)
addCacheHitResponseAction(markAnswer, markUNResponseRule)
