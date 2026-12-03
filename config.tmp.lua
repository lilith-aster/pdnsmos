local pdnsmos = require("pdnsmos")
pdnsmos.ConfigureListeners()

pdnsmos.AddPublicUpstream("1.1.1.1:443", "cloudflare-dns.com", "cloudflare", "default")
pdnsmos.AddPublicUpstream("223.5.5.5:443", "dns.alidns.com", "alidns", "cn")
pdnsmos.AddPublicUpstream("8.8.8.8:443", "dns.google", "google", "un")
pdnsmos.AddPublicUpstream("8.8.4.4:443", "dns.google", "google_ecs", "uncn", false)

for _, pool in ipairs({ "default", "cn", "un", "uncn" }) do
	getPool(pool):setCache(newPacketCache(
		65536,
		{ maxTTL = 86400, minTTL = 0, temporaryFailureTTL = 60, staleTTL = 60, dontAge = false, shuffle = false }
	))
end

-- addAction(AllRule(), LogAction(""))
-- local publicResponseFilter = pdnsmos.PublicResponseFilter()
addResponseAction(AllRule(), publicResponseFilter)
addCacheHitResponseAction(AllRule(), publicResponseFilter)
addResponseAction(AllRule(), LogResponseAction(""))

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

local markCNResponseRule =
	pdnsmos.NftsetResponseAction("comment:1h:inet,geomark,geosite_cn4:inet,geomark,geosite_cn6", false)
local markUNResponseRule =
	pdnsmos.NftsetResponseAction("comment:1h:inet,geomark,geosite_un4:inet,geomark,geosite_un6", false)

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

addResponseAction(TagRule("pool", "un"), markUNResponseRule)
addResponseAction(TagRule("pool"), markCNResponseRule)
addCacheHitResponseAction(TagRule("pool", "un"), markUNResponseRule)
addCacheHitResponseAction(TagRule("pool"), markCNResponseRule)
