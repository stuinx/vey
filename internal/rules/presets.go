package rules

import "slices"

type Preset struct {
	Name     string
	Label    string
	Category string
	Hint     string
	Domain   []string
	IP       []string
}

var presets = []Preset{
	{Name: "ai", Label: "AI 服务", Category: "ai", Hint: "OpenAI / Claude / Gemini / Perplexity / xAI，建议指向干净落地",
		Domain: []string{"geosite:openai", "geosite:anthropic", "geosite:google-gemini", "geosite:perplexity", "geosite:xai"}},

	{Name: "youtube", Label: "YouTube", Category: "streaming", Hint: "视频流媒体分流", Domain: []string{"geosite:youtube"}},
	{Name: "netflix", Label: "Netflix", Category: "streaming", Hint: "Netflix 解锁节点", Domain: []string{"geosite:netflix"}, IP: []string{"geoip:netflix"}},
	{Name: "disney", Label: "Disney+", Category: "streaming", Hint: "Disney+ 独立分流", Domain: []string{"geosite:disney"}},
	{Name: "hdh", Label: "欧美流媒体合集", Category: "streaming", Hint: "HBO + Disney+ + Hulu 一键合集",
		Domain: []string{"geosite:hbo", "geosite:disney", "geosite:hulu"}},
	{Name: "tvb", Label: "TVB 港剧", Category: "streaming", Hint: "适合香港节点", Domain: []string{"geosite:tvb"}},
	{Name: "bahamut", Label: "巴哈姆特动画疯", Category: "streaming", Hint: "适合台湾家宽节点", Domain: []string{"geosite:bahamut"}},
	{Name: "tiktok", Label: "TikTok", Category: "streaming", Hint: "国际版 TikTok 解锁节点", Domain: []string{"geosite:tiktok"}},
	{Name: "spotify", Label: "Spotify", Category: "streaming", Hint: "音乐流媒体分流", Domain: []string{"geosite:spotify"}},

	{Name: "telegram", Label: "Telegram", Category: "social", Hint: "建议指向低延迟/新加坡节点", Domain: []string{"geosite:telegram"}, IP: []string{"geoip:telegram"}},
	{Name: "twitter", Label: "X / Twitter", Category: "social", Hint: "社交平台分流", Domain: []string{"geosite:twitter"}, IP: []string{"geoip:twitter"}},
	{Name: "google", Label: "Google 服务", Category: "social", Hint: "Google 搜索与全家桶", Domain: []string{"geosite:google"}, IP: []string{"geoip:google"}},
	{Name: "github", Label: "GitHub", Category: "social", Hint: "代码托管与开发资源", Domain: []string{"geosite:github"}},

	{Name: "apple", Label: "Apple 全家桶", Category: "direct", Hint: "含 iCloud / 更新 / CN 服务，可直连或指定节点",
		Domain: []string{"geosite:apple", "geosite:apple-dev", "geosite:apple-update", "geosite:icloud", "geosite:apple@cn", "geosite:apple-cn"}},
	{Name: "steam", Label: "Steam / 游戏加速", Category: "direct", Hint: "通常选直连走国内 CDN",
		Domain: []string{"domain:steamserver.net", "geosite:steam@cn", "geosite:category-games@cn"}},
	{Name: "microsoft", Label: "Microsoft", Category: "direct", Hint: "微软与 OneDrive 服务", Domain: []string{"geosite:microsoft"}},
	{Name: "ads", Label: "广告拦截", Category: "direct", Hint: "通常选阻断 (block)", Domain: []string{"geosite:category-ads-all"}},
}

func (p Preset) clone() Preset {
	p.Domain, p.IP = slices.Clone(p.Domain), slices.Clone(p.IP)
	return p
}

func Presets() []Preset {
	result := make([]Preset, 0, len(presets))
	for _, p := range presets {
		result = append(result, p.clone())
	}
	return result
}

func LookupPreset(name string) (Preset, bool) {
	for _, p := range presets {
		if p.Name == name {
			return p.clone(), true
		}
	}
	return Preset{}, false
}
