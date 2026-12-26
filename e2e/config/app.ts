const upstream = "http://upstream:3000";

export const config = {
	getUpstreamCookies: async () =>
		fetch(`${upstream}/login`, { method: "POST", redirect: "manual" }),
	validateUpstreamSession: async (headers: HeadersInit) => {
		const response = await fetch(`${upstream}/me`, { headers });
		return response.ok;
	},
};
