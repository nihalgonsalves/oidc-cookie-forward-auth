import { createHash } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { setTimeout } from "node:timers/promises";

import { serve, type ServerType } from "@hono/node-server";
import { Hono } from "hono";
import * as client from "openid-client";
import * as setCookieParser from "set-cookie-parser";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

import { createServer, type ServerOptions } from "./create-server.ts";
import { encodeSessionToken, SessionDatabase } from "./db.ts";

// oxlint-disable-next-line func-style
function expectToBeNotNullish<T>(
	value: T | undefined | null,
): asserts value is T {
	expect(value).not.toBeNull();
	expect(value).not.toBeUndefined();
}

const cleanups: (() => Promise<void>)[] = [];
afterAll(async () => {
	for (const stop of cleanups) {
		await stop();
	}
});

// Binding all interfaces can get a port already taken on loopback, which would
// receive our requests
const TEST_HOSTNAME = "127.0.0.1";

const UPSTREAM_ERROR_PATTERN =
	/^Failed to authenticate with upstream service \(request ID: [\w-]+\)$/;

const startApp = async (app: Hono) => {
	let server: ServerType;
	const url = await new Promise<URL>((resolve) => {
		server = serve(
			{ fetch: app.fetch, port: 0, hostname: TEST_HOSTNAME },
			(info) => {
				resolve(new URL(`http://${TEST_HOSTNAME}:${info.port}`));
			},
		);
	});

	const stop = async (): Promise<void> => {
		if ("closeAllConnections" in server) {
			server.closeAllConnections();
		}
		await new Promise<void>((resolve, reject) => {
			server.close((err) => {
				if (err) {
					reject(err);
				} else {
					resolve();
				}
			});
		});
	};

	return { url, stop };
};

const getRedirectLocation = (response: Response) => {
	expect(response.status).toBe(302);
	const locationHeader = response.headers.get("Location");
	expectToBeNotNullish(locationHeader);
	return new URL(locationHeader);
};

const createForwardAuthRequestHeaders = (url: URL) => ({
	"x-forwarded-proto": url.protocol.replace(":", ""),
	"x-forwarded-host": url.host,
	"x-forwarded-port": url.port,
	"x-forwarded-uri": `${url.pathname}${url.search}`,
});

const getCookiesFromResponse = (response: Response) =>
	setCookieParser.parseSetCookie(response.headers.getSetCookie());

const getClientCookieHeader = (cookies: setCookieParser.Cookie[]) =>
	cookies.map((cookie) => `${cookie.name}=${cookie.value}`).join("; ");

const createUpstreamResponse = (status: number, setCookies: string[]) =>
	new Response(null, {
		status,
		headers: setCookies.map((value): [string, string] => ["Set-Cookie", value]),
	});

type SimpleRequestInit = {
	headers?: Record<string, string>;
};

const createTokenResponse = (refreshToken?: string) =>
	Response.json({
		access_token: "access",
		token_type: "Bearer",
		expires_in: 3600,
		refresh_token: refreshToken,
	});

type OIDCOverrides = {
	tokenEndpoint?: string;
	timeout?: number;
	issueRefreshToken?: boolean;
	handleRefresh?: (refreshToken: string | null) => Promise<Response>;
};

const createTestServers = async (
	serverOverrides: Partial<ServerOptions>,
	oidcOverrides: OIDCOverrides = {},
) => {
	const db = new DatabaseSync(":memory:");
	const sessions = new SessionDatabase(db);

	const oauth2App = new Hono();
	let tokenRequest: URLSearchParams | undefined;
	let tokenRequestAuthorization: string | undefined;
	let codeChallenge: string | undefined;
	oauth2App.get("/authorize", (c) => {
		const redirectUri = c.req.query("redirect_uri");
		const state = c.req.query("state");

		if (!redirectUri || !state) {
			return c.text("Missing redirect_uri or state", 400);
		}

		if (c.req.query("code_challenge_method") !== "S256") {
			return c.text("Missing or unsupported code_challenge_method", 400);
		}
		codeChallenge = c.req.query("code_challenge");

		const redirect = new URL(redirectUri);
		redirect.searchParams.set("code", "test_code");
		redirect.searchParams.set("state", state);

		return c.redirect(redirect.toString(), 302);
	});
	oauth2App.post(
		"/token-hang",
		async () =>
			new Promise<Response>(() => {
				// Never responds, to exercise the client timeout
			}),
	);
	oauth2App.post("/token", async (c) => {
		tokenRequest = new URLSearchParams(await c.req.text());
		tokenRequestAuthorization = c.req.header("authorization");

		if (tokenRequest.get("grant_type") === "refresh_token") {
			return (
				oidcOverrides.handleRefresh?.(tokenRequest.get("refresh_token")) ??
				c.json({ error: "unsupported_grant_type" }, 400)
			);
		}

		const codeVerifier = tokenRequest.get("code_verifier");
		if (
			!codeVerifier ||
			createHash("sha256").update(codeVerifier).digest("base64url") !==
				codeChallenge
		) {
			return c.json(
				{ error: "invalid_grant", error_description: "PKCE failed" },
				400,
			);
		}

		return createTokenResponse(
			oidcOverrides.issueRefreshToken === false ? undefined : "refresh-0",
		);
	});
	const oauth2Server = await startApp(oauth2App);
	cleanups.push(oauth2Server.stop);

	const oidcConfig = new client.Configuration(
		{
			issuer: oauth2Server.url.origin,
			authorization_endpoint: new URL(
				"/authorize",
				oauth2Server.url,
			).toString(),
			token_endpoint: new URL(
				oidcOverrides.tokenEndpoint ?? "/token",
				oauth2Server.url,
			).toString(),
		},
		"test-client-id",
		"test-client-secret",
	);
	// The mock provider is plain HTTP
	// oxlint-disable-next-line typescript/no-deprecated
	client.allowInsecureRequests(oidcConfig);
	if (oidcOverrides.timeout !== undefined) {
		oidcConfig.timeout = oidcOverrides.timeout;
	}

	const server = await createServer({
		serveOptions: { port: 0, hostname: TEST_HOSTNAME },
		getHostConfig: async () => ({
			getUpstreamCookies: async () =>
				createUpstreamResponse(200, ["test-cookie=test-value"]),
			validateUpstreamSession: async () => true,
		}),
		oidcOptions: {
			config: oidcConfig,
			scope: "openid email",
		},
		db: sessions,
		...serverOverrides,
	});
	cleanups.push(async () => {
		await server.stop(true);
	});

	const forwardAuthUrl = new URL("/oauth2/traefik", server.url);

	const fetchForwardAuth = async (url = server.url, init?: SimpleRequestInit) =>
		fetch(forwardAuthUrl, {
			...init,
			redirect: "manual",
			headers: {
				...createForwardAuthRequestHeaders(url),
				...init?.headers,
			},
		});

	return {
		server,
		oauth2Server,
		forwardAuthUrl,
		fetchForwardAuth,
		getTokenRequest: () => tokenRequest,
		getTokenRequestAuthorization: () => tokenRequestAuthorization,
		db,
		sessions,
	};
};

describe("createServer", () => {
	let testServers: Awaited<ReturnType<typeof createTestServers>>;

	beforeAll(async () => {
		testServers = await createTestServers({});
	});

	it("returns 200 on /healthz", async () => {
		const response = await fetch(new URL("/healthz", testServers.server.url));
		expect(response.status).toBe(200);
		expect(await response.text()).toBe("OK");
	});

	it("returns 400 unless x-forwarded headers are set", async () => {
		const response = await fetch(testServers.forwardAuthUrl);

		expect(response.status).toBe(400);
		expect(await response.text()).toBe("Invalid forward-auth request");
	});

	it("redirects to the authorization endpoint when not authenticated", async () => {
		const response = await testServers.fetchForwardAuth();

		expect(response.status).toBe(302);

		const locationHeader = response.headers.get("Location");
		expectToBeNotNullish(locationHeader);

		const location = new URL(locationHeader);

		expect(location.origin).toBe(testServers.oauth2Server.url.origin);
		expect(location.pathname).toBe("/authorize");

		expect(Object.fromEntries(location.searchParams)).toEqual({
			response_type: "code",
			client_id: "test-client-id",
			redirect_uri: new URL(
				"/oauth2/callback",
				testServers.server.url,
			).toString(),
			scope: "openid email",
			state: location.searchParams.get("state") ?? "",
			code_challenge: location.searchParams.get("code_challenge") ?? "",
			code_challenge_method: "S256",
		});
		expect(location.searchParams.get("code_challenge")).toMatch(/^[\w-]{43}$/);
	});

	const completeOauth2Flow = async (
		testServerImpl: Awaited<ReturnType<typeof createTestServers>>,
	) => {
		const initialResponse = await testServerImpl.fetchForwardAuth();
		const authResponse = await fetch(getRedirectLocation(initialResponse), {
			redirect: "manual",
		});
		return {
			initialResponse,
			authResponse,
			authorizeResponse: await testServerImpl.fetchForwardAuth(
				getRedirectLocation(authResponse),
				{
					headers: {
						cookie: getClientCookieHeader(
							getCookiesFromResponse(initialResponse),
						),
					},
				},
			),
		};
	};

	const completeOauth2FlowWithServers = async (
		testServerImpl: Awaited<ReturnType<typeof createTestServers>>,
	) => (await completeOauth2Flow(testServerImpl)).authorizeResponse;

	const completeOauth2FlowWithReplacedCookie = async (
		name: string,
		replaceCookie: (cookie: setCookieParser.Cookie) => setCookieParser.Cookie[],
	) => {
		const initialResponse = await testServers.fetchForwardAuth();
		const authResponse = await fetch(getRedirectLocation(initialResponse), {
			redirect: "manual",
		});
		const cookies = getCookiesFromResponse(initialResponse).flatMap((cookie) =>
			cookie.name === name ? replaceCookie(cookie) : [cookie],
		);
		return testServers.fetchForwardAuth(getRedirectLocation(authResponse), {
			headers: { cookie: getClientCookieHeader(cookies) },
		});
	};

	it("returns an error if the PKCE verifier cookie is missing", async () => {
		const response = await completeOauth2FlowWithReplacedCookie(
			"pkce",
			() => [],
		);
		expect(response.status).toBe(400);
		expect(await response.text()).toBe(
			"Invalid state or missing code. Please try again.",
		);
	});

	it("returns an error if the PKCE verifier does not match the challenge", async () => {
		const response = await completeOauth2FlowWithReplacedCookie(
			"pkce",
			(cookie) => [{ ...cookie, value: "x".repeat(43) }],
		);
		expect(response.status).toBe(401);
		expect(await response.text()).toBe("Error: invalid_grant");
	});

	it("returns the provider's error if authorization was denied", async () => {
		const initialResponse = await testServers.fetchForwardAuth();
		const state = new URL(
			getRedirectLocation(initialResponse),
		).searchParams.get("state");
		expectToBeNotNullish(state);

		const callbackUrl = new URL("/oauth2/callback", testServers.server.url);
		callbackUrl.searchParams.set("error", "access_denied");
		callbackUrl.searchParams.set("state", state);

		const response = await testServers.fetchForwardAuth(callbackUrl, {
			headers: {
				cookie: getClientCookieHeader(getCookiesFromResponse(initialResponse)),
			},
		});
		expect(response.status).toBe(401);
		expect(await response.text()).toBe("Error: access_denied");
	});

	it("returns 502 if the token endpoint is unreachable", async () => {
		// Grab a free port, then close it so connections are refused
		const closed = await startApp(new Hono());
		await closed.stop();

		const response = await completeOauth2FlowWithServers(
			await createTestServers(
				{},
				{ tokenEndpoint: new URL("/token", closed.url).toString() },
			),
		);
		expect(response.status).toBe(502);
		expect(await response.text()).toMatch(
			/^Error: identity provider unreachable \(request ID: [\w-]+\)$/,
		);
	});

	it("returns 504 if the token endpoint times out", async () => {
		const response = await completeOauth2FlowWithServers(
			await createTestServers(
				{},
				{ tokenEndpoint: "/token-hang", timeout: 0.2 },
			),
		);
		expect(response.status).toBe(504);
		expect(await response.text()).toMatch(
			/^Error: identity provider timed out \(request ID: [\w-]+\)$/,
		);
	});

	it("returns an error if the state does not match", async () => {
		const response = await completeOauth2FlowWithReplacedCookie(
			"state",
			(cookie) => [{ ...cookie, value: "invalid_state" }],
		);
		expect(response.status).toBe(400);
		expect(await response.text()).toBe(
			"Invalid state or missing code. Please try again.",
		);
	});

	it("handles upstream request errors", async () => {
		const testServersWithUpstreamError = await createTestServers({
			getHostConfig: async () => ({
				getUpstreamCookies: async () => new Response("💥", { status: 502 }),
				validateUpstreamSession: async () => true,
			}),
		});

		const { authorizeResponse } = await completeOauth2Flow(
			testServersWithUpstreamError,
		);

		expect(authorizeResponse.status).toBe(502);
		expect(await authorizeResponse.text()).toMatch(UPSTREAM_ERROR_PATTERN);
	});

	it("handles upstream errors", async () => {
		const testServersWithUpstreamError = await createTestServers({
			getHostConfig: async (host) => {
				throw new Error(`${host} config not found`);
			},
		});

		const { authorizeResponse } = await completeOauth2Flow(
			testServersWithUpstreamError,
		);

		expect(authorizeResponse.status).toBe(502);
		expect(await authorizeResponse.text()).toMatch(UPSTREAM_ERROR_PATTERN);
	});

	it("does not return the details of unexpected errors", async () => {
		let isConfigBroken = false;
		const servers = await createTestServers({
			getHostConfig: async () => {
				if (isConfigBroken) {
					throw new Error("internal detail");
				}
				return {
					getUpstreamCookies: async () =>
						createUpstreamResponse(200, ["sid=1"]),
					validateUpstreamSession: async () => true,
				};
			},
		});
		const { authorizeResponse } = await completeOauth2Flow(servers);

		isConfigBroken = true;
		const response = await servers.fetchForwardAuth(undefined, {
			headers: {
				cookie: getClientCookieHeader(
					getCookiesFromResponse(authorizeResponse),
				),
			},
		});
		expect(response.status).toBe(500);
		expect(await response.text()).toMatch(
			/^An unexpected error occurred \(request ID: [\w-]+\)$/,
		);
	});

	it("handles upstream revalidation", async () => {
		let upstreamSessionValid = true;
		const testServersWithUpstreamError = await createTestServers({
			getHostConfig: async () => ({
				getUpstreamCookies: async () =>
					createUpstreamResponse(200, ["test-cookie=test-value"]),
				validateUpstreamSession: async () => upstreamSessionValid,
			}),
		});

		const { authorizeResponse } = await completeOauth2Flow(
			testServersWithUpstreamError,
		);

		const sessionCookie = getCookiesFromResponse(authorizeResponse).find(
			(cookie) => cookie.name === "session",
		);
		expectToBeNotNullish(sessionCookie);
		const sessionId = encodeSessionToken(sessionCookie.value);

		expect(
			testServersWithUpstreamError.db
				.prepare("SELECT id FROM session WHERE id = ?")
				.get(sessionId),
		).toBeDefined();

		upstreamSessionValid = false;

		const finalResponse = await testServersWithUpstreamError.fetchForwardAuth(
			undefined,
			{
				headers: {
					cookie: getClientCookieHeader(
						getCookiesFromResponse(authorizeResponse),
					),
				},
			},
		);
		expect(finalResponse.status).toBe(302);

		// ...and the server-side session must be deleted, not just the cookie
		expect(
			testServersWithUpstreamError.db
				.prepare("SELECT id FROM session WHERE id = ?")
				.get(sessionId),
		).toBeUndefined();
	});

	const logInWithRefresh = async (oidcOverrides: OIDCOverrides) => {
		const servers = await createTestServers({}, oidcOverrides);
		const cookie = getClientCookieHeader(
			getCookiesFromResponse(await completeOauth2FlowWithServers(servers)),
		);

		return {
			sessions: servers.sessions,
			fetchWithSession: async () =>
				servers.fetchForwardAuth(undefined, { headers: { cookie } }),
			logOut: async () =>
				servers.fetchForwardAuth(
					new URL("/oauth2/logout", servers.server.url),
					{ headers: { cookie } },
				),
			makeRefreshDue: () => {
				servers.db.exec("UPDATE session SET refresh_at = 0");
			},
			expire: () => {
				servers.db.exec("UPDATE session SET refresh_at = 0, expires_at = 0");
			},
			countSessions: () =>
				servers.db.prepare("SELECT id FROM session").all().length,
		};
	};

	describe("session refresh", () => {
		it("asks the provider only when a refresh is due, and rotates the token", async () => {
			const usedTokens: (string | null)[] = [];
			const session = await logInWithRefresh({
				handleRefresh: async (refreshToken) => {
					usedTokens.push(refreshToken);
					return createTokenResponse(`refresh-${usedTokens.length}`);
				},
			});

			expect((await session.fetchWithSession()).status).toBe(200);
			expect(usedTokens).toEqual([]);

			session.makeRefreshDue();
			expect((await session.fetchWithSession()).status).toBe(200);
			expect((await session.fetchWithSession()).status).toBe(200);
			expect(usedTokens).toEqual(["refresh-0"]);

			session.expire();
			expect((await session.fetchWithSession()).status).toBe(200);
			expect(usedTokens).toEqual(["refresh-0", "refresh-1"]);
		});

		it("keeps the refresh token if the provider does not rotate it", async () => {
			const usedTokens: (string | null)[] = [];
			const session = await logInWithRefresh({
				handleRefresh: async (refreshToken) => {
					usedTokens.push(refreshToken);
					return createTokenResponse();
				},
			});

			session.expire();
			await session.fetchWithSession();
			session.expire();
			expect((await session.fetchWithSession()).status).toBe(200);
			expect(usedTokens).toEqual(["refresh-0", "refresh-0"]);
		});

		it("shares a refresh between parallel requests", async () => {
			let refreshCount = 0;
			const session = await logInWithRefresh({
				handleRefresh: async () => {
					refreshCount += 1;
					await setTimeout(100);
					return createTokenResponse("refresh-1");
				},
			});

			session.expire();
			const responses = await Promise.all(
				Array.from({ length: 5 }, async () => session.fetchWithSession()),
			);
			expect(responses.map(({ status }) => status)).toEqual([
				200, 200, 200, 200, 200,
			]);
			expect(refreshCount).toBe(1);
		});

		it.each([
			["invalid_grant", 400],
			// Pocket ID's response if the user was removed from an allowed group
			["access_denied", 403],
		])("ends the session if the provider returns %s", async (error, status) => {
			const session = await logInWithRefresh({
				handleRefresh: async () => Response.json({ error }, { status }),
			});

			session.makeRefreshDue();
			const response = await session.fetchWithSession();
			expect(getRedirectLocation(response).pathname).toBe("/authorize");
			expect(response.headers.get("cookie")).toBeNull();
			expect(session.countSessions()).toBe(0);
		});

		it.each([
			["a server error", async () => new Response("💥", { status: 503 })],
			[
				"rate limiting",
				async () => Response.json({ error: "slow_down" }, { status: 429 }),
			],
		])(
			"allows a session on %s until it expires",
			async (_name, handleRefresh) => {
				let refreshCount = 0;
				const session = await logInWithRefresh({
					handleRefresh: async () => {
						refreshCount += 1;
						return handleRefresh();
					},
				});

				session.makeRefreshDue();
				expect((await session.fetchWithSession()).status).toBe(200);
				// Postponed, so the provider isn't asked again
				expect((await session.fetchWithSession()).status).toBe(200);
				expect(refreshCount).toBe(1);

				session.expire();
				const expiredResponse = await session.fetchWithSession();
				expect(getRedirectLocation(expiredResponse).pathname).toBe(
					"/authorize",
				);
				expect(expiredResponse.headers.get("cookie")).toBeNull();
				expect(refreshCount).toBe(2);
				expect(session.countSessions()).toBe(0);
			},
		);

		it("does not allow a request if the user logs out during the refresh", async () => {
			const refreshStarted = Promise.withResolvers<undefined>();
			const loggedOut = Promise.withResolvers<undefined>();
			const session = await logInWithRefresh({
				handleRefresh: async () => {
					refreshStarted.resolve(undefined);
					await loggedOut.promise;
					return createTokenResponse("refresh-1");
				},
			});

			session.makeRefreshDue();
			const pendingResponse = session.fetchWithSession();
			await refreshStarted.promise;
			await session.logOut();
			loggedOut.resolve(undefined);

			expect((await pendingResponse).status).toBe(302);
			expect(session.countSessions()).toBe(0);
		});

		it("ends the session after a fixed time without a refresh token", async () => {
			const session = await logInWithRefresh({ issueRefreshToken: false });

			session.makeRefreshDue();
			expect((await session.fetchWithSession()).status).toBe(200);

			session.expire();
			expect((await session.fetchWithSession()).status).toBe(302);
		});

		it("does not reuse a refresh token that another request just replaced", async () => {
			const usedTokens: (string | null)[] = [];
			const session = await logInWithRefresh({
				handleRefresh: async (refreshToken) => {
					usedTokens.push(refreshToken);
					return createTokenResponse("refresh-1");
				},
			});
			session.makeRefreshDue();

			const sessionRead = Promise.withResolvers<undefined>();
			const otherRequestDone = Promise.withResolvers<undefined>();
			const { getSession } = session.sessions;
			vi.spyOn(session.sessions, "getSession").mockImplementationOnce(
				async (...args) => {
					const outdatedSession = await getSession(...args);
					sessionRead.resolve(undefined);
					await otherRequestDone.promise;
					return outdatedSession;
				},
			);

			const slowResponse = session.fetchWithSession();
			await sessionRead.promise;
			expect((await session.fetchWithSession()).status).toBe(200);
			otherRequestDone.resolve(undefined);

			expect((await slowResponse).status).toBe(200);
			expect(usedTokens).toEqual(["refresh-0"]);
		});
	});

	it("handles invalid sessions", async () => {
		const { authorizeResponse } = await completeOauth2Flow(testServers);
		const cookies = getCookiesFromResponse(authorizeResponse);

		const sessionCookie = cookies.find((cookie) => cookie.name === "session");
		expectToBeNotNullish(sessionCookie);

		const okForwardAuthResponse = await testServers.fetchForwardAuth(
			new URL("/", testServers.server.url),
			{
				headers: {
					cookie: getClientCookieHeader(cookies),
				},
			},
		);
		expect(okForwardAuthResponse.status).toBe(200);

		testServers.db
			.prepare("DELETE FROM session WHERE id = ?")
			.run(encodeSessionToken(sessionCookie.value));

		const invalidSessionResponse = await testServers.fetchForwardAuth(
			new URL("/", testServers.server.url),
			{
				headers: {
					cookie: getClientCookieHeader(cookies),
				},
			},
		);
		expect(invalidSessionResponse.status).toBe(302);
	});

	it("successfully verifies an oauth2 token, authorizes a forward-auth response, and logs out", async () => {
		const { authorizeResponse } = await completeOauth2Flow(testServers);
		const tokenRequest = testServers.getTokenRequest();
		expectToBeNotNullish(tokenRequest);
		expect(tokenRequest.get("grant_type")).toBe("authorization_code");
		expect(tokenRequest.get("code")).toBe("test_code");
		expect(tokenRequest.get("code_verifier")).toMatch(/^[\w-]{43}$/);
		expect(tokenRequest.get("client_id")).toBe("test-client-id");
		expect(tokenRequest.get("client_secret")).toBe("test-client-secret");
		expect(testServers.getTokenRequestAuthorization()).toBeUndefined();

		const finalResponse = await testServers.fetchForwardAuth(undefined, {
			headers: {
				cookie: getClientCookieHeader(
					getCookiesFromResponse(authorizeResponse),
				),
			},
		});
		expect(finalResponse.status).toBe(200);
		expect(await finalResponse.text()).toBe("OK");

		// Traefik copies this header to the upstream request
		const upstreamCookies = finalResponse.headers.get("cookie");
		expect(upstreamCookies).toBe("test-cookie=test-value");

		const sessionCookie = getCookiesFromResponse(authorizeResponse).find(
			(cookie) => cookie.name === "session",
		);
		expectToBeNotNullish(sessionCookie);
		const sessionId = encodeSessionToken(sessionCookie.value);

		expect(
			testServers.db
				.prepare("SELECT id FROM session WHERE id = ?")
				.get(sessionId),
		).toBeDefined();

		const logoutResponse = await testServers.fetchForwardAuth(
			new URL("/oauth2/logout", testServers.server.url),
			{
				headers: {
					cookie: getClientCookieHeader(
						getCookiesFromResponse(authorizeResponse),
					),
				},
			},
		);
		expect(logoutResponse.status).toBe(401);
		expect(await logoutResponse.text()).toBe(
			`Logged out successfully. Go to ${testServers.server.url.origin} to log in again.`,
		);
		expect(logoutResponse.headers.get("Clear-Site-Data")).toBeNull();

		// ...and logging out must delete the server-side session, not just the cookie
		expect(
			testServers.db
				.prepare("SELECT id FROM session WHERE id = ?")
				.get(sessionId),
		).toBeUndefined();
	});

	it("rejects cross-site logout requests", async () => {
		const { authorizeResponse } = await completeOauth2Flow(testServers);
		const cookie = getClientCookieHeader(
			getCookiesFromResponse(authorizeResponse),
		);

		const logoutResponse = await testServers.fetchForwardAuth(
			new URL("/oauth2/logout", testServers.server.url),
			{ headers: { cookie, "sec-fetch-site": "cross-site" } },
		);
		expect(logoutResponse.status).toBe(403);
		expect(logoutResponse.headers.getSetCookie()).toEqual([]);

		const response = await testServers.fetchForwardAuth(undefined, {
			headers: { cookie },
		});
		expect(response.status).toBe(200);
	});

	it.each([
		["https", "whoami.example.com", "443", "whoami.example.com"],
		["http", "[::1]:8080", "8080", "[::1]:8080"],
		["http", "[::1]", "8080", "[::1]:8080"],
	])(
		"builds the callback URL for %s, host %s, port %s",
		async (proto, host, port, expectedHost) => {
			const response = await testServers.fetchForwardAuth(undefined, {
				headers: {
					"x-forwarded-proto": proto,
					"x-forwarded-host": host,
					"x-forwarded-port": port,
				},
			});
			expect(
				getRedirectLocation(response).searchParams.get("redirect_uri"),
			).toBe(`${proto}://${expectedHost}/oauth2/callback`);
		},
	);

	it("looks up the host config without the port", async () => {
		const hosts: string[] = [];
		const servers = await createTestServers({
			getHostConfig: async (host) => {
				hosts.push(host);
				return {
					getUpstreamCookies: async () => createUpstreamResponse(200, []),
					validateUpstreamSession: async () => true,
				};
			},
		});
		const { authorizeResponse } = await completeOauth2Flow(servers);
		await servers.fetchForwardAuth(undefined, {
			headers: {
				cookie: getClientCookieHeader(
					getCookiesFromResponse(authorizeResponse),
				),
			},
		});
		expect(hosts).toEqual([TEST_HOSTNAME, TEST_HOSTNAME]);
	});

	it("does not accept a session on another host", async () => {
		const validatedHosts: string[] = [];
		const servers = await createTestServers({
			getHostConfig: async (host) => ({
				getUpstreamCookies: async () => createUpstreamResponse(200, ["sid=1"]),
				validateUpstreamSession: async () => {
					validatedHosts.push(host);
					return true;
				},
			}),
		});
		const { authorizeResponse } = await completeOauth2Flow(servers);
		const cookie = getClientCookieHeader(
			getCookiesFromResponse(authorizeResponse),
		);

		const otherHostResponse = await servers.fetchForwardAuth(
			new URL("https://other.example.com"),
			{ headers: { cookie, "x-forwarded-port": "443" } },
		);
		expect(otherHostResponse.status).toBe(302);
		expect(otherHostResponse.headers.get("cookie")).toBeNull();
		expect(validatedHosts).not.toContain("other.example.com");

		const sameHostResponse = await servers.fetchForwardAuth(undefined, {
			headers: { cookie },
		});
		expect(sameHostResponse.status).toBe(200);
	});

	it("sets cookies that survive redirects from a cross-site provider", async () => {
		const { initialResponse, authorizeResponse } =
			await completeOauth2Flow(testServers);
		const cookies = [
			...getCookiesFromResponse(initialResponse),
			...getCookiesFromResponse(authorizeResponse),
		];
		expect(cookies.map(({ name }) => name)).toEqual(
			expect.arrayContaining(["state", "pkce", "session"]),
		);
		expect(new Set(cookies.map(({ sameSite }) => sameSite))).toEqual(
			new Set(["Lax"]),
		);
	});

	const loginToUpstream = async (
		upstreamResponse: Response,
		validateUpstreamSession = async (_headers: HeadersInit) => true,
	) => {
		const servers = await createTestServers({
			getHostConfig: async () => ({
				getUpstreamCookies: async () => upstreamResponse,
				validateUpstreamSession,
			}),
		});
		const { authorizeResponse } = await completeOauth2Flow(servers);
		const cookies = getCookiesFromResponse(authorizeResponse);
		return {
			servers,
			authorizeResponse,
			cookies,
			sessionCookie: cookies.find((cookie) => cookie.name === "session"),
		};
	};

	it("applies cookie deletions from the upstream login response", async () => {
		const { servers, cookies, sessionCookie } = await loginToUpstream(
			createUpstreamResponse(200, [
				"sid=old",
				"sid=new",
				"temp=1",
				"temp=; Max-Age=0",
				"flash=; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
				// Max-Age takes precedence over Expires
				"kept=1; Max-Age=60; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
				"later=1; Expires=Fri, 01 Jan 2100 00:00:00 GMT",
				"malformed=1; Expires=invalid",
			]),
		);
		expect(sessionCookie?.maxAge).toBe(60);

		const response = await servers.fetchForwardAuth(undefined, {
			headers: { cookie: getClientCookieHeader(cookies) },
		});
		expect(response.status).toBe(200);
		expect(response.headers.get("cookie")).toBe(
			"sid=new; kept=1; later=1; malformed=1",
		);
	});

	it.each([
		["/login", "/"],
		["/auth/signin", "/auth"],
	])(
		"matches cookies without a path set by %s to Path=%s",
		async (loginPath, defaultPath) => {
			const upstream = await startApp(
				new Hono().get(loginPath, () =>
					createUpstreamResponse(200, [
						"sid=old",
						`sid=new; Path=${defaultPath}`,
						"temp=1",
						`temp=; Path=${defaultPath}; Max-Age=0`,
						"other=1",
						"other=2; Path=/elsewhere",
					]),
				),
			);
			cleanups.push(upstream.stop);

			const { servers, cookies } = await loginToUpstream(
				await fetch(new URL(loginPath, upstream.url)),
			);
			const response = await servers.fetchForwardAuth(undefined, {
				headers: { cookie: getClientCookieHeader(cookies) },
			});
			expect(response.headers.get("cookie")).toBe("sid=new; other=1; other=2");
		},
	);

	it("passes upstream cookie values through without decoding them", async () => {
		const { servers, cookies } = await loginToUpstream(
			createUpstreamResponse(200, ["sid=s%3Aabc%2Bd%3B"]),
		);
		const response = await servers.fetchForwardAuth(undefined, {
			headers: { cookie: getClientCookieHeader(cookies) },
		});
		expect(response.headers.get("cookie")).toBe("sid=s%3Aabc%2Bd%3B");
	});

	it("lets the session cookie outlive the database session", async () => {
		const { sessionCookie } = await loginToUpstream(
			createUpstreamResponse(200, ["sid=1"]),
		);
		expect(sessionCookie?.maxAge).toBe(400 * 24 * 60 * 60);
	});

	it("accepts an upstream login redirect if the session is valid", async () => {
		const validatedHeaders: HeadersInit[] = [];
		const { authorizeResponse, sessionCookie } = await loginToUpstream(
			createUpstreamResponse(302, ["sid=1"]),
			async (headers) => {
				validatedHeaders.push(headers);
				return true;
			},
		);
		expect(authorizeResponse.status).toBe(302);
		expect(sessionCookie).toBeDefined();
		expect(validatedHeaders).toEqual([{ Cookie: "sid=1" }]);
	});

	it.each([200, 302])(
		"rejects an upstream login with status %d if the session is invalid",
		async (status) => {
			const { authorizeResponse, sessionCookie } = await loginToUpstream(
				createUpstreamResponse(status, ["sid=anonymous"]),
				async () => false,
			);
			expect(authorizeResponse.status).toBe(502);
			expect(await authorizeResponse.text()).toMatch(UPSTREAM_ERROR_PATTERN);
			expect(sessionCookie).toBeUndefined();
		},
	);
});
