import { serve, type ServerType } from "@hono/node-server";
import { structuredLogger } from "@hono/structured-logger";
import { Hono, type Context } from "hono";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import { HTTPException } from "hono/http-exception";
import { requestId } from "hono/request-id";
import type { CookieOptions } from "hono/utils/cookie";
import * as client from "openid-client";
import pino from "pino";
import * as setCookieParser from "set-cookie-parser";
import { z } from "zod";

import type { SessionDatabase } from "./db.ts";
import { generateSessionToken, serializeError } from "./util.ts";

type OIDCOptions = {
	config: client.Configuration;
	scopes: string[];
};

export type HostConfig = {
	getUpstreamCookies: () => Promise<Response>;
	validateUpstreamSession: (headers: HeadersInit) => Promise<boolean>;
};

type ServeOptions = {
	port?: number;
	hostname?: string;
};

export type ServerOptions = {
	getHostConfig: (name: string) => Promise<HostConfig>;
	cookieOptions?: CookieOptions;
	oidcOptions: OIDCOptions;
	forwardAuthPath?: string;
	callbackPath?: string;
	logoutPath?: string;
	db: SessionDatabase;
	serveOptions?: ServeOptions;
};

export type Server = {
	url: URL;
	stop: (closeActiveConnections: boolean) => Promise<void>;
};

const defaultCookieOptions = {
	secure: process.env["NODE_ENV"] === "production",
	httpOnly: true,
	path: "/",
	// Strict cookies are withheld on the redirects back from an identity provider
	// on another site, which would break the callback and the redirect after it
	sameSite: "Lax",
} satisfies CookieOptions;

const UpstreamCookiesSchema = z.array(
	z.object({ name: z.string(), value: z.string() }),
);

const OAUTH_FLOW_TTL = Temporal.Duration.from({ minutes: 10 });

// The database decides when a session expires (and extends it on use), so the
// browser cookie just has to outlive it. 400 days is the maximum allowed.
const SESSION_COOKIE_MAX_AGE = Temporal.Duration.from({ hours: 24 * 400 });

const isExpiredCookie = ({ maxAge, expires }: setCookieParser.Cookie) => {
	if (maxAge !== undefined) {
		return maxAge <= 0;
	}
	return (
		expires !== undefined &&
		expires.getTime() <= Temporal.Now.instant().epochMilliseconds
	);
};

// https://www.rfc-editor.org/rfc/rfc6265#section-5.1.4
const getDefaultCookiePath = (response: Response) =>
	response.url
		? new URL(".", response.url).pathname.replace(/(?<=.)\/$/, "")
		: "/";

// Applies Set-Cookie headers in order like a browser would: later cookies replace
// earlier ones, and already expired cookies are deletions
const parseUpstreamCookies = (response: Response): setCookieParser.Cookie[] => {
	const defaultPath = getDefaultCookiePath(response);
	const cookies = new Map<string, setCookieParser.Cookie>();
	for (const cookie of setCookieParser.parseSetCookie(
		response.headers.getSetCookie(),
		// Values are sent back to the upstream as is
		{ decodeValues: false },
	)) {
		const path = cookie.path?.startsWith("/") ? cookie.path : defaultPath;
		const key = JSON.stringify([cookie.name, cookie.domain, path]);
		cookies.delete(key);
		if (!isExpiredCookie(cookie)) {
			cookies.set(key, cookie);
		}
	}
	return [...cookies.values()];
};

const getCookieHeader = (cookies: { name: string; value: string }[]) =>
	cookies.map((cookie) => `${cookie.name}=${cookie.value}`).join("; ");

const loginToUpstream = async (
	hostConfig: HostConfig,
): Promise<setCookieParser.Cookie[]> => {
	const response = await hostConfig.getUpstreamCookies();
	const cookies = parseUpstreamCookies(response);

	if (response.status >= 400) {
		throw new Error(`Upstream login failed with status ${response.status}`);
	}

	// Login forms often respond with the same status on success and failure, so
	// check that the session works
	if (
		!(await hostConfig.validateUpstreamSession({
			Cookie: getCookieHeader(cookies),
		}))
	) {
		throw new Error(
			`Upstream session is invalid after login with status ${response.status}`,
		);
	}

	return cookies;
};

export const createServer = async ({
	getHostConfig,
	cookieOptions,
	oidcOptions,
	forwardAuthPath = "/oauth2/traefik",
	callbackPath = "/oauth2/callback",
	logoutPath = "/oauth2/logout",
	db,
	serveOptions = {},
}: ServerOptions): Promise<Server> => {
	const mergedCookieOptions: CookieOptions = {
		...defaultCookieOptions,
		...cookieOptions,
	};

	const STATE_COOKIE_NAME = mergedCookieOptions.secure
		? "__Host-Http-state"
		: "state";
	const PKCE_COOKIE_NAME = mergedCookieOptions.secure
		? "__Host-Http-pkce"
		: "pkce";
	const SESSION_COOKIE_NAME = mergedCookieOptions.secure
		? "__Host-Http-session"
		: "session";

	const redirectToAuth = async (c: Context, forwardedUrl: URL) => {
		const state = client.randomState();
		const codeVerifier = client.randomPKCECodeVerifier();
		const url = client.buildAuthorizationUrl(oidcOptions.config, {
			response_type: "code",
			redirect_uri: new URL(callbackPath, forwardedUrl.origin).toString(),
			scope: oidcOptions.scopes.join(" "),
			state,
			code_challenge: await client.calculatePKCECodeChallenge(codeVerifier),
			code_challenge_method: "S256",
		});

		setCookie(c, STATE_COOKIE_NAME, state, {
			...mergedCookieOptions,
			maxAge: OAUTH_FLOW_TTL.total("seconds"),
		});
		setCookie(c, PKCE_COOKIE_NAME, codeVerifier, {
			...mergedCookieOptions,
			maxAge: OAUTH_FLOW_TTL.total("seconds"),
		});

		return c.redirect(url.toString(), 302);
	};

	const handleCallback = async (c: Context, forwardedUrl: URL) => {
		const state = forwardedUrl.searchParams.get("state");

		const storedState = getCookie(c, STATE_COOKIE_NAME);
		const codeVerifier = getCookie(c, PKCE_COOKIE_NAME);
		deleteCookie(c, STATE_COOKIE_NAME, mergedCookieOptions);
		deleteCookie(c, PKCE_COOKIE_NAME, mergedCookieOptions);

		if (!storedState || !codeVerifier || state !== storedState) {
			return c.text("Invalid state or missing code. Please try again.", 400);
		}

		try {
			await client.authorizationCodeGrant(oidcOptions.config, forwardedUrl, {
				expectedState: storedState,
				pkceCodeVerifier: codeVerifier,
			});

			const token = generateSessionToken();

			let cookies: setCookieParser.Cookie[];
			try {
				cookies = await loginToUpstream(
					await getHostConfig(forwardedUrl.hostname),
				);
			} catch (error) {
				throw new HTTPException(502, {
					message: "Failed to authenticate with upstream service",
					cause: error,
				});
			}

			const maxAge = Math.min(
				...cookies.map((cookie) => cookie.maxAge ?? Infinity),
				SESSION_COOKIE_MAX_AGE.total("seconds"),
			);

			db.createSession({
				token,
				host: forwardedUrl.hostname,
				upstreamCookies: JSON.stringify(UpstreamCookiesSchema.parse(cookies)),
			});

			setCookie(c, SESSION_COOKIE_NAME, token, {
				...mergedCookieOptions,
				maxAge,
			});

			return c.redirect(forwardedUrl.origin, 302);
		} catch (e) {
			if (
				e instanceof client.ResponseBodyError ||
				e instanceof client.AuthorizationResponseError
			) {
				// Denied at the provider, or invalid code, PKCE verifier, credentials
				// or redirect URI
				return c.text(`Error: ${e.error}`, 401);
			}
			if (e instanceof TypeError && e.message === "fetch failed") {
				// Network-level failure calling the provider (DNS, connection, TLS).
				// Other TypeErrors are misuse/config errors and fall through to 500.
				throw new HTTPException(502, {
					message: "Error: identity provider unreachable",
					cause: e,
				});
			}
			if (e instanceof client.ClientError && e.code === "OAUTH_TIMEOUT") {
				throw new HTTPException(504, {
					message: "Error: identity provider timed out",
					cause: e,
				});
			}
			throw e;
		}
	};

	const handleOtherRequests = async (c: Context, forwardedUrl: URL) => {
		const sessionToken = getCookie(c, SESSION_COOKIE_NAME);
		if (!sessionToken) {
			return redirectToAuth(c, forwardedUrl);
		}

		const session = db.validateSessionToken(
			sessionToken,
			forwardedUrl.hostname,
		);
		if (session === null) {
			deleteCookie(c, SESSION_COOKIE_NAME, mergedCookieOptions);
			return redirectToAuth(c, forwardedUrl);
		}

		const cookies = UpstreamCookiesSchema.parse(
			JSON.parse(session.upstreamCookies),
		);

		const headers = {
			Cookie: getCookieHeader(cookies),
		};

		const hostConfig = await getHostConfig(forwardedUrl.hostname);
		if (!(await hostConfig.validateUpstreamSession(headers))) {
			deleteCookie(c, SESSION_COOKIE_NAME, mergedCookieOptions);
			db.invalidateSession(sessionToken);
			return redirectToAuth(c, forwardedUrl);
		}

		return c.body("OK", 200, headers);
	};

	const rootLogger = pino({ serializers: { err: serializeError } });

	const app = new Hono();

	app.use(requestId());
	app.use(
		structuredLogger({
			createLogger: (c) => rootLogger.child({ requestId: c.var.requestId }),
			onRequest: (logger, c) => {
				logger.info(
					{ method: c.req.method, path: c.req.path },
					"request start",
				);
			},
			onResponse: (logger, c, elapsedMs) => {
				logger.info(
					{
						method: c.req.method,
						path: c.req.path,
						status: c.res.status,
						elapsedMs,
					},
					"request end",
				);
			},
			onError: (logger, err, c, elapsedMs) => {
				logger.error(
					{
						err,
						method: c.req.method,
						path: c.req.path,
						status: c.res.status,
						elapsedMs,
					},
					"request error",
				);
			},
		}),
	);

	// Error details can contain internal addresses and paths, so they are only
	// logged (above). The request ID in the response helps to find them.
	app.onError((err, c) => {
		const isHTTPException = err instanceof HTTPException;
		const message = isHTTPException
			? err.message
			: "An unexpected error occurred";
		return c.text(
			`${message} (request ID: ${c.var.requestId})`,
			isHTTPException ? err.status : 500,
		);
	});

	app.get("/healthz", (c) => c.text("OK", 200));

	app.all(forwardAuthPath, async (c) => {
		const proto = c.req.header("x-forwarded-proto");
		const host = c.req.header("x-forwarded-host");
		const port = c.req.header("x-forwarded-port");
		const path = c.req.header("x-forwarded-uri");

		if (!proto || !host || !port || !path) {
			return c.text("Invalid forward-auth request", 400);
		}

		// x-forwarded-host may already include the port, like the Host header
		const authority = /:\d+$/.test(host) ? host : `${host}:${port}`;
		const forwardedUrl = new URL(`${proto}://${authority}${path}`);

		if (forwardedUrl.pathname === callbackPath) {
			return handleCallback(c, forwardedUrl);
		}

		if (forwardedUrl.pathname === logoutPath) {
			// Other sites must not be able to log users out. Browsers that don't send
			// this header are let through.
			if (c.req.header("sec-fetch-site") === "cross-site") {
				return c.text("Cross-site logout requests are not allowed.", 403);
			}

			const sessionToken = getCookie(c, SESSION_COOKIE_NAME);
			if (sessionToken) {
				db.invalidateSession(sessionToken);
			}
			deleteCookie(c, SESSION_COOKIE_NAME, mergedCookieOptions);

			return c.body(
				`Logged out successfully. Go to ${forwardedUrl.origin} to log in again.`,
				// A 2xx would make forward-auth let the request through, so use 401
				401,
			);
		}

		return handleOtherRequests(c, forwardedUrl);
	});

	let server: ServerType;
	const url = await new Promise<URL>((resolve) => {
		server = serve({ fetch: app.fetch, ...serveOptions }, (info) => {
			resolve(
				new URL(`http://${serveOptions.hostname ?? "localhost"}:${info.port}`),
			);
		});
	});

	const stop = async (closeActiveConnections: boolean): Promise<void> => {
		if (closeActiveConnections && "closeAllConnections" in server) {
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
