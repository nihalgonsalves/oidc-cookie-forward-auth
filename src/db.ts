import { createHash } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";

import { z } from "zod";

import { decrypt, encrypt } from "./encryption.ts";

const SessionRowSchema = z.object({
	encrypted_upstream_cookies: z.instanceof(Uint8Array),
	encrypted_refresh_token: z.instanceof(Uint8Array).nullable(),
	refresh_at: z.number(),
	expires_at: z.number(),
});

// Has to be increased whenever the table or the encryption changes
const SCHEMA_VERSION = 1;

const CREATE_SESSION_TABLE_SQL = `
	CREATE TABLE session (
		id TEXT NOT NULL PRIMARY KEY,
		host TEXT NOT NULL,
		encrypted_upstream_cookies BLOB NOT NULL,
		encrypted_refresh_token BLOB,
		refresh_at INTEGER NOT NULL,
		expires_at INTEGER NOT NULL
	);
`;

const REFRESH_INTERVAL = Temporal.Duration.from({ minutes: 10 });
// If only the response got lost, the provider may have replaced the token already.
// Some accept the old one for a short time, e.g. Pocket ID for a minute.
const REFRESH_RETRY_INTERVAL = Temporal.Duration.from({ seconds: 30 });
// Includes an hour in which the provider can be unavailable
const SESSION_TTL_WITH_REFRESH = REFRESH_INTERVAL.add({ hours: 1 });
const SESSION_TTL_WITHOUT_REFRESH = Temporal.Duration.from({ hours: 24 });
const MAX_IDLE_TIME = Temporal.Duration.from({ hours: 24 * 30 });

const UPSTREAM_COOKIES_PURPOSE = "upstream-cookies";
const REFRESH_TOKEN_PURPOSE = "refresh-token";

const epochSecondsFromNow = (
	duration: Temporal.Duration = new Temporal.Duration(),
): number =>
	Math.floor(Temporal.Now.instant().add(duration).epochMilliseconds / 1000);

export type Session = {
	upstreamCookies: string;
	refreshToken: string | null;
	isRefreshDue: boolean;
	// Can only be used after a successful refresh
	isExpired: boolean;
};

export const encodeSessionToken = (token: string): string =>
	createHash("sha256").update(token).digest("hex");

export class SessionDatabase {
	#db: DatabaseSync;

	constructor(db: DatabaseSync) {
		this.#db = db;
		this.#createTable();
	}

	// Outdated sessions can't be migrated, as they lack data from the login
	#createTable = (): void => {
		const version = this.#db.prepare("PRAGMA user_version").get();
		if (version?.["user_version"] !== SCHEMA_VERSION) {
			this.#db.exec(`
				BEGIN;
				DROP TABLE IF EXISTS session;
				${CREATE_SESSION_TABLE_SQL}
				PRAGMA user_version = ${SCHEMA_VERSION};
				COMMIT;
			`);
		}
	};

	#deleteStaleSessions = (): void => {
		this.#db
			.prepare(
				"DELETE FROM session WHERE expires_at <= ? OR (encrypted_refresh_token IS NULL AND expires_at <= ?)",
			)
			.run(epochSecondsFromNow(MAX_IDLE_TIME.negated()), epochSecondsFromNow());
	};

	createSession = async ({
		token,
		host,
		upstreamCookies,
		refreshToken,
	}: {
		token: string;
		host: string;
		upstreamCookies: string;
		refreshToken: string | undefined;
	}): Promise<void> => {
		this.#deleteStaleSessions();

		const hasRefreshToken = refreshToken !== undefined;
		const encryptedUpstreamCookies = await encrypt(
			upstreamCookies,
			token,
			UPSTREAM_COOKIES_PURPOSE,
		);
		const encryptedRefreshToken = hasRefreshToken
			? await encrypt(refreshToken, token, REFRESH_TOKEN_PURPOSE)
			: null;

		this.#db
			.prepare(
				"INSERT INTO session (id, host, encrypted_upstream_cookies, encrypted_refresh_token, refresh_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
			)
			.run(
				encodeSessionToken(token),
				host,
				encryptedUpstreamCookies,
				encryptedRefreshToken,
				epochSecondsFromNow(REFRESH_INTERVAL),
				epochSecondsFromNow(
					hasRefreshToken
						? SESSION_TTL_WITH_REFRESH
						: SESSION_TTL_WITHOUT_REFRESH,
				),
			);
	};

	getSession = async (token: string, host: string): Promise<Session | null> => {
		const row = SessionRowSchema.nullable().parse(
			this.#db
				.prepare(
					"SELECT encrypted_upstream_cookies, encrypted_refresh_token, refresh_at, expires_at FROM session WHERE id = ? AND host = ?",
				)
				.get(encodeSessionToken(token), host) ?? null,
		);

		if (row === null) {
			return null;
		}

		const now = epochSecondsFromNow();
		const isExpired = now >= row.expires_at;
		const hasRefreshToken = row.encrypted_refresh_token !== null;

		if (isExpired && !hasRefreshToken) {
			this.invalidateSession(token);
			return null;
		}

		return {
			upstreamCookies: await decrypt(
				row.encrypted_upstream_cookies,
				token,
				UPSTREAM_COOKIES_PURPOSE,
			),
			refreshToken:
				row.encrypted_refresh_token === null
					? null
					: await decrypt(
							row.encrypted_refresh_token,
							token,
							REFRESH_TOKEN_PURPOSE,
						),
			isRefreshDue: hasRefreshToken && (isExpired || now >= row.refresh_at),
			isExpired,
		};
	};

	// Returns false if the session was deleted in the meantime, e.g. by a logout
	extendSession = async (
		token: string,
		refreshToken: string,
	): Promise<boolean> => {
		const encryptedRefreshToken = await encrypt(
			refreshToken,
			token,
			REFRESH_TOKEN_PURPOSE,
		);
		const { changes } = this.#db
			.prepare(
				"UPDATE session SET encrypted_refresh_token = ?, refresh_at = ?, expires_at = ? WHERE id = ?",
			)
			.run(
				encryptedRefreshToken,
				epochSecondsFromNow(REFRESH_INTERVAL),
				epochSecondsFromNow(SESSION_TTL_WITH_REFRESH),
				encodeSessionToken(token),
			);
		return changes > 0;
	};

	// Keeps expires_at, so that the session still ends if the outage lasts
	postponeRefresh = (token: string): void => {
		this.#db
			.prepare("UPDATE session SET refresh_at = ? WHERE id = ?")
			.run(
				epochSecondsFromNow(REFRESH_RETRY_INTERVAL),
				encodeSessionToken(token),
			);
	};

	invalidateSession = (token: string): void => {
		this.#db
			.prepare("DELETE FROM session WHERE id = ?")
			.run(encodeSessionToken(token));
	};
}
