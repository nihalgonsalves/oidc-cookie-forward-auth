import { DatabaseSync } from "node:sqlite";

import { beforeEach, describe, expect, it } from "vitest";

import { encodeSessionToken, SessionDatabase } from "./db.ts";

const HOST = "a.example.com";

const epochSecondsFromNow = (duration: Temporal.DurationLike) =>
	Math.floor(Temporal.Now.instant().add(duration).epochMilliseconds / 1000);

describe("SessionDatabase", () => {
	let db: DatabaseSync;
	let sessions: SessionDatabase;

	const createSession = async (token: string, refreshToken?: string) => {
		await sessions.createSession({
			token,
			host: HOST,
			upstreamCookies: "[]",
			refreshToken,
		});
	};

	beforeEach(async () => {
		db = new DatabaseSync(":memory:");
		sessions = new SessionDatabase(db);
		await createSession("token", "refresh-1");
		await createSession("no-refresh");
	});

	const setTimes = (
		token: string,
		refreshAt: Temporal.DurationLike,
		expiresAt: Temporal.DurationLike,
	) => {
		db.prepare(
			"UPDATE session SET refresh_at = ?, expires_at = ? WHERE id = ?",
		).run(
			epochSecondsFromNow(refreshAt),
			epochSecondsFromNow(expiresAt),
			encodeSessionToken(token),
		);
	};

	const getRow = (token: string) =>
		db
			.prepare("SELECT * FROM session WHERE id = ?")
			.get(encodeSessionToken(token));

	it("does not need a refresh right after login", async () => {
		expect(await sessions.getSession("token", HOST)).toEqual({
			upstreamCookies: "[]",
			refreshToken: "refresh-1",
			isRefreshDue: false,
			isExpired: false,
		});
	});

	it("does not store readable secrets", async () => {
		await sessions.createSession({
			token: "secret-session",
			host: HOST,
			upstreamCookies: "secret-cookies",
			refreshToken: "secret-refresh",
		});
		await sessions.extendSession("token", "secret-refresh");

		const contents = db
			.prepare("SELECT * FROM session")
			.all()
			.flatMap((row) => Object.values(row))
			.map((value) =>
				value instanceof Uint8Array
					? new TextDecoder().decode(value)
					: String(value),
			)
			.join("\n");
		expect(contents).toContain(HOST);
		expect(contents).not.toContain("secret");
	});

	it("only returns sessions for their host", async () => {
		expect(await sessions.getSession("token", "b.example.com")).toBeNull();
	});

	it("does not extend sessions on use", async () => {
		const row = getRow("token");
		await sessions.getSession("token", HOST);
		expect(getRow("token")).toEqual(row);
	});

	it("needs a refresh before the session expires", async () => {
		setTimes("token", { seconds: -1 }, { minutes: 1 });
		expect(await sessions.getSession("token", HOST)).toMatchObject({
			isRefreshDue: true,
			isExpired: false,
		});
	});

	it("keeps expired sessions that can be refreshed", async () => {
		setTimes("token", { seconds: -1 }, { seconds: -1 });
		expect(await sessions.getSession("token", HOST)).toMatchObject({
			isRefreshDue: true,
			isExpired: true,
		});
	});

	it("needs a refresh once expired, even if it was postponed", async () => {
		setTimes("token", { minutes: 1 }, { seconds: -1 });
		expect((await sessions.getSession("token", HOST))?.isRefreshDue).toBe(true);
	});

	it("deletes expired sessions without a refresh token", async () => {
		expect(await sessions.getSession("no-refresh", HOST)).toMatchObject({
			refreshToken: null,
			isRefreshDue: false,
			isExpired: false,
		});
		expect(getRow("no-refresh")?.["expires_at"]).toBeLessThanOrEqual(
			epochSecondsFromNow({ hours: 24 }),
		);

		setTimes("no-refresh", { seconds: -1 }, { seconds: -1 });
		expect(await sessions.getSession("no-refresh", HOST)).toBeNull();
		expect(getRow("no-refresh")).toBeUndefined();
	});

	it("extends sessions with the new refresh token", async () => {
		setTimes("token", { seconds: -1 }, { seconds: -1 });
		expect(await sessions.extendSession("token", "refresh-2")).toBe(true);
		expect(await sessions.getSession("token", HOST)).toMatchObject({
			refreshToken: "refresh-2",
			isRefreshDue: false,
			isExpired: false,
		});
	});

	it("does not restore deleted sessions when extending them", async () => {
		sessions.invalidateSession("token");
		expect(await sessions.extendSession("token", "refresh-2")).toBe(false);
		expect(getRow("token")).toBeUndefined();
	});

	it("does not extend sessions when postponing the refresh", async () => {
		setTimes("token", { seconds: -1 }, { minutes: 1 });
		const expiresAt = getRow("token")?.["expires_at"];

		sessions.postponeRefresh("token");
		expect((await sessions.getSession("token", HOST))?.isRefreshDue).toBe(
			false,
		);
		expect(getRow("token")?.["expires_at"]).toBe(expiresAt);
	});

	it("cleans up stale sessions when creating one", async () => {
		await createSession("idle", "refresh-idle");
		setTimes("idle", { hours: -24 * 31 }, { hours: -24 * 31 });
		setTimes("token", { hours: -24 * 29 }, { hours: -24 * 29 });
		setTimes("no-refresh", { seconds: -1 }, { seconds: -1 });

		await createSession("new");
		expect(getRow("idle")).toBeUndefined();
		expect(getRow("no-refresh")).toBeUndefined();
		expect(getRow("token")).toBeDefined();
	});

	it("keeps sessions when reopening the database", async () => {
		const reopened = new SessionDatabase(db);
		expect(await reopened.getSession("token", HOST)).not.toBeNull();
	});

	it("drops sessions from databases of older versions", async () => {
		const oldDb = new DatabaseSync(":memory:");
		oldDb.exec(`
			CREATE TABLE session (
				id TEXT NOT NULL PRIMARY KEY,
				host TEXT NOT NULL,
				expires_at INTEGER NOT NULL,
				upstream_cookies TEXT NOT NULL
			);
			INSERT INTO session VALUES ('old', 'a.example.com', 9999999999, '[]');
		`);

		const upgraded = new SessionDatabase(oldDb);
		expect(oldDb.prepare("SELECT id FROM session").all()).toEqual([]);

		await upgraded.createSession({
			token: "new",
			host: HOST,
			upstreamCookies: "[]",
			refreshToken: undefined,
		});
		expect(await upgraded.getSession("new", HOST)).not.toBeNull();
	});
});
