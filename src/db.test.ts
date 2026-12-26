import { DatabaseSync } from "node:sqlite";

import { beforeEach, describe, expect, it } from "vitest";

import { encodeSessionToken, SessionDatabase } from "./db.ts";

const epochSecondsFromNow = (duration: Temporal.DurationLike) =>
	Math.floor(Temporal.Now.instant().add(duration).epochMilliseconds / 1000);

describe("SessionDatabase", () => {
	let db: DatabaseSync;
	let sessions: SessionDatabase;

	beforeEach(() => {
		db = new DatabaseSync(":memory:");
		sessions = new SessionDatabase(db);
		sessions.createSession({
			token: "token",
			host: "a.example.com",
			upstreamCookies: "[]",
		});
	});

	const setExpiresAt = (expiresAt: number) => {
		db.prepare("UPDATE session SET expires_at = ? WHERE id = ?").run(
			expiresAt,
			encodeSessionToken("token"),
		);
	};

	const getExpiresAt = () =>
		db
			.prepare("SELECT expires_at FROM session WHERE id = ?")
			.get(encodeSessionToken("token"))?.["expires_at"];

	it("rejects and deletes expired sessions", () => {
		setExpiresAt(epochSecondsFromNow({ seconds: -1 }));
		expect(sessions.validateSessionToken("token", "a.example.com")).toBeNull();
		expect(getExpiresAt()).toBeUndefined();
	});

	it("extends sessions close to expiry", () => {
		setExpiresAt(epochSecondsFromNow({ hours: 24 * 14 }));
		expect(
			sessions.validateSessionToken("token", "a.example.com"),
		).not.toBeNull();
		expect(getExpiresAt()).toBeGreaterThan(
			epochSecondsFromNow({ hours: 24 * 29 }),
		);
	});

	it("does not extend sessions far from expiry", () => {
		const expiresAt = epochSecondsFromNow({ hours: 24 * 16 });
		setExpiresAt(expiresAt);
		expect(
			sessions.validateSessionToken("token", "a.example.com"),
		).not.toBeNull();
		expect(getExpiresAt()).toBe(expiresAt);
	});

	it("keeps sessions when reopening the database", () => {
		const reopened = new SessionDatabase(db);
		expect(
			reopened.validateSessionToken("token", "a.example.com"),
		).not.toBeNull();
	});

	it("drops sessions from databases that did not store the host", () => {
		const oldDb = new DatabaseSync(":memory:");
		oldDb.exec(`
			CREATE TABLE session (
				id TEXT NOT NULL PRIMARY KEY,
				expires_at INTEGER NOT NULL,
				upstream_cookies TEXT NOT NULL
			);
			INSERT INTO session VALUES ('old', 9999999999, '[]');
		`);

		const upgraded = new SessionDatabase(oldDb);
		expect(oldDb.prepare("SELECT id FROM session").all()).toEqual([]);

		upgraded.createSession({
			token: "new",
			host: "a.example.com",
			upstreamCookies: "[]",
		});
		expect(
			upgraded.validateSessionToken("new", "a.example.com"),
		).not.toBeNull();
	});
});
