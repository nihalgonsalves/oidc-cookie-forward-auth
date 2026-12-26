import { describe, expect, it } from "vitest";

import { generateSessionToken, serializeError } from "./util.ts";

it("generates a session token", () => {
	const token = generateSessionToken();

	// 20 random bytes encoded as base64url (no padding)
	expect(token.length).toBe(27);
});

describe("serializeError", () => {
	it("includes the errors of a nested AggregateError", () => {
		const error = new Error("unreachable", {
			cause: new TypeError("fetch failed", {
				cause: new AggregateError([
					new Error("connect ECONNREFUSED ::1:443"),
					new Error("connect ECONNREFUSED 127.0.0.1:443"),
				]),
			}),
		});

		expect(serializeError(error)).toMatchObject({
			type: "Error",
			message: "unreachable: fetch failed: ",
			aggregateErrors: [
				{ message: "connect ECONNREFUSED ::1:443" },
				{ message: "connect ECONNREFUSED 127.0.0.1:443" },
			],
		});
	});

	it("leaves other errors as they are", () => {
		const serialized = serializeError(
			new Error("outer", { cause: new Error("inner") }),
		);
		expect(serialized.message).toBe("outer: inner");
		expect(serialized["aggregateErrors"]).toBeUndefined();
	});
});
