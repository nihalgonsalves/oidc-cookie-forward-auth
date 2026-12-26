import { describe, expect, it } from "vitest";

import { decrypt, encrypt } from "./encryption.ts";

describe("encryption", () => {
	it("decrypts with the same session token and purpose", async () => {
		const encrypted = await encrypt("sécret", "token", "a");
		expect(await decrypt(encrypted, "token", "a")).toBe("sécret");
	});

	it("encrypts the same value differently every time", async () => {
		expect(await encrypt("secret", "token", "a")).not.toEqual(
			await encrypt("secret", "token", "a"),
		);
	});

	it("rejects another session token, another purpose and changed data", async () => {
		const encrypted = await encrypt("secret", "token", "a");
		await expect(decrypt(encrypted, "other", "a")).rejects.toThrow();
		await expect(decrypt(encrypted, "token", "b")).rejects.toThrow();

		const changed = encrypted.map((byte) => byte ^ 1);
		await expect(decrypt(changed, "token", "a")).rejects.toThrow();
	});
});
