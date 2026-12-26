import { expect, test, type Page } from "@playwright/test";

import { compose } from "./compose.ts";

const APP_URL = "https://app.example.test:8443/";
const OTHER_APP_URL = "https://other.example.test:8443/";
// Not on the same site as the apps, so that every login is cross-site
const DEX_URL = "https://dex.idp.test:8443/";

const expectDexLogin = async (page: Page) => {
	await expect(page).toHaveURL((url) => url.href.startsWith(DEX_URL));
	await expect(page.getByRole("button", { name: "Login" })).toBeVisible();
};

const submitDexLogin = async (page: Page, password = "password") => {
	await page.locator("#login").fill("admin@example.test");
	await page.locator("#password").fill(password);
	await page.getByRole("button", { name: "Login" }).click();
};

const expectLoggedIn = async (page: Page) => {
	// Only the live upstream session cookie arrives: not the deleted one, nor the
	// browser's forward-auth session
	await expect(page.locator("body")).toHaveText(
		"Logged in to upstream, received cookies: 1",
	);
};

const logIn = async (page: Page) => {
	await page.goto(APP_URL);
	await expectDexLogin(page);
	await submitDexLogin(page);
	await expect(page).toHaveURL(APP_URL);
	await expectLoggedIn(page);
};

test("logs in to the upstream via the provider", async ({ page, context }) => {
	await logIn(page);

	const cookies = await context.cookies(APP_URL);
	expect(cookies).toEqual([
		expect.objectContaining({
			name: "__Host-Http-session",
			httpOnly: true,
			secure: true,
			sameSite: "Lax",
		}),
	]);
});

test("stays logged out after a wrong password", async ({ page }) => {
	await page.goto(APP_URL);
	await submitDexLogin(page, "wrong");
	await expect(
		page.getByText("Invalid Email Address and password"),
	).toBeVisible();

	await page.goto(APP_URL);
	await expectDexLogin(page);
});

test("logs out", async ({ page, context }) => {
	await logIn(page);
	const cookies = await context.cookies(APP_URL);

	const response = await page.goto(`${APP_URL}oauth2/logout`);
	expect(response?.status()).toBe(401);
	await expect(page.getByText("Logged out successfully")).toBeVisible();
	expect(await context.cookies(APP_URL)).toEqual([]);

	// The session must be gone on the server too
	await context.addCookies(cookies);
	await page.goto(APP_URL);
	await expectDexLogin(page);
});

test("does not let another site log the user out", async ({ page }) => {
	await logIn(page);

	await page.goto(DEX_URL);
	await page.evaluate((url) => {
		location.href = url;
	}, `${APP_URL}oauth2/logout`);
	await expect(
		page.getByText("Cross-site logout requests are not allowed."),
	).toBeVisible();

	await page.goto(APP_URL);
	await expectLoggedIn(page);
});

test("requires a new login once the upstream session ends", async ({
	page,
}) => {
	await logIn(page);

	await page.goto(`${APP_URL}logout`);
	await expect(page.getByText("Logged out of upstream")).toBeVisible();

	await page.goto(APP_URL);
	await expectDexLogin(page);
	await submitDexLogin(page);
	await expectLoggedIn(page);
});

test("does not accept a session from another host", async ({
	page,
	context,
}) => {
	await logIn(page);
	const cookies = await context.cookies(APP_URL);

	await context.addCookies(
		cookies.map((cookie) =>
			Object.assign(cookie, { domain: "other.example.test" }),
		),
	);
	// Make sure that the browser accepted the cookie
	expect(await context.cookies(OTHER_APP_URL)).toHaveLength(1);

	await page.goto(OTHER_APP_URL);
	await expectDexLogin(page);
});

const expireSessions = () => {
	compose(
		"exec",
		"forward-auth",
		"/nodejs/bin/node",
		"-e",
		`new (require("node:sqlite").DatabaseSync)("/var/lib/oidc/db/sessions.db")
			.exec("UPDATE session SET refresh_at = 0, expires_at = 0")`,
	);
};

test("extends the session as long as the provider allows it", async ({
	page,
}) => {
	await logIn(page);

	expireSessions();
	await page.goto(APP_URL);
	await expect(page).toHaveURL(APP_URL);
	await expectLoggedIn(page);

	// Again, as the provider rotated the refresh token
	expireSessions();
	await page.goto(APP_URL);
	await expect(page).toHaveURL(APP_URL);
	await expectLoggedIn(page);

	compose(
		"exec",
		"dex-db",
		"psql",
		"--username=postgres",
		"--command=DELETE FROM refresh_token",
	);
	expireSessions();
	await page.goto(APP_URL);
	await expectDexLogin(page);
});

test("keeps sessions when the container is replaced", async ({ page }) => {
	await logIn(page);

	compose("up", "--force-recreate", "--no-deps", "--wait", "forward-auth");

	await page.goto(APP_URL);
	await expectLoggedIn(page);
});
