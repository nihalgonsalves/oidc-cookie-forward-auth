import { defineConfig } from "@playwright/test";

export default defineConfig({
	testDir: "e2e",
	testMatch: "*.e2e.ts",
	globalSetup: "./e2e/global-setup.ts",
	// The tests share one stack, and one of them restarts it
	workers: 1,
	forbidOnly: Boolean(process.env["CI"]),
	reporter: "list",
	use: {
		ignoreHTTPSErrors: true,
		trace: "retain-on-failure",
		launchOptions: {
			args: ["--host-resolver-rules=MAP *.test 127.0.0.1"],
		},
	},
});
