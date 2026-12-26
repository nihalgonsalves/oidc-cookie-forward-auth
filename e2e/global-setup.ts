import { execFileSync } from "node:child_process";
import { mkdirSync } from "node:fs";
import path from "node:path";

import { compose } from "./compose.ts";

const createCertificate = () => {
	const directory = path.join(import.meta.dirname, ".certs");
	mkdirSync(directory, { recursive: true });
	execFileSync(
		"openssl",
		[
			["req", "-x509", "-nodes", "-days", "2"],
			["-newkey", "rsa:2048", "-keyout", "key.pem", "-out", "cert.pem"],
			["-subj", "/CN=oidc-cookie-forward-auth-e2e"],
			["-addext", "subjectAltName=DNS:*.example.test,DNS:*.idp.test"],
		].flat(),
		{ cwd: directory, stdio: "pipe" },
	);
};

const tearDown = () => {
	compose("down", "--volumes");
};

const globalSetup = () => {
	tearDown();
	createCertificate();
	try {
		compose("up", "--build", "--wait");
	} catch (error) {
		compose("logs");
		tearDown();
		throw error;
	}

	return tearDown;
};

// Required by Playwright
// oxlint-disable-next-line import/no-default-export
export default globalSetup;
