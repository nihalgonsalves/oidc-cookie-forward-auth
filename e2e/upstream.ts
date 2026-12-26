import { randomBytes } from "node:crypto";
import { createServer } from "node:http";

// A minimal app with its own login, behaving like common web frameworks:
// the login responds with a redirect, clears a cookie, and uses an encoded
// session cookie value that must be sent back as is

const sessions = new Set<string>();

createServer((req, res) => {
	const route = `${req.method} ${req.url}`;
	const cookies = (req.headers.cookie ?? "").split("; ").filter(Boolean);
	const session = cookies.find((cookie) => sessions.has(cookie));

	if (route === "POST /login") {
		const newSession = `sid=${encodeURIComponent(`s:${randomBytes(16).toString("hex")}+/=`)}`;
		sessions.add(newSession);
		res
			.writeHead(302, {
				location: "/",
				"set-cookie": [
					`${newSession}; Path=/; HttpOnly`,
					"login_csrf=; Path=/; Max-Age=0",
				],
			})
			.end();
		return;
	}

	if (!session) {
		res.writeHead(401).end("Not logged in to upstream");
		return;
	}

	if (route === "GET /logout") {
		sessions.delete(session);
		res.end("Logged out of upstream");
		return;
	}

	res.end(`Logged in to upstream, received cookies: ${cookies.length}`);
}).listen(3000);
