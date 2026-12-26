# OIDC Cookie Forward-Auth

This is a simple forward-auth middleware for Traefik that handles cookie-based
auth on behalf of a user authenticated via OpenID Connect.

Apps such as [tinyauth](https://github.com/steveiliop56/tinyauth) or
[oauth2-proxy](https://github.com/oauth2-proxy/oauth2-proxy) can protect
unauthenticated apps or apps that support auth via a plain header, but do not
provide support for stateful authentication.

This forward-auth middleware keeps track of cookies as part of the forward-auth
session, and provides them to the reverse-proxy forward-auth handler, to be used
in the origin request.

The forward-auth endpoint / server is never exposed. Everything is handled via
the forward-auth middleware.

## Setup

### Prerequisites

- A reverse proxy with forward-auth support (only [Traefik][traefik] is
  currently supported and tested). See [Limitations](#limitations).
- An OIDC provider, such as [Pocket ID][pocket-id]. Any provider conforming to
  the OIDC specification should work.

[traefik]: https://doc.traefik.io/traefik/getting-started/install-traefik/
[pocket-id]: https://github.com/pocket-id/pocket-id

### Configuration reference

#### Environment variables

| Name                   | Description                                                                     |
| ---------------------- | ------------------------------------------------------------------------------- |
| CLIENT_ID              | OAuth2 Client ID                                                                |
| CLIENT_SECRET          | OAuth2 Client Secret                                                            |
| OIDC_ISSUER_CONFIG_URL | Fully qualified OIDC issuer URL, e.g. `https://auth.example.com/`               |
| SQLITE_PATH            | Database file, must be in `/var/lib/oidc/db/`, defaults to in-memory if not set |
| DOMAIN_BASE            | Base domain, used to shorten the config filenames                               |
| OIDC_SCOPES            | Defaults to `openid`, see [Session lifetime](#session-lifetime)                 |
| UNSAFE_COOKIE_INSECURE | Can be set to `true` or `1` to enable using insecure session cookies            |

#### Configuration files

You must create a new config file in `/var/lib/oidc/config/` for each host you
want to support.

For example, if you have `https://whoami.example.com`, set your `DOMAIN_BASE` to
`.example.com`, and create a config file in at `/var/lib/oidc/config/whoami.ts`.

### Step-by-step

> [!TIP]
> There's a complete example in the [./docs/example/ directory](./docs/example/)

1. Make sure you have
   [Traefik set up with SSL](https://doc.traefik.io/traefik/https/overview/)
   correctly

1. Create a new OIDC client in your provider. The redirect URL is
   `https://whoami.example.com/oauth2/callback` – the same host as your regular
   service. The forward-auth proxy itself is not exposed.

   If you need to protect multiple hosts, you can set a wildcard redirect URL,
   list all the hosts, or create a client per host (as well as a forward-auth
   container and middleware per host).

1. Add the forward-auth container. Don't set `traefik.enable` on it, as Traefik
   would then create a public router for it:

   ```yaml
   services:
     # ...
     oidc-cookie-forward-auth:
       image: ghcr.io/nihalgonsalves/oidc-cookie-forward-auth:latest
       # depends_on:
       #   pocket-id:
       #     condition: service_healthy
       read_only: true
       cap_drop: [all]
       security_opt: [no-new-privileges:true]
       restart: unless-stopped
       env_file:
         # this file should contain:
         # CLIENT_ID=...
         # CLIENT_SECRET=...
         - .env.oidc-cookie-forward-auth
       environment:
         # you can omit this and the DB volume if you'd like sessions not to
         # be persisted across container restarts
         SQLITE_PATH: /var/lib/oidc/db/sessions.db
         OIDC_ISSUER_CONFIG_URL: "https://auth.example.com/.well-known/openid-configuration"
         DOMAIN_BASE: ".example.com"
       volumes:
         - oidc-db:/var/lib/oidc/db
         # or other local path to store the config
         - ./config/:/var/lib/oidc/config
       expose:
         - 3000

   volumes:
     oidc-db:
   ```

1. Define the middleware and add it to the protected service. If you protect
   multiple services, define it on only one of them, and reference it from the
   others. They depend on that container running, so pick one that stays up, or
   define the middleware with Traefik's
   [file provider](https://doc.traefik.io/traefik/providers/file/) and reference
   it as `oidc-cookie-forward-auth@file`:

   ```yaml
   services:
     # ...
     whoami:
       depends_on:
         oidc-cookie-forward-auth:
           condition: service_healthy
       image: traefik/whoami:latest
       restart: unless-stopped
       labels:
         traefik.enable: true
         traefik.http.routers.whoami.rule: Host(`whoami.$DOMAIN`)
         traefik.http.routers.whoami.entrypoints: websecure
         # define the middleware (only once)
         traefik.http.middlewares.oidc-cookie-forward-auth.forwardauth.address: http://oidc-cookie-forward-auth:3000/oauth2/traefik
         traefik.http.middlewares.oidc-cookie-forward-auth.forwardauth.authResponseHeaders: cookie
         # use the middleware (on every protected service)
         traefik.http.routers.whoami.middlewares: oidc-cookie-forward-auth
   ```

1. Create a config file:

   ```ts
   // ./config/whoami.ts
   export const config = {
   	// this is any function that returns a fetch Response containing
   	// the Set-Cookie headers. if the login endpoint responds with a redirect,
   	// set `redirect: "manual"` so that cookies set on it aren't lost.
   	getUpstreamCookies: () =>
   		fetch(new URL("http://whoami:80/auth/signin"), {
   			method: "POST",
   			body: new URLSearchParams({
   				// you can also add env variables to the cookie auth file
   				// and reference them using process.env.NAME
   				username: "admin",
   				password: "password",
   			}),
   		}),
   	// this is a validation request to make sure the session is still valid.
   	// use any URL that is only accessible when logged in.
   	// this enables the user to use logout functionality inside the origin
   	// app and seamlessly invalidate the OIDC session too.
   	validateUpstreamSession: async (headers: HeadersInit) => {
   		try {
   			const response = await fetch(new URL("http://whoami:80/me"), {
   				headers,
   				redirect: "manual",
   			});

   			return response.ok;
   		} catch {
   			return false;
   		}
   	},
   };
   ```

1. That's it. Start the container, and visit your service, for example
   <https://whoami.example.com/>. You should be redirected to the OIDC provider.

   Once logged in there, `getUpstreamCookies` will be called to log in to the
   origin service, creating a session in the forward-auth service.

   Every subsequent request will be re-validated using
   `validateUpstreamSession`, and then the valid cookies will be sent to the
   reverse proxy to be provided to the origin request.

## Session lifetime

The OIDC provider decides how long a session lasts, via refresh tokens. By
default, only the `openid` scope is requested:

- [Pocket ID][pocket-id] issues refresh tokens with it, but only until the
  Pocket ID session ends. The session here then ends too.
- Many other providers only issue refresh tokens if you set
  `OIDC_SCOPES="openid offline_access"`. You may have to allow this scope for
  the client in the provider first.

With `offline_access`, sessions also continue after the user signs out of the
provider, as long as they still have access.

## Limitations

- This has only been tested with Traefik, but Caddy and nginx also support
  forward-auth and should work.
- While an upstream session is unique to a browser session, this doesn't support
  any sub-configuration based on the user (or for e.g. groups). Access is
  allowed as long as the OIDC provider authorises the user to access this
  client.
