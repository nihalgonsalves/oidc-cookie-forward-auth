# Example

1. Set a base domain in `.env`

1. Set up required ACME settings under the `certificatesresolvers.letsencrypt`
   CLI options in the `traefik` container

1. Add the environment variables required for the ACME provider in
   `.env.traefik`

1. Set `ENCRYPTION_KEY` in `.env.pocket-id` to the output of
   `openssl rand -base64 32`

1. Start Pocket ID

   ```sh
   docker compose up -d traefik pocket-id
   ```

   Then open Pocket ID, e.g. <https://auth.example.com>, set up a user account,
   and create a new client.

   Enter those values in `.env.oidc-cookie-forward-auth`

1. Start the rest of the containers

   ```sh
   docker compose up --wait -d
   ```

   and then visit the protected service, e.g. <https://whoami.example.com>
