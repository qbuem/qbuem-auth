# Changes

## 2.1.0 (not released)

Needs qbuem-stack 4.2, for what happens there when there is no memory.

- Fixed: `TlsTransport` could not check the certificate of an IPv6 address with a zone, such as `fe80::1%en0`. The tests log in over IPv6 too.
- **Security**: `session_auth()` lets nobody open a WebSocket with the session from another site. It begins with a GET, which was not looked at. `SameSite=Lax` keeps
  other domains away, but not another subdomain of yours.
- `Tokens::verify()` ended the program if there was no memory. Now it says that the token is not valid.
- If memory ran out while the first request of a thread to a provider was made, all later ones of that thread failed: it kept a client without TLS.

## 2.0.0

Needs qbuem-stack 4. Everything is new, in the namespace `qbuem::auth`.

### Why

What 1.x did wrong:

- `state` belonged to no browser: somebody could make another one's browser log in with a foreign account.
- JSON was searched for text, not read: `"email":` anywhere in an answer, also inside of a name, was taken for the address.
- Whether an address was verified was not looked at, and not said.
- An answer that was cut off was accepted, and one that never came held a thread for ever.
- `http://` addresses were contacted with TLS on port 80.
- Every login that was not finished stayed in memory for ten minutes, without a limit.
- Without `JWT_SECRET`, each start made up a new secret: all users were logged out, and two servers did not know each
  other's tokens.

### What you have to change

| 1.x | 2.0 |
|---|---|
| `#include "auth/jwt.hpp"`, `qbuem_routine::jwt` | `<qbuem/auth/tokens.hpp>`, `qbuem::auth` |
| `jwt::encode(claims)`, `encode_refresh()` | `tokens.issue(claims)`, `issue_refresh()` of a `Tokens::create(secret)` |
| `jwt::decode(token)`, with `TokenType::Refresh` | `tokens.check(token)`, `check_refresh()` |
| `Claims::sub`, a number | a text |
| the variable `JWT_SECRET` | the argument of `Tokens::create()`, at least 32 bytes |
| `jwt::extract_bearer()` | `qbuem::middleware::bearer_token()`, or `session_auth()` for all of it |
| `GoogleProvider::authorize_url(state)` and `exchange(code, state)` | `oauth::Login::create(oauth::google(), ...)`, then `mount()`, or `begin()` and `finish()` |
| `state_store` | nothing: `Login` does it |
| `https::get()`, `https::post()` | `FetchClient` of qbuem-stack with `tls_connector()` of `qbuem-auth::tls` |

- An access token lives for one hour in place of 24: see `TokenOptions::access_lifetime`.
- Tokens of 1.x stay good if you pass the SHA-256 of the old secret, its 32 bytes, as one of the `old_secrets`.
- `GOOGLE_CLIENT_ID` and the like, and `OAUTH_REDIRECT_BASE`, are read by `oauth::Client::from_env()`.

### New

- `session.hpp`: tokens in a cookie, and a middleware that refuses what other sites send.
- `id_tokens.hpp`: checks ID tokens of Google, Apple, Kakao and others.
- `oauth::oidc()` for any provider with OpenID Connect, and `oauth::Provider` for all others.
- `iss`, `aud`, `nbf`, leeway, and several secrets, to change them.
- PKCE, `return_to`, errors that say what went wrong, and `last_error()` for the log.
- Can be installed, and found with `find_package(qbuem-auth)`.
