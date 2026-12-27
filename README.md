# qbuem-auth

Logins for web servers on [qbuem-stack](https://github.com/qbuem/qbuem-stack), in C++23: "Log in with Google" and
others, tokens for your own users, and ID tokens from apps. Nothing blocks the thread that calls it.

<!-- cpp-all:
struct Db { Task<std::string> user(const auth::UserInfo &); };
-->
```cpp
#include <qbuem/auth/oauth.hpp>
#include <qbuem/auth/session.hpp>
#include <qbuem/qbuem_stack.hpp>

using namespace qbuem;
using namespace qbuem::auth;

int main() {
  const std::string secret = std::getenv("AUTH_SECRET");       // openssl rand -hex 32
  auto tokens = std::make_shared<Tokens>(Tokens::create(secret, {.access_lifetime = std::chrono::hours(12)}).value());
  auto google = oauth::Login::create(oauth::google(), oauth::Client::from_env("google"), secret).value();

  App app;
  google.mount(app, "/auth/google", [tokens](Result<oauth::LoggedIn> who, const Request &, Response &res) -> Task<void> {
    if (!who) {
      std::cerr << who.error().message() << ' ' << last_error() << '\n';
      res.status(401).body("That did not work. Please try again.");
      co_return;
    }
    // Your database: look for provider and provider_id, not for the email address.
    const std::string id = who->user.provider + ':' + who->user.provider_id;
    begin_session(res, *tokens, {.sub = id, .name = who->user.name});
    res.status(303).header("Location", who->return_to.empty() ? "/account" : who->return_to);
  });

  app.use("/account", session_auth(tokens));                   // others get 401
  app.get("/account", [](const Request &req, Response &res) { res.body(req.attribute("X-Auth-Sub")); });
  app.post("/logout", [](const Request &, Response &res) { end_session(res); });
  return app.listen(8080) ? 0 : 1;
}
```

`/auth/google/login?return_to=/account` begins, and `/auth/google/callback` is the address to register at Google.

| Component | Header | What for |
|---|---|---|
| `qbuem-auth::tokens` | [`tokens.hpp`](include/qbuem/auth/tokens.hpp) | makes and checks JSON Web Tokens (HS256) |
| | [`session.hpp`](include/qbuem/auth/session.hpp) | the same in a cookie, for browsers |
| `qbuem-auth::login` | [`oauth.hpp`](include/qbuem/auth/oauth.hpp) | logins with other providers. Needs OpenSSL |
| | [`id_tokens.hpp`](include/qbuem/auth/id_tokens.hpp) | checks tokens that apps get from Google, Apple or Kakao. Needs OpenSSL |
| `qbuem-auth::tls` | [`tls.hpp`](tls/include/qbuem/auth/tls.hpp) | TLS for clients, such as `https` for the `FetchClient` of qbuem-stack. Needs OpenSSL |

`qbuem-auth::auth` is all of it. Each header begins with the documentation of what is in it.

## Providers

| | Has PKCE | Says whether the email address is verified |
|---|---|---|
| `google()`, `discord()` | yes | yes |
| `github()` | yes | yes, with a second request |
| `microsoft(tenant)`, `facebook()` | yes | no: `email_verified` is always false |
| `naver()` | no | no |
| `kakao()` | no | yes |
| `oidc(name, ...)` | yes | if the provider says so |

**They were tested against a provider of our own that sends what their documentation says, not against the real ones:**
that takes an account and an application at each. Log in once with each that you use before you rely on it.

## When to use it, and when not

**Good for** a server on qbuem-stack that has its own users and lets them come in with another account.

**Take something else if**

- you want to be a provider yourself, or need passwords, a second factor, passkeys or SAML: none of it is here. Keycloak,
  Authentik or Zitadel do that, and `oidc()` or an `Rs256JwtVerifier` of qbuem-stack goes with them;
- your tokens have to be checked by somebody who must not be able to make them: that takes a signature with two keys,
  such as RS256 or ES256, and tokens here are made with HS256 only;
- a logout has to work at once everywhere: then keep sessions in a database or in Redis, and only their number in the cookie;
- your server does not use qbuem-stack: [jwt-cpp](https://github.com/Thalhammer/jwt-cpp) and
  [libjwt](https://github.com/benmcollins/libjwt) stand alone, and know more algorithms.

## How fast

µs, the median; each is the mean of 100 calls. Linux arm64 in a virtual machine on an Apple M-series, GCC 14 `-O3`,
one thread, the same ten claims. The three run in the same program, twice; both runs were within 3 %.

| | qbuem-auth | libjwt 1.17 | jwt-cpp 0.7.3 | Allocations |
|---|---|---|---|---|
| make a token, HS256 | **0.82** | 5.2 | 6.8 | 2 / 77 / 94 |
| check a token, HS256 | **1.11** | 6.6 | 6.6 | 2 / 95 / 91 |
| check a token, RS256 (qbuem-stack) | 22.0 | | **20.0** | 1 / – / 75 |

RS256 is slower here: jwt-cpp uses OpenSSL, whose arithmetic is written in assembler. In front of it, a
`CachingTokenVerifier` helps if the same tokens come again.

A login takes as long as the provider needs for two or three requests. Connections to it are kept.
Not measured: x86-64, and logins with real providers. `bench/` has the program for the first two rows of this library.

## What to know about security

- **The secret.** At least 32 random bytes, or `create()` refuses. It is the same for all servers. To change it, pass the
  old one as `old_secrets` until its tokens have expired.
- **A token is good until it expires.** There is no list of them, so nothing can be withdrawn at once.
  Refresh tokens have an `id`, for a list of your own: see [`tokens.hpp`](include/qbuem/auth/tokens.hpp).
- **Accounts.** Whoever has an address at one provider need not be the one who has it at another. Never join two accounts by an
  address unless `email_verified` is true for both.
- **Other sites.** `session_auth()` refuses what they make a browser send, for all methods but GET, HEAD and OPTIONS. So a
  GET must not change anything.
- **Logins** belong to the browser that has begun (`state` in an encrypted cookie), last for ten minutes, use PKCE where the provider
  has it, and go back only to paths of the same server. Secrets go only over TLS, and never to where a redirect leads.
  A cookie that somebody copies within the ten minutes works a second time; the code of the provider does not.
- `last_error()` is for the log, not for users.

## In your project

```cmake
include(FetchContent)
FetchContent_Declare(qbuem_auth GIT_REPOSITORY https://github.com/qbuem/qbuem-auth.git GIT_TAG v2.0.0)
FetchContent_MakeAvailable(qbuem_auth)
target_link_libraries(app PRIVATE qbuem-auth::auth qbuem-stack::qbuem)
```

or, after `cmake --install`, `find_package(qbuem-auth 2 REQUIRED)`. It takes the qbuem-stack 4.2 or later that is there already, or fetches it.
Without OpenSSL there is `qbuem-auth::tokens`: `-DQBUEM_AUTH_LOGIN=OFF`. Linux and macOS; GCC 13 or later, Clang 18
or later, Apple Clang 17 or later.

## Tests

The tests go through whole logins: a browser with cookies, a server, and a provider that refuses, is slow, is gone, redirects or
sends nonsense. They run with epoll, io_uring and kqueue, with ASan and UBSan, and with TSan. What anybody can send,
tokens, cookies and the answers of providers, is fuzzed as well.

From 1.x: see [CHANGELOG.md](CHANGELOG.md).
