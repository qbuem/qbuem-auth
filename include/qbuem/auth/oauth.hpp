#pragma once

/**
 * @file qbuem/auth/oauth.hpp
 * @brief "Log in with Google" and others: OAuth 2 and OpenID Connect for a web server.
 *
 * @code
 * auto google = oauth::Login::create(oauth::google(), {
 *     .client_id = "...", .client_secret = "...",
 *     .redirect_uri = "https://shop.example.com/auth/google/callback"}, secret);
 * if (!google) return google.error();
 *
 * // GET /auth/google/login sends the browser to Google, GET /auth/google/callback is where it comes back.
 * google->mount(app, "/auth/google", [&](Result<oauth::LoggedIn> who, const Request &, Response &res) -> Task<void> {
 *   if (!who) {
 *     res.status(401).body("That did not work.");
 *     co_return;
 *   }
 *   const std::string id = co_await find_or_create(who->user);   // by provider and provider_id
 *   begin_session(res, *tokens, {.sub = id});                    // session.hpp
 *   res.status(303).header("Location", who->return_to.empty() ? "/" : who->return_to);
 * });
 * @endcode
 *
 * ## Who somebody is
 * **`provider` and `provider_id` together, never the email address.** Whoever has an address at one
 * provider need not be the one who has it at another. Join two accounts by it only if
 * `email_verified` is true for both.
 *
 * ## What it takes care of
 * - Nobody can make another one's browser log in with a foreign account: `state` belongs to a cookie of
 *   the browser that has begun. It is encrypted, holds for ten minutes, and nothing is kept
 *   in the server. So it does not matter which of several servers the browser comes back to, if
 *   they have the same `secret`.
 * - PKCE (RFC 7636), so that a stolen code is worth nothing. Not with Naver and Kakao.
 * - `return_to` leads only to paths of the same server.
 * - The secrets go only over TLS, and never to where a redirect leads. Without TLS only to this machine, for tests.
 * - Answers are read as JSON, not searched for text. What does not fit is an error.
 *
 * A `Login` is a handle: copies are the same, and any thread may use it.
 */

#include <qbuem/common.hpp>
#include <qbuem/core/task.hpp>
#include <qbuem/http/request.hpp>
#include <qbuem/http/response.hpp>

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace qbuem::auth {

enum class AuthError : int {
  Denied = 1,      ///< The user, or the provider, has said no.
  InvalidState,    ///< Not the browser that has begun, or it has taken longer than ten minutes.
  Refused,         ///< The provider does not take the code or the secret. `last_error()` tells more.
  BadResponse,     ///< The provider has sent something else than expected.
  InvalidToken,    ///< Of an ID token: not from the provider, not for this application, or expired.
};
[[nodiscard]] const std::error_category &auth_category() noexcept;
[[nodiscard]] inline std::error_code make_error_code(AuthError e) noexcept { return {static_cast<int>(e), auth_category()}; }

/** @brief What the provider has said about the last error of this thread, for a log. Not for users. */
[[nodiscard]] std::string_view last_error() noexcept;

/** @brief Who has logged in. */
struct UserInfo {
  std::string provider;    ///< "google", ...
  std::string provider_id; ///< Who it is there. Never empty.
  std::string email;       ///< Empty if there is none, or it was not allowed.
  bool email_verified = false; ///< The provider says that it belongs to them. Not all say so.
  std::string name;
  std::string avatar_url;
};

} // namespace qbuem::auth

template <>
struct std::is_error_code_enum<qbuem::auth::AuthError> : std::true_type {};

namespace qbuem::auth::oauth {

/** @brief What is different from one provider to the next. Make your own for those that are not here. */
struct Provider {
  using Fields = std::vector<std::pair<std::string, std::string>>;

  std::string name;          ///< Letters, digits and _.
  std::string authorize_url; ///< Where the browser goes.
  std::string token_url;
  std::string user_url;
  std::string emails_url = {}; ///< GitHub has them elsewhere.
  std::string scope = {};
  Fields authorize_fields = {}; ///< More of them for `authorize_url`, such as {"prompt", "consent"}.
  Fields headers = {};          ///< For `user_url`.
  bool pkce = true;
  /// What `user_url` has sent. False if there is no `provider_id` in it. By default as OpenID Connect has it.
  bool (*read)(std::string_view json, UserInfo &to) = nullptr;
  /// What `emails_url` has sent.
  bool (*read_emails)(std::string_view json, UserInfo &to) = nullptr;
};

[[nodiscard]] Provider google();
[[nodiscard]] Provider github();
[[nodiscard]] Provider discord();
/** @param tenant "common", "organizations", "consumers", or the id of one. `email_verified` is always false: anyone
 *         can write any address into a tenant of their own. */
[[nodiscard]] Provider microsoft(std::string_view tenant = "common");
[[nodiscard]] Provider facebook();
[[nodiscard]] Provider naver();
[[nodiscard]] Provider kakao();
/** @brief Any other with OpenID Connect. The addresses are in its `/.well-known/openid-configuration`. */
[[nodiscard]] Provider oidc(std::string name, std::string authorize_url, std::string token_url, std::string userinfo_url);

/** @brief What the provider has given you for your application. */
struct Client {
  std::string client_id;
  std::string client_secret = {}; ///< Kakao: may be empty.
  std::string redirect_uri;  ///< As registered there. `https://`, or `http://` and this machine.

  /**
   * @brief Out of the environment, for "google": `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and `OAUTH_REDIRECT_BASE`
   *        with `/auth/google/callback` after it. Without that: `http://localhost:8080`.
   */
  [[nodiscard]] static Client from_env(std::string_view provider);
};

struct LoginOptions {
  std::chrono::milliseconds timeout = std::chrono::seconds(10); ///< For each request to the provider.
  std::string ca_file = {};                                     ///< In place of the CAs of the system.
};

/** @brief What the provider has given for its own services. */
struct ProviderTokens {
  std::string access_token;
  std::string refresh_token; ///< Often empty.
  std::string id_token;      ///< Often empty.
  std::string scope;
  int64_t expires_in = 0; ///< Seconds; 0: not said.
};

struct LoggedIn {
  UserInfo user;
  ProviderTokens tokens;
  std::string return_to; ///< What `begin()` was given, or empty.
};

class Login {
public:
  /**
   * @param secret At least 32 random bytes, the same in all servers. It may be that of the `Tokens`.
   * @returns `errc::invalid_argument` if something is missing or an address is not safe, or an error of TLS.
   */
  [[nodiscard]] static Result<Login> create(Provider provider, Client client, std::string_view secret, const LoginOptions &options = {});

  /**
   * @brief Send the browser to the provider.
   * @param return_to A path of this server, which `LoggedIn` has again. Anything else is left out.
   */
  void begin(Response &res, std::string_view return_to = {}) const;

  /** @brief The browser has come back: find out who it is. The request to `redirect_uri` is needed until then. */
  [[nodiscard]] Task<Result<LoggedIn>> finish(const Request &req, Response &res) const;

  /**
   * @brief `path` + "/login", which takes `?return_to=/a/path`, and `path` + "/callback".
   * @param then `(Result<LoggedIn>, const Request &, Response &) -> Task<void>`
   */
  template <typename App, typename Then>
  void mount(App &app, const std::string &path, Then then) const {
    app.get(path + "/login", [login = *this](const Request &req, Response &res) { login.begin(res, url_decoded(req.query("return_to"))); });
    app.get(path + "/callback", [login = *this, then = std::make_shared<Then>(std::move(then))](const Request &req, Response &res) -> Task<void> {
      return come_back(login, then, req, res);
    });
  }

  [[nodiscard]] const Provider &provider() const noexcept;

private:
  struct State;
  explicit Login(std::shared_ptr<const State> s) : state_(std::move(s)) {}
  template <typename Then>
  static Task<void> come_back(Login login, std::shared_ptr<Then> then, const Request &req, Response &res) {
    auto who = co_await login.finish(req, res);
    co_await (*then)(std::move(who), req, res);
  }
  static std::string url_decoded(std::string_view s);

  std::shared_ptr<const State> state_;
};

} // namespace qbuem::auth::oauth
