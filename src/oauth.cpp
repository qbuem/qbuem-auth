#include <qbuem/auth/oauth.hpp>
#include <qbuem/auth/tokens.hpp>

#include "detail/http.hpp"
#include "detail/readers.hpp"

#include <qbuem/crypto/hkdf.hpp>
#include <qbuem/crypto/sha256.hpp>
#include <qbuem/url.hpp>

#include <algorithm>
#include <array>
#include <cstdlib>

namespace qbuem::auth {

const std::error_category &auth_category() noexcept {
  static const struct : std::error_category {
    [[nodiscard]] const char *name() const noexcept override { return "qbuem.auth"; }
    [[nodiscard]] std::string message(int code) const override {
      switch (static_cast<AuthError>(code)) {
      case AuthError::Denied: return "auth: the login was refused";
      case AuthError::InvalidState: return "auth: the login does not belong to this browser, or took too long";
      case AuthError::Refused: return "auth: the provider does not take the code";
      case AuthError::BadResponse: return "auth: the provider has sent something unexpected";
      case AuthError::InvalidToken: return "auth: the token is not valid";
      }
      return "auth: unknown error";
    }
  } category;
  return category;
}

std::string_view last_error() noexcept { return detail::last_error_text(); }

namespace oauth {

using detail::fail;
using detail::Http;
using detail::Journey;

constexpr int kJourneySeconds = 600;
constexpr size_t kStateInName = 8; ///< Of the state in the name of the cookie: each tab has its own.

// ─── Providers ───────────────────────────────────────────────────────────────

Provider oidc(std::string name, std::string authorize_url, std::string token_url, std::string userinfo_url) {
  return {.name = std::move(name), .authorize_url = std::move(authorize_url), .token_url = std::move(token_url), .user_url = std::move(userinfo_url),
          .scope = "openid email profile", .read = detail::read_oidc};
}
Provider google() {
  return oidc("google", "https://accounts.google.com/o/oauth2/v2/auth", "https://oauth2.googleapis.com/token", "https://openidconnect.googleapis.com/v1/userinfo");
}
Provider github() {
  return {.name = "github", .authorize_url = "https://github.com/login/oauth/authorize", .token_url = "https://github.com/login/oauth/access_token",
          .user_url = "https://api.github.com/user", .emails_url = "https://api.github.com/user/emails", .scope = "read:user user:email",
          .headers = {{"Accept", "application/vnd.github+json"}, {"X-GitHub-Api-Version", "2022-11-28"}},
          .read = detail::read_github, .read_emails = detail::read_github_emails};
}
Provider discord() {
  return {.name = "discord", .authorize_url = "https://discord.com/oauth2/authorize", .token_url = "https://discord.com/api/oauth2/token",
          .user_url = "https://discord.com/api/users/@me", .scope = "identify email", .read = detail::read_discord};
}
Provider microsoft(std::string_view tenant) {
  const std::string base = "https://login.microsoftonline.com/" + url_encode(tenant) + "/oauth2/v2.0/";
  return {.name = "microsoft", .authorize_url = base + "authorize", .token_url = base + "token", .user_url = "https://graph.microsoft.com/v1.0/me",
          .scope = "openid email profile User.Read", .read = detail::read_microsoft};
}
Provider facebook() {
  return {.name = "facebook", .authorize_url = "https://www.facebook.com/v20.0/dialog/oauth", .token_url = "https://graph.facebook.com/v20.0/oauth/access_token",
          .user_url = "https://graph.facebook.com/v20.0/me?fields=id,name,email,picture.type(large)", .scope = "email,public_profile", .read = detail::read_facebook};
}
Provider naver() {
  return {.name = "naver", .authorize_url = "https://nid.naver.com/oauth2.0/authorize", .token_url = "https://nid.naver.com/oauth2.0/token",
          .user_url = "https://openapi.naver.com/v1/nid/me", .pkce = false, .read = detail::read_naver};
}
Provider kakao() {
  return {.name = "kakao", .authorize_url = "https://kauth.kakao.com/oauth/authorize", .token_url = "https://kauth.kakao.com/oauth/token",
          .user_url = "https://kapi.kakao.com/v2/user/me", .pkce = false, .read = detail::read_kakao};
}

Client Client::from_env(std::string_view provider) {
  const auto get = [](const std::string &name) {
    const char *v = std::getenv(name.c_str()); // NOLINT(concurrency-mt-unsafe)
    return std::string(v != nullptr ? v : "");
  };
  std::string prefix(provider);
  for (char &c : prefix)
    if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 32);
  std::string base = get("OAUTH_REDIRECT_BASE");
  if (base.empty()) base = "http://localhost:8080";
  while (base.ends_with('/')) base.pop_back();
  return {.client_id = get(prefix + "_CLIENT_ID"), .client_secret = get(prefix + "_CLIENT_SECRET"), .redirect_uri = base + "/auth/" + std::string(provider) + "/callback"};
}

// ─── A login ─────────────────────────────────────────────────────────────────

struct Login::State {
  Provider provider;
  Client client;
  crypto::AeadKey key{};
  std::shared_ptr<const Http> http;
  std::string about;  ///< What the cookie is for: that of one provider is worth nothing for another.
  std::string cookie; ///< The first part of its name.
  CookieOptions cookie_options;
  std::string authorize; ///< The URL, up to what is different each time.
};

namespace {

void put_field(std::string &to, std::string_view name, std::string_view value) {
  if (!to.empty() && to.back() != '?' && to.back() != '&') to += '&';
  ((to += name) += '=') += url_encode(value);
}

/// What the provider says is wrong, without line breaks, for a log.
std::string complaint(int status, std::string_view body) {
  std::string s = "status " + std::to_string(status);
  for (const char *name : {"error", "error_description", "message"})
    if (const std::string t = detail::text_of(body, name); !t.empty()) s += ", " + t.substr(0, 300);
  for (char &c : s)
    if (static_cast<unsigned char>(c) < ' ') c = ' ';
  return s;
}

} // namespace

Result<Login> Login::create(Provider provider, Client client, std::string_view secret, const LoginOptions &options) {
  const auto wrong = [](const char *why) { return fail(std::make_error_code(std::errc::invalid_argument), why); };
  if (secret.size() < Tokens::kLeastSecret) return wrong("the secret has less than 32 bytes");
  if (client.client_id.empty()) return wrong("there is no client_id");
  if (provider.name.empty() || !std::ranges::all_of(provider.name, [](char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'; }))
    return wrong("the provider has no name, or not only letters, digits and _");
  for (const std::string *url : {&provider.authorize_url, &provider.token_url, &provider.user_url, &client.redirect_uri})
    if (!detail::is_safe_url(*url)) return wrong("an address is missing, or is not https");
  if (!provider.emails_url.empty() && (provider.read_emails == nullptr || !detail::is_safe_url(provider.emails_url))) return wrong("emails_url is not complete, or is not https");
  if (provider.read == nullptr) provider.read = detail::read_oidc;

  auto s = std::make_shared<State>();
  auto http = Http::create(options);
  if (!http) return std::unexpected(http.error());
  s->http = std::move(*http);
  if (auto r = crypto::hkdf_sha256(crypto::detail::bytes(secret), {}, crypto::detail::bytes("qbuem-auth login cookie"), s->key); !r) return std::unexpected(r.error());
  s->about = provider.name + '\n' + client.client_id + '\n' + client.redirect_uri;
  const bool is_secure = ParsedUrl::parse(client.redirect_uri)->scheme == "https";
  // With __Host- a browser takes it only from this host and over TLS, not from a neighbour under the same domain.
  s->cookie = std::string(is_secure ? "__Host-" : "") + "login_" + provider.name + '_';
  s->cookie_options = {.path = "/", .same_site = "Lax", .max_age = kJourneySeconds, .http_only = true, .secure = is_secure};
  std::string url = provider.authorize_url;
  url += url.contains('?') ? '&' : '?';
  put_field(url, "response_type", "code");
  put_field(url, "client_id", client.client_id);
  put_field(url, "redirect_uri", client.redirect_uri);
  if (!provider.scope.empty()) put_field(url, "scope", provider.scope);
  for (const auto &[name, value] : provider.authorize_fields) put_field(url, name, value);
  s->authorize = std::move(url);
  s->provider = std::move(provider);
  s->client = std::move(client);
  return Login(std::move(s));
}

const Provider &Login::provider() const noexcept { return state_->provider; }
std::string Login::url_decoded(std::string_view s) { return url_decode(s); }

void Login::begin(Response &res, std::string_view return_to) const {
  const State &s = *state_;
  Journey j{.state = detail::random_text<18>(), .verifier = s.provider.pkce ? detail::random_text<32>() : std::string{}, .until = detail::now_in_seconds() + kJourneySeconds};
  if (detail::is_local_path(return_to)) j.return_to = return_to;
  const auto cookie = j.seal(s.key, s.about);
  if (!cookie || j.state.empty() || (s.provider.pkce && j.verifier.empty())) { // no random numbers
    res.status(503);
    return;
  }
  std::string url = s.authorize;
  put_field(url, "state", j.state);
  if (s.provider.pkce) {
    put_field(url, "code_challenge", crypto::base64url_encode(std::span<const uint8_t>(crypto::sha256(std::string_view(j.verifier))), false));
    put_field(url, "code_challenge_method", "S256");
  }
  res.set_cookie(s.cookie + j.state.substr(0, kStateInName), *cookie, s.cookie_options);
  res.status(303).header("Location", url).header("Cache-Control", "no-store");
}

Task<Result<LoggedIn>> Login::finish(const Request &req, Response &res) const {
  const std::shared_ptr<const State> s = state_;
  detail::last_error_text().clear();
  res.header("Cache-Control", "no-store");
  // First of all: is it the browser that has begun? Nothing else in the request counts before.
  const std::string state = url_decode(req.query("state"));
  if (state.size() <= kStateInName || !detail::is_token(state) || state.find_first_of("=;,\"") != std::string::npos) co_return std::unexpected(AuthError::InvalidState);
  const std::string name = s->cookie + state.substr(0, kStateInName);
  const auto j = Journey::open(s->key, req.cookie(name), s->about, detail::now_in_seconds());
  if (!j || j->state.size() != state.size() || !crypto::detail::same_bytes(j->state.data(), state.data(), state.size())) co_return std::unexpected(AuthError::InvalidState);
  CookieOptions gone = s->cookie_options;
  gone.max_age = 0;
  res.set_cookie(name, "", gone);
  if (const auto error = req.query("error"); !error.empty()) co_return fail(AuthError::Denied, url_decode(error).substr(0, 300));
  const std::string code = url_decode(req.query("code"));
  if (code.empty()) co_return std::unexpected(AuthError::BadResponse);

  LoggedIn who;
  who.return_to = j->return_to;
  who.user.provider = s->provider.name;
  std::string form;
  put_field(form, "grant_type", "authorization_code");
  put_field(form, "client_id", s->client.client_id);
  if (!s->client.client_secret.empty()) put_field(form, "client_secret", s->client.client_secret);
  put_field(form, "redirect_uri", s->client.redirect_uri);
  put_field(form, "code", code);
  put_field(form, "state", state); // Naver wants it
  if (s->provider.pkce) put_field(form, "code_verifier", j->verifier);
  auto ask = Http::request(s->http, s->provider.token_url);
  ask.post().header("Content-Type", "application/x-www-form-urlencoded").body(std::move(form));
  const auto given = co_await ask.send();
  if (!given) co_return fail(given.error(), s->provider.token_url + ": " + given.error().message());
  // Some say 200 to a wrong code.
  if (!detail::read_tokens(given->body(), who.tokens) || !given->ok())
    co_return fail(given->status() >= 500 ? AuthError::BadResponse : AuthError::Refused, complaint(given->status(), given->body()));

  const std::string bearer = "Bearer " + who.tokens.access_token;
  const auto get = [&](const std::string &url) {
    auto r = Http::request(s->http, url);
    for (const auto &[field, value] : s->provider.headers) r.header(field, value);
    r.header("Authorization", bearer);
    return r;
  };
  const auto user_request = get(s->provider.user_url);
  const auto user = co_await user_request.send();
  if (!user) co_return fail(user.error(), s->provider.user_url + ": " + user.error().message());
  if (!user->ok() || !s->provider.read(user->body(), who.user)) co_return fail(AuthError::BadResponse, complaint(user->status(), user->body()));
  if (!s->provider.emails_url.empty()) {
    const auto emails_request = get(s->provider.emails_url);
    const auto emails = co_await emails_request.send();
    // The login is good without: the user may not have allowed it.
    if (emails && emails->ok()) (void)s->provider.read_emails(emails->body(), who.user);
  }
  co_return who;
}

} // namespace oauth
} // namespace qbuem::auth
