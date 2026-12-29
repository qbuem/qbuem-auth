#pragma once

/**
 * @file qbuem/auth/session.hpp
 * @brief Keeps users of a web site logged in: a token in a cookie that scripts cannot read.
 *
 * @code
 * auto tokens = std::make_shared<Tokens>(Tokens::create(secret, {.access_lifetime = 12h}).value());
 *
 * begin_session(res, *tokens, {.sub = "42"});               // after the login
 * app.use("/account", session_auth(tokens));                // X-Auth-Sub is "42" there
 * end_session(res);                                         // logout
 * @endcode
 *
 * A session ends when the token expires; there is no list of them in the server. After a logout the browser has
 * forgotten the token, but somebody who has copied it can go on until then. So choose `access_lifetime` with care.
 */

#include <qbuem/auth/tokens.hpp>
#include <qbuem/http/request.hpp>
#include <qbuem/http/response.hpp>
#include <qbuem/http/router.hpp>
#include <qbuem/middleware/token_auth.hpp>

#include <memory>
#include <string>
#include <string_view>
#include <utility>

namespace qbuem::auth {

struct SessionOptions {
  std::string name = "session"; ///< Of the cookie; with `secure`, `__Host-` stands before it.
  bool secure = true;           ///< Only over TLS. Browsers take it for `localhost` too.
};

namespace detail {

inline std::string session_cookie(const SessionOptions &o) { return (o.secure ? "__Host-" : "") + o.name; }
inline CookieOptions session_attributes(const SessionOptions &o, int64_t max_age) {
  CookieOptions c;
  c.same_site = "Lax";
  c.max_age = static_cast<int>(std::min<int64_t>(max_age, INT32_MAX));
  c.http_only = true;
  c.secure = o.secure;
  return c;
}

/// Whether another site has made the browser send this. It would send the cookie as well.
inline bool is_from_elsewhere(const Request &req) {
  // A WebSocket begins with a GET. What comes through it afterwards may change anything, and its page can read the answers.
  const bool only_reads = req.method() == Method::Get || req.method() == Method::Head || req.method() == Method::Options;
  if (only_reads && !header_has_token(req.header("Upgrade"), "websocket")) return false;
  if (const auto site = req.header("Sec-Fetch-Site"); !site.empty()) return site != "same-origin" && site != "none";
  // Browsers from before 2023. All of them send Origin with what is not a GET.
  const auto origin = req.header("Origin");
  if (origin.empty()) return false; // not a browser
  const size_t at = origin.find("://");
  return at == std::string_view::npos || !ascii_iequals(origin.substr(at + 3), req.header("Host"));
}

} // namespace detail

/** @brief Log the browser in: `c.sub` is who it is. */
inline void begin_session(Response &res, const Tokens &tokens, const Claims &c, const SessionOptions &options = {}) {
  res.set_cookie(detail::session_cookie(options), tokens.issue(c), detail::session_attributes(options, tokens.access_lifetime().count()));
}
/** @brief Make the browser forget it. */
inline void end_session(Response &res, const SessionOptions &options = {}) {
  res.set_cookie(detail::session_cookie(options), "", detail::session_attributes(options, 0));
}

/**
 * @brief Middleware that lets requests through that have a session, or an `Authorization: Bearer` with an access token.
 *
 * Others get 401. The claims are attributes of the request, as with `middleware::bearer_auth()`.
 *
 * What changes something (all but GET, HEAD and OPTIONS), and what opens a WebSocket, gets 403 if it has a session, but
 * comes from another site (CSRF). So do not change anything with a GET. Between subdomains as well: `a.example.com` cannot
 * send to `b.example.com` with the session. Behind a proxy, `Host` has to be the one that the browser has sent.
 */
[[nodiscard]] inline Middleware session_auth(std::shared_ptr<Tokens> tokens, const SessionOptions &options = {}) {
  return [tokens = std::move(tokens), cookie = detail::session_cookie(options)](const Request &req, Response &res) -> bool {
    std::string_view token = middleware::bearer_token(req.header("Authorization"));
    if (token.empty()) {
      token = req.cookie(cookie);
      if (!token.empty() && detail::is_from_elsewhere(req)) {
        res.status(403).body("Forbidden");
        return false;
      }
    }
    const auto claims = token.empty() ? std::nullopt : tokens->verify(token);
    if (!claims) {
      res.status(401).header("WWW-Authenticate", "Bearer").body("Unauthorized");
      return false;
    }
    req.set_attribute("X-Auth-Sub", claims->subject);
    if (!claims->issuer.empty()) req.set_attribute("X-Auth-Iss", claims->issuer);
    if (!claims->audience.empty()) req.set_attribute("X-Auth-Aud", claims->audience);
    for (const auto &[name, value] : claims->custom) req.set_attribute("X-Auth-" + name, value);
    return true;
  };
}

} // namespace qbuem::auth
