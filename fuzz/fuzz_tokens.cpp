// Tokens from anybody, and payloads that are signed but strange.
#include <qbuem/auth/tokens.hpp>

#include <cstdlib>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  using namespace qbuem;
  using namespace qbuem::auth;
  static const std::string secret(32, 's');
  static const Tokens tokens = Tokens::create(secret, {.issuer = "i", .audience = "a"}).value();
  const std::string_view text(reinterpret_cast<const char *>(data), size);
  if (tokens.check(text)) std::abort(); // nobody can guess one
  const std::string made = crypto::encode_jwt_hs256(text, std::string_view(secret));
  if (const auto c = tokens.check(made); c && tokens.check_refresh(made)) std::abort();
  // Whatever is put in: it is a token, and it says the same as before if it is text at all.
  const auto c = tokens.check(tokens.issue({.sub = std::string(text), .name = std::string(text)}));
  if (!c || c->sub != c->name || !qbuem::detail::valid_utf8(c->sub) || (qbuem::detail::valid_utf8(text) && c->sub != text)) std::abort();
  return 0;
}
