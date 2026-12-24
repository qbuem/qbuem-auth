#include <qbuem/auth/tokens.hpp>

#include <gtest/gtest.h>

#include <set>
#include <thread>

namespace {

using namespace qbuem;
using namespace qbuem::auth;
using namespace std::chrono_literals;

const std::string kSecret = "0123456789abcdef0123456789abcdef";
const Claims kAda{.sub = "42", .provider = "google", .email = "ada@example.com", .name = "Ada \"Countess\"\n\\ 에이다", .id = {}};

Tokens make(TokenOptions o = {}, std::string_view secret = kSecret) { return Tokens::create(secret, std::move(o)).value(); }
std::string sign(const std::string &json) { return crypto::encode_jwt_hs256(json, std::string_view(kSecret)); }
std::string at(int64_t seconds) { return std::to_string(qbuem::auth::detail::now_in_seconds() + seconds); }
Claims named(std::string name) {
  Claims c;
  c.sub = "1";
  c.name = std::move(name);
  return c;
}

TEST(Tokens, SaysWhatWasPutIn) {
  const Tokens t = make();
  const auto c = t.check(t.issue(kAda));
  ASSERT_TRUE(c);
  EXPECT_EQ(c->sub, kAda.sub);
  EXPECT_EQ(c->provider, kAda.provider);
  EXPECT_EQ(c->email, kAda.email);
  EXPECT_EQ(c->name, kAda.name);
  EXPECT_EQ(c->id.size(), 16U);
  EXPECT_EQ(c->exp - c->iat, 3600);
  Claims mine = kAda;
  mine.id = "mine";
  EXPECT_EQ(t.check(t.issue(mine))->id, "mine");
}

TEST(Tokens, EveryByteComesBackOrIsReplaced) {
  const Tokens t = make();
  for (int i = 0; i < 256; ++i) {
    const std::string name = std::string("a") + static_cast<char>(i) + "b";
    const auto c = t.check(t.issue(named(name)));
    ASSERT_TRUE(c) << i;
    EXPECT_EQ(c->name, i < 128 ? name : "a\xEF\xBF\xBD" "b") << i;
  }
  EXPECT_EQ(t.check(t.issue(named("\xED\x95\x9C\xF0\x9F\x98\x80\xF0\x9F")))->name, "\xED\x95\x9C\xF0\x9F\x98\x80\xEF\xBF\xBD\xEF\xBF\xBD");
}

TEST(Tokens, EachHasItsOwnId) {
  const Tokens t = make();
  std::set<std::string> ids;
  for (int i = 0; i < 1000; ++i) ids.insert(t.check(t.issue(kAda))->id);
  EXPECT_EQ(ids.size(), 1000U);
}

TEST(Tokens, OneKindIsNotTheOther) {
  const Tokens t = make();
  EXPECT_FALSE(t.check(t.issue_refresh(kAda)));
  EXPECT_FALSE(t.check_refresh(t.issue(kAda)));
  const auto c = t.check_refresh(t.issue_refresh(kAda));
  ASSERT_TRUE(c);
  EXPECT_EQ(c->exp - c->iat, 30 * 86400);
  Tokens verifier = make();
  EXPECT_FALSE(verifier.verify(t.issue_refresh(kAda)));
}

TEST(Tokens, NoBitMayBeAnother) {
  const Tokens t = make();
  const std::string good = t.issue(kAda);
  for (size_t i = 0; i < good.size(); ++i)
    for (int bit = 0; bit < 8; ++bit) {
      std::string bad = good;
      bad[i] = static_cast<char>(bad[i] ^ (1 << bit));
      EXPECT_FALSE(t.check(bad)) << i << ' ' << bit;
    }
  for (size_t n = 0; n < good.size(); ++n) EXPECT_FALSE(t.check(good.substr(0, n)));
  EXPECT_FALSE(t.check(good + "="));
  EXPECT_FALSE(t.check(good + ".x"));
}

TEST(Tokens, NotSignedWithSomethingElse) {
  const Tokens t = make();
  const std::string good = t.issue(kAda);
  const auto p = crypto::split_jwt(good).value();
  const auto with_header = [&](std::string_view header) {
    const std::string input = crypto::base64url_encode(header, false) + "." + std::string(p.payload);
    const auto mac = crypto::hmac_sha256(std::string_view(kSecret), std::string_view(input));
    return input + "." + crypto::base64url_encode(std::span<const uint8_t>(mac), false);
  };
  EXPECT_TRUE(t.check(with_header(R"({"typ":"JWT","alg":"HS256"})")));
  EXPECT_FALSE(t.check(with_header(R"({"alg":"none"})")));
  EXPECT_FALSE(t.check(with_header(R"({"alg":"RS256"})")));
  EXPECT_FALSE(t.check(with_header(R"({"alg":"HS256","crit":["x"]})")));
  EXPECT_FALSE(t.check(crypto::base64url_encode(std::string_view(R"({"alg":"none"})"), false) + "." + std::string(p.payload) + "."));
  EXPECT_FALSE(make({}, std::string(32, 'x')).check(good));
}

TEST(Tokens, Times) {
  const Tokens t = make();
  const auto with = [](const std::string &more) { return sign(R"({"sub":"1","type":"access")" + more + "}"); };
  EXPECT_TRUE(t.check(with(",\"exp\":" + at(5))));
  EXPECT_FALSE(t.check(with(",\"exp\":" + at(0))));
  EXPECT_FALSE(t.check(with("")));
  EXPECT_FALSE(t.check(with(",\"exp\":" + at(60) + ",\"nbf\":" + at(30))));
  EXPECT_FALSE(t.check(with(",\"exp\":-9223372036854775808")));
  EXPECT_TRUE(t.check(with(",\"exp\":9223372036854775807")));
  EXPECT_TRUE(t.check(with(",\"exp\":1e300"))); // the largest there is
  EXPECT_FALSE(t.check(with(",\"exp\":\"" + at(5) + "\"")));
  const Tokens patient = make({.leeway = 10s});
  EXPECT_TRUE(patient.check(with(",\"exp\":" + at(-5))));
  EXPECT_FALSE(patient.check(with(",\"exp\":" + at(-10))));
  EXPECT_TRUE(patient.check(with(",\"exp\":" + at(60) + ",\"nbf\":" + at(9))));

  const Tokens brief = make({.access_lifetime = 2s});
  const std::string token = brief.issue(kAda);
  EXPECT_TRUE(brief.check(token));
  std::this_thread::sleep_for(2100ms);
  EXPECT_FALSE(brief.check(token));
}

TEST(Tokens, NothingTwiceAndNothingWrong) {
  const Tokens t = make();
  const std::string rest = ",\"exp\":" + at(60) + "}";
  EXPECT_TRUE(t.check(sign(R"({"sub":"1","type":"access")" + rest)));
  EXPECT_EQ(t.check(sign(R"({"other":{"sub":"2"},"sub":"1","type":"access")" + rest))->sub, "1");
  for (const char *bad : {R"({"sub":"1","sub":"2","type":"access")", R"({"sub":"1","type":"refresh","type":"access")", R"({"sub":1,"type":"access")",
                          R"({"type":"access")", R"({"sub":"1")", R"({"sub":"1","type":null)", R"({"sub":"1","type":"access","email":3)",
                          R"({"sub":"1","type":"access","exp":99999999999)", R"({"sub":"1","type":"access",)", R"(["sub":"1","type":"access")"})
    EXPECT_FALSE(t.check(sign(bad + rest))) << bad;
}

TEST(Tokens, FromWhomAndForWhom) {
  const Tokens shop = make({.issuer = "https://a.example", .audience = "shop"});
  EXPECT_TRUE(shop.check(shop.issue(kAda)));
  EXPECT_FALSE(shop.check(make().issue(kAda)));
  EXPECT_TRUE(make().check(shop.issue(kAda)));
  EXPECT_FALSE(make({.issuer = "https://b.example"}).check(shop.issue(kAda)));
  EXPECT_FALSE(make({.audience = "bank"}).check(shop.issue(kAda)));
  const std::string rest = R"(,"iss":"https://a.example","type":"access","sub":"1","exp":)" + at(60) + "}";
  EXPECT_TRUE(shop.check(sign(R"({"aud":["bank","shop"])" + rest)));
  EXPECT_FALSE(shop.check(sign(R"({"aud":["bank"])" + rest)));
  EXPECT_FALSE(shop.check(sign(R"({"aud":[1,"shop"])" + rest)));
  EXPECT_FALSE(shop.check(sign(R"({"aud":"bank","aud":"shop")" + rest)));
}

TEST(Tokens, AnotherSecret) {
  const std::string next(40, 'n');
  const Tokens before = make();
  const Tokens after = make({.old_secrets = {kSecret}}, next);
  EXPECT_TRUE(after.check(before.issue(kAda)));
  EXPECT_FALSE(before.check(after.issue(kAda)));
  EXPECT_TRUE(make({}, next).check(after.issue(kAda)));
}

TEST(Tokens, ThoseOfVersion1) {
  const auto hashed = crypto::sha256(std::string_view("the secret"));
  const std::string old(hashed.begin(), hashed.end());
  const std::string token = crypto::encode_jwt_hs256(R"({"sub":"42","provider":"google","email":"a@b","name":"A","iat":1,"exp":)" + at(60) + R"(,"type":"access"})", std::string_view(old));
  const auto c = make({.old_secrets = {old}}).check(token);
  ASSERT_TRUE(c);
  EXPECT_EQ(c->sub + c->provider, "42google");
}

TEST(Tokens, WhatCannotBe) {
  EXPECT_EQ(Tokens::create(std::string(31, 'x')).error(), std::errc::invalid_argument);
  EXPECT_FALSE(Tokens::create(""));
  EXPECT_FALSE(Tokens::create(kSecret, {.access_lifetime = 0s}));
  EXPECT_FALSE(Tokens::create(kSecret, {.refresh_lifetime = -1s}));
  EXPECT_FALSE(Tokens::create(kSecret, {.leeway = -1s}));
  EXPECT_FALSE(Tokens::create(kSecret, {.old_secrets = {"short"}}));
}

TEST(Tokens, IsAVerifierForTheMiddleware) {
  const auto v = std::make_shared<Tokens>(make({.issuer = "me"}));
  const auto c = v->verify(v->issue(kAda));
  ASSERT_TRUE(c);
  EXPECT_EQ(c->subject, "42");
  EXPECT_EQ(c->issuer, "me");
  EXPECT_EQ(c->custom.at("email"), "ada@example.com");
  EXPECT_FALSE(c->custom.at("jti").empty());
}

TEST(Tokens, ManyThreads) {
  const Tokens t = make({.old_secrets = {std::string(32, 'o')}});
  std::vector<std::thread> all;
  for (int i = 0; i < 4; ++i)
    all.emplace_back([&t, i] {
      for (int k = 0; k < 2000; ++k) {
        Claims who;
        who.sub = std::to_string(i * 10000 + k);
        const auto c = t.check(t.issue(who));
        ASSERT_TRUE(c);
        ASSERT_EQ(c->sub, who.sub);
      }
    });
  for (auto &one : all) one.join();
}

} // namespace
