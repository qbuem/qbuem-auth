# Uses an installed qbuem-auth as another project would: one program for each component. See tool/test_package.sh.
cmake_minimum_required(VERSION 3.20)
project(qbuem_auth_package_test LANGUAGES CXX)
enable_testing()

function(use component header code)
    file(WRITE ${CMAKE_CURRENT_BINARY_DIR}/${component}.cpp
        "#include <qbuem/auth/${header}>\nusing namespace qbuem;\nint main() { ${code} }\n")
    find_package(qbuem-auth REQUIRED COMPONENTS ${component})
    add_executable(use_${component} ${CMAKE_CURRENT_BINARY_DIR}/${component}.cpp)
    target_link_libraries(use_${component} PRIVATE qbuem-auth::${component})
    add_test(NAME ${component} COMMAND use_${component})
endfunction()

use(tokens session.hpp   "Response r; auto t = auth::Tokens::create(std::string(32, 's')); auth::begin_session(r, *t, {.sub = \"1\"}); return 0;")
use(login  oauth.hpp     "return auth::oauth::Login::create(auth::oauth::google(), {.client_id = \"a\", .client_secret = \"b\", .redirect_uri = \"https://x.example/cb\"}, std::string(32, 's')) ? 0 : 1;")
use(auth   id_tokens.hpp "return auth::IdTokens::create(auth::google_id_tokens(\"a\")) ? 0 : 1;")
