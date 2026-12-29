function(qbuem_auth_test name)
    add_executable(qbuem_auth_${name}_test ${name}_test.cpp)
    target_link_libraries(qbuem_auth_${name}_test PRIVATE ${ARGN} GTest::gtest_main)
    target_compile_options(qbuem_auth_${name}_test PRIVATE -Wall -Wextra $<$<BOOL:${QBUEM_AUTH_WERROR}>:-Werror>)
    add_test(NAME ${name} COMMAND qbuem_auth_${name}_test)
endfunction()

qbuem_auth_test(tokens qbuem-auth::tokens)
if(TARGET qbuem-auth::login)
    qbuem_auth_test(tls qbuem-auth::tls)
    qbuem_auth_test(login qbuem-auth::login qbuem-stack::qbuem qbuem-auth::tls)
    target_include_directories(qbuem_auth_login_test PRIVATE ${PROJECT_SOURCE_DIR}/src) # the readers too
    add_executable(qbuem_auth_soak soak.cpp) # hours of work, not for ctest
    target_link_libraries(qbuem_auth_soak PRIVATE qbuem-auth::login qbuem-stack::qbuem qbuem-auth::tls)
    target_compile_options(qbuem_auth_soak PRIVATE -Wall -Wextra $<$<BOOL:${QBUEM_AUTH_WERROR}>:-Werror>)
endif()
