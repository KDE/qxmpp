# SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
#
# SPDX-License-Identifier: CC0-1.0

set(MLS_HEADER_DIR "${CMAKE_INSTALL_INCLUDEDIR}/${QXMPP_TARGET}/Mls")
set(MLS_INSTALL_HEADER_FILES
    QXmppMlsManager.h
)
set(MLS_SOURCE_FILES
    MlsElements.cpp
    MlsGroup.cpp
    MlsManager.cpp
)

# internal object library, all symbols
add_library(${QXMPPMLS_TARGET}_internal OBJECT ${MLS_SOURCE_FILES} ${MLS_INSTALL_HEADER_FILES})
target_link_libraries(${QXMPPMLS_TARGET}_internal
    PUBLIC ${QXMPP_TARGET}_internal MLSPP::mlspp OpenSSL::Crypto
)
target_include_directories(${QXMPPMLS_TARGET}_internal PUBLIC ${CMAKE_CURRENT_LIST_DIR} ${CMAKE_CURRENT_BINARY_DIR})
target_compile_definitions(${QXMPPMLS_TARGET}_internal PRIVATE ${QXMPPMLS_TARGET}_EXPORTS)

# public shared/static library, only exported symbols
if(BUILD_SHARED)
    add_library(${QXMPPMLS_TARGET} SHARED)
else()
    add_library(${QXMPPMLS_TARGET} STATIC)
endif()
target_sources(${QXMPPMLS_TARGET} PRIVATE $<TARGET_OBJECTS:${QXMPPMLS_TARGET}_internal>)

target_link_libraries(${QXMPPMLS_TARGET}
    PUBLIC ${QXMPP_TARGET}
    PRIVATE MLSPP::mlspp OpenSSL::Crypto
)
target_include_directories(${QXMPPMLS_TARGET}
    PUBLIC
    $<INSTALL_INTERFACE:include/${QXMPP_TARGET}/Mls>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_LIST_DIR}>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}>
)

generate_export_header(${QXMPPMLS_TARGET} BASE_NAME qxmppmls)

set_target_properties(${QXMPPMLS_TARGET} PROPERTIES
    VERSION ${PROJECT_VERSION}
    SOVERSION ${SO_VERSION}
    EXPORT_NAME Mls
)

# Experimental: the library and its headers are installed, but no CMake package is provided yet.
install(
    FILES ${MLS_INSTALL_HEADER_FILES} ${CMAKE_CURRENT_BINARY_DIR}/qxmppmls_export.h
    DESTINATION ${MLS_HEADER_DIR}
)
install(
    TARGETS ${QXMPPMLS_TARGET}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
)
