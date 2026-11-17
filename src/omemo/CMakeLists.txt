# SPDX-FileCopyrightText: 2022 Linus Jahn <lnj@kaidan.im>
#
# SPDX-License-Identifier: CC0-1.0

include(CMakePackageConfigHelpers)

set(OMEMO_CMAKE_DIR "${CMAKE_INSTALL_LIBDIR}/cmake/${QXMPPOMEMO_TARGET}")
set(OMEMO_HEADER_DIR "${CMAKE_INSTALL_INCLUDEDIR}/${QXMPP_TARGET}/Omemo")
set(OMEMO_INSTALL_HEADER_FILES
    QXmppOmemoManager.h
    QXmppOmemoMemoryStorage.h
    QXmppOmemoStorage.h
)
set(OMEMO_SOURCE_FILES
    OmemoCryptoProvider.cpp
    OmemoDeviceList.cpp
    OmemoEncryption.cpp
    OmemoKeyMaintenance.cpp
    OmemoManager.cpp
    OmemoPayloadCipher.cpp
    OmemoPubSub.cpp
    OmemoSession.cpp
    Omemo0Data.cpp
    QXmppOmemoData.cpp
    QXmppOmemoManager.cpp
    QXmppOmemoManager_p.cpp
    QXmppOmemoMemoryStorage.cpp
    QXmppOmemoStorage.cpp
)

# internal object library, all symbols
add_library(${QXMPPOMEMO_TARGET}_internal OBJECT ${OMEMO_SOURCE_FILES})
target_link_libraries(${QXMPPOMEMO_TARGET}_internal
    PUBLIC ${QXMPP_TARGET}_internal PkgConfig::OmemoC OpenSSL::Crypto
)
target_include_directories(${QXMPPOMEMO_TARGET}_internal PUBLIC ${CMAKE_CURRENT_LIST_DIR} ${CMAKE_CURRENT_BINARY_DIR})
target_compile_definitions(${QXMPPOMEMO_TARGET}_internal PRIVATE ${QXMPPOMEMO_TARGET}_EXPORTS)

# public shared/static library, only exported symbols
if(BUILD_SHARED)
    add_library(${QXMPPOMEMO_TARGET} SHARED)
else()
    add_library(${QXMPPOMEMO_TARGET} STATIC)
endif()
target_sources(${QXMPPOMEMO_TARGET} PRIVATE $<TARGET_OBJECTS:${QXMPPOMEMO_TARGET}_internal>)

target_link_libraries(${QXMPPOMEMO_TARGET}
    PUBLIC ${QXMPP_TARGET}
)
if(BUILD_SHARED)
    target_link_libraries(${QXMPPOMEMO_TARGET} PRIVATE ${QXMPPOMEMO_TARGET}_internal)
else()
    target_link_libraries(${QXMPPOMEMO_TARGET} PRIVATE PkgConfig::OmemoC OpenSSL::Crypto)
endif()
target_include_directories(${QXMPPOMEMO_TARGET}
    PUBLIC
    $<INSTALL_INTERFACE:include/${QXMPP_TARGET}/Omemo>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_LIST_DIR}>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}>
)

generate_export_header(${QXMPPOMEMO_TARGET} BASE_NAME qxmppomemo)

install(
    FILES ${OMEMO_INSTALL_HEADER_FILES} ${CMAKE_CURRENT_BINARY_DIR}/qxmppomemo_export.h
    DESTINATION ${OMEMO_HEADER_DIR}
)

set_target_properties(${QXMPPOMEMO_TARGET} PROPERTIES
    VERSION ${PROJECT_VERSION}
    SOVERSION ${SO_VERSION}
    EXPORT_NAME Omemo
)

install(
    TARGETS ${QXMPPOMEMO_TARGET}
    EXPORT QXmppOmemoTargets
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
)

install(
    EXPORT QXmppOmemoTargets
    DESTINATION ${OMEMO_CMAKE_DIR}
    FILE QXmppOmemo.cmake
    NAMESPACE QXmpp::
    COMPONENT Devel
)

export(
    TARGETS ${QXMPPOMEMO_TARGET}
    FILE QXmppOmemo.cmake
)

configure_package_config_file(
    QXmppOmemoConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/${QXMPPOMEMO_TARGET}Config.cmake
    INSTALL_DESTINATION ${OMEMO_CMAKE_DIR}
)

write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/${QXMPPOMEMO_TARGET}ConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)

install(
    FILES ${CMAKE_CURRENT_BINARY_DIR}/${QXMPPOMEMO_TARGET}Config.cmake
          ${CMAKE_CURRENT_BINARY_DIR}/${QXMPPOMEMO_TARGET}ConfigVersion.cmake
    DESTINATION ${OMEMO_CMAKE_DIR}
    COMPONENT Devel
)

if(HAVE_INSTALLED_LIBRARY_CHECK)
    ecm_add_installed_library_check(${QXMPPOMEMO_TARGET}
        PACKAGE_NAME "${QXMPPOMEMO_TARGET}"
        PACKAGE_TARGET_NAMESPACE "QXmpp::"
    )

    ecm_installed_library_check_include_strings(${QXMPPOMEMO_TARGET}
        HEADERS ${OMEMO_INSTALL_HEADER_FILES}
    )
endif()
