cmake_minimum_required(VERSION 3.22.1)
project(forti_ipsec_jni LANGUAGES C CXX)

find_library(log-lib log)

set(STRONGSWAN_LIB_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../jniLibs/${ANDROID_ABI}")
set(STRONGSWAN_SRC_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../../../.native-build/strongswan-5.9.14")

if(EXISTS "${STRONGSWAN_LIB_DIR}/libcharon.so" AND EXISTS "${STRONGSWAN_SRC_DIR}/config.h")
    message(STATUS "Linking prebuilt strongSwan for ${ANDROID_ABI}")
    add_library(forti_ipsec_jni SHARED
        forti_ipsec_jni.cpp
        strongswan_bridge.c
    )
    set_source_files_properties(strongswan_bridge.c PROPERTIES
        COMPILE_OPTIONS "-include;${STRONGSWAN_SRC_DIR}/config.h;-Wno-format-security"
    )
    target_compile_definitions(forti_ipsec_jni PRIVATE HAVE_STRONGSWAN=1)
    target_compile_options(forti_ipsec_jni PRIVATE -fstack-protector-strong -D_FORTIFY_SOURCE=2)
    target_link_options(forti_ipsec_jni PRIVATE -Wl,-z,relro,-z,now)
    target_include_directories(forti_ipsec_jni PRIVATE
        "${STRONGSWAN_SRC_DIR}"
        "${STRONGSWAN_SRC_DIR}/src/include"
        "${STRONGSWAN_SRC_DIR}/src/libstrongswan"
        "${STRONGSWAN_SRC_DIR}/src/libcharon"
        "${STRONGSWAN_SRC_DIR}/src/libcharon/plugins/kernel_libipsec"
        "${STRONGSWAN_SRC_DIR}/src/libipsec"
    )
    target_link_libraries(forti_ipsec_jni
        "${STRONGSWAN_LIB_DIR}/libcharon.so"
        "${STRONGSWAN_LIB_DIR}/libstrongswan.so"
        "${STRONGSWAN_LIB_DIR}/libipsec.so"
        ${log-lib}
    )
else()
    message(STATUS "strongSwan prebuilt not found for ${ANDROID_ABI}; building stub bridge")
    add_library(forti_ipsec_jni SHARED
        forti_ipsec_jni.cpp
    )
    target_link_libraries(forti_ipsec_jni ${log-lib})
endif()
