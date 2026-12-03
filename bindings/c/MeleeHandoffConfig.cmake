# Drop-in CMake package config for prebuilt melee-handoff C release archives.
#
# Usage:
#   list(APPEND CMAKE_PREFIX_PATH "/path/to/melee-handoff-c-<target>")
#   find_package(MeleeHandoff REQUIRED)
#   target_link_libraries(my_app PRIVATE MeleeHandoff::static)  # or MeleeHandoff::shared

get_filename_component(_mh_root "${CMAKE_CURRENT_LIST_DIR}/../../.." ABSOLUTE)

if(NOT TARGET MeleeHandoff::static)
    if(WIN32 AND MSVC)
        set(_mh_static_lib "${_mh_root}/lib/melee_handoff.lib")
    else()
        set(_mh_static_lib "${_mh_root}/lib/libmelee_handoff.a")
    endif()
    if(EXISTS "${_mh_static_lib}")
        add_library(MeleeHandoff::static STATIC IMPORTED)
        set_target_properties(MeleeHandoff::static PROPERTIES
            IMPORTED_LOCATION "${_mh_static_lib}"
            INTERFACE_INCLUDE_DIRECTORIES "${_mh_root}/include"
            INTERFACE_COMPILE_DEFINITIONS "MELEE_HANDOFF_STATIC"
        )
        if(WIN32)
            set_property(TARGET MeleeHandoff::static APPEND PROPERTY INTERFACE_LINK_LIBRARIES ws2_32 userenv bcrypt ntdll)
        else()
            set_property(TARGET MeleeHandoff::static APPEND PROPERTY INTERFACE_LINK_LIBRARIES pthread dl m)
        endif()
    endif()
endif()

if(NOT TARGET MeleeHandoff::shared)
    if(WIN32 AND MSVC)
        set(_mh_shared_lib "${_mh_root}/lib/melee_handoff.dll")
        set(_mh_import_lib "${_mh_root}/lib/melee_handoff.dll.lib")
    elseif(APPLE)
        set(_mh_shared_lib "${_mh_root}/lib/libmelee_handoff.dylib")
    else()
        set(_mh_shared_lib "${_mh_root}/lib/libmelee_handoff.so")
    endif()
    if(EXISTS "${_mh_shared_lib}")
        add_library(MeleeHandoff::shared SHARED IMPORTED)
        set_target_properties(MeleeHandoff::shared PROPERTIES
            IMPORTED_LOCATION "${_mh_shared_lib}"
            INTERFACE_INCLUDE_DIRECTORIES "${_mh_root}/include"
        )
        if(DEFINED _mh_import_lib AND EXISTS "${_mh_import_lib}")
            set_target_properties(MeleeHandoff::shared PROPERTIES IMPORTED_IMPLIB "${_mh_import_lib}")
        endif()
    endif()
endif()

if(NOT TARGET MeleeHandoff::MeleeHandoff)
    if(TARGET MeleeHandoff::static)
        add_library(MeleeHandoff::MeleeHandoff ALIAS MeleeHandoff::static)
    elseif(TARGET MeleeHandoff::shared)
        add_library(MeleeHandoff::MeleeHandoff ALIAS MeleeHandoff::shared)
    endif()
endif()

unset(_mh_root)
unset(_mh_static_lib)
unset(_mh_shared_lib)
unset(_mh_import_lib)
