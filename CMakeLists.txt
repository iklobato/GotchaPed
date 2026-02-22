cmake_minimum_required(VERSION 3.10)
project(websocket_client C)
set(CMAKE_C_STANDARD 11)
if(NOT WIN32)
  message(FATAL_ERROR "This project builds only on Windows")
endif()
find_package(Libwebsockets REQUIRED)

add_library(client_dll SHARED app.c)
target_compile_definitions(client_dll PRIVATE BUILD_DLL)
target_link_libraries(client_dll PRIVATE libwebsockets::libwebsockets)
add_custom_command(TARGET client_dll POST_BUILD
  COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_FILE:client_dll> ${CMAKE_CURRENT_SOURCE_DIR}/client.dll)

set(RC_FILE ${CMAKE_CURRENT_BINARY_DIR}/payload.rc)
string(REPLACE "\\" "/" RC_DLL_PATH "${CMAKE_CURRENT_SOURCE_DIR}/client.dll")
file(WRITE ${RC_FILE} "101 RCDATA \"${RC_DLL_PATH}\"\n")

add_executable(loader app.c memorymodule.c ${RC_FILE})
set_target_properties(loader PROPERTIES RC_USE_CPP_COMPILER FALSE)
add_dependencies(loader client_dll)

add_executable(loader_download loader_download.c memorymodule.c)
target_link_libraries(loader_download PRIVATE winhttp)
