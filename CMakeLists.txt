# Generated Cmake Pico project file

cmake_minimum_required(VERSION 3.13)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(WIN32)
    set(USERHOME $ENV{USERPROFILE})
else()
    set(USERHOME $ENV{HOME})
endif()
set(sdkVersion 2.2.0)
set(toolchainVersion 14_2_Rel1)
set(picotoolVersion 2.2.0-a4)
set(picoVscode ${USERHOME}/.pico-sdk/cmake/pico-vscode.cmake)
if (EXISTS ${picoVscode})
    include(${picoVscode})
endif()

set(PICO_BOARD pico2_w CACHE STRING "Board type")

include(pico_sdk_import.cmake)

project(tcc_lucas_reinaldo_pacifico C CXX ASM)

pico_sdk_init()

add_executable(tcc_lucas_reinaldo_pacifico tcc_lucas_reinaldo_pacifico.c)

pico_set_program_name(tcc_lucas_reinaldo_pacifico "tcc_lucas_reinaldo_pacifico")
pico_set_program_version(tcc_lucas_reinaldo_pacifico "0.1")

pico_enable_stdio_uart(tcc_lucas_reinaldo_pacifico 0)
pico_enable_stdio_usb(tcc_lucas_reinaldo_pacifico 1)

target_link_libraries(tcc_lucas_reinaldo_pacifico
        pico_stdlib
        pico_cyw43_arch_lwip_threadsafe_background
        pico_lwip_mqtt
        pico_mbedtls
        hardware_timer
)



target_include_directories(tcc_lucas_reinaldo_pacifico PRIVATE
        ${CMAKE_CURRENT_LIST_DIR}
        ${PICO_SDK_PATH}/src/rp2_common/pico_lwip/include
        ${PICO_SDK_PATH}/lib/mbedtls/include
)

pico_add_extra_outputs(tcc_lucas_reinaldo_pacifico)
