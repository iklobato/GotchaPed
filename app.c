#define WIN32_LEAN_AND_MEAN
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

#define PAYLOAD_RESOURCE_ID 101
#define TARGET_HOST "asdasd.com"
#define TARGET_PORT 443
#define TARGET_PATH "/"

#if defined(BUILD_DLL)
#include <libwebsockets.h>

static volatile int connection_dead = 0;

static int callback_ws(struct lws *wsi, enum lws_callback_reasons reason, void *user, void *in, size_t len)
{
    (void)wsi;
    (void)user;

    switch (reason) {
    case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
    case LWS_CALLBACK_CLIENT_CLOSED:
        connection_dead = 1;
        break;
    default:
        break;
    }
    return 0;
}

static const struct lws_protocols protocols[] = {{"ws", callback_ws, 0, 256}, {NULL, NULL, 0, 0}};

static DWORD WINAPI websocket_thread(LPVOID arg)
{
    (void)arg;

    for (;;) {
        struct lws_context_creation_info info;
        struct lws_client_connect_info ccinfo;
        struct lws_context *context;
        struct lws *wsi;

        connection_dead = 0;

        info = (struct lws_context_creation_info){0};
        info.port = CONTEXT_PORT_NO_LISTEN;
        info.protocols = protocols;

        context = lws_create_context(&info);

        ccinfo = (struct lws_client_connect_info){0};
        ccinfo.context = context;
        ccinfo.address = TARGET_HOST;
        ccinfo.port = TARGET_PORT;
        ccinfo.path = TARGET_PATH;
        ccinfo.host = ccinfo.address;
        ccinfo.origin = "https://" TARGET_HOST;
        ccinfo.protocol = protocols[0].name;
        ccinfo.ssl_connection = LCCSCF_USE_SSL;

        wsi = lws_client_connect_via_info(&ccinfo);

        while (connection_dead == 0) {
            lws_service(context, 50);
        }

        lws_context_destroy(context);
        Sleep(0);
    }
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved)
{
    (void)hinstDLL;
    (void)lpvReserved;

    if (fdwReason == DLL_PROCESS_ATTACH) {
        CreateThread(NULL, 0, websocket_thread, NULL, 0, NULL);
    }
    return TRUE;
}

#else

#include "memorymodule.h"

static void *load_from_resource(size_t *out_size)
{
    HRSRC res;
    HGLOBAL glob;

    res = FindResourceA(NULL, MAKEINTRESOURCEA(PAYLOAD_RESOURCE_ID), RT_RCDATA);
    glob = LoadResource(NULL, res);
    *out_size = (size_t)SizeofResource(NULL, res);
    return LockResource(glob);
}

int main(void)
{
    void *payload;
    size_t payload_size;
    HMEMORYMODULE module;

    payload = load_from_resource(&payload_size);
    module = MemoryLoadLibrary(payload, payload_size);
    Sleep(INFINITE);
    MemoryFreeLibrary(module);
    return 0;
}

#endif
