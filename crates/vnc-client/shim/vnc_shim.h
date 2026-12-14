#ifndef VNC_SHIM_H
#define VNC_SHIM_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct vnc_shim_client vnc_shim_client;

typedef void (*vnc_shim_framebuffer_cb)(void* user, const uint8_t* data, uint32_t x, uint32_t y,
                                        uint32_t width, uint32_t height, uint32_t full_width,
                                        uint32_t full_height, uint32_t stride);
typedef void (*vnc_shim_clipboard_cb)(void* user, const char* utf8);
typedef void (*vnc_shim_disconnect_cb)(void* user);

vnc_shim_client* vnc_shim_create(void);
void vnc_shim_destroy(vnc_shim_client* client);

int vnc_shim_connect(vnc_shim_client* client, const char* host, uint16_t port,
                     const char* password, uint32_t width, uint32_t height);
int vnc_shim_disconnect(vnc_shim_client* client);
int vnc_shim_on_worker(vnc_shim_client* client);
int vnc_shim_is_connected(vnc_shim_client* client);

void vnc_shim_set_framebuffer_callback(vnc_shim_client* client, vnc_shim_framebuffer_cb cb,
                                       void* user);
void vnc_shim_set_clipboard_callback(vnc_shim_client* client, vnc_shim_clipboard_cb cb, void* user);
void vnc_shim_set_disconnect_callback(vnc_shim_client* client, vnc_shim_disconnect_cb cb,
                                      void* user);

int vnc_shim_send_pointer_event(vnc_shim_client* client, int x, int y, int button_mask);
int vnc_shim_send_key_event(vnc_shim_client* client, uint32_t keysym, int down);
int vnc_shim_set_clipboard_text(vnc_shim_client* client, const char* utf8);
void vnc_shim_set_logging(int enable);

#ifdef __cplusplus
}
#endif

#endif
