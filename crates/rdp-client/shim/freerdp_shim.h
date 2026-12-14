#ifndef FREERDP_SHIM_H
#define FREERDP_SHIM_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct rdp_shim_client rdp_shim_client;

typedef void (*rdp_shim_framebuffer_cb)(void* user, const uint8_t* data, uint32_t x, uint32_t y,
                                        uint32_t width, uint32_t height, uint32_t full_width,
                                        uint32_t full_height, uint32_t stride);
typedef void (*rdp_shim_clipboard_cb)(void* user, const char* utf8);

typedef int (*rdp_shim_cert_verify_cb)(void* user, const char* hostname, uint16_t port,
                                       const char* fingerprint_sha256_hex, uint32_t flags);


#define RDP_SHIM_CERT_FLAG_NONE 0x00u
#define RDP_SHIM_CERT_FLAG_CHANGED 0x40u
#define RDP_SHIM_CERT_FLAG_MISMATCH 0x80u

rdp_shim_client* rdp_shim_create(void);
void rdp_shim_destroy(rdp_shim_client* client);

int rdp_shim_connect(rdp_shim_client* client, const char* host, uint16_t port,
                     const char* username, const char* password, uint32_t width,
                     uint32_t height);
int rdp_shim_disconnect(rdp_shim_client* client);
int rdp_shim_is_connected(rdp_shim_client* client);

void rdp_shim_set_framebuffer_callback(rdp_shim_client* client, rdp_shim_framebuffer_cb cb,
                                       void* user);

int rdp_shim_send_mouse_event(rdp_shim_client* client, uint16_t flags, uint16_t x, uint16_t y);
int rdp_shim_send_keyboard_event(rdp_shim_client* client, uint16_t flags, uint8_t scancode);
int rdp_shim_send_unicode(rdp_shim_client* client, uint16_t code);

void rdp_shim_set_clipboard_callback(rdp_shim_client* client, rdp_shim_clipboard_cb cb, void* user);
int rdp_shim_set_clipboard_text(rdp_shim_client* client, const char* utf8);

void rdp_shim_set_cert_verifier(rdp_shim_client* client, rdp_shim_cert_verify_cb cb, void* user);
int rdp_shim_x509_fingerprint(const uint8_t* data, size_t length, char* output, size_t output_size);

#ifdef __cplusplus
}
#endif

#endif
