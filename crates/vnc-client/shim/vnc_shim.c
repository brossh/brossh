#define _GNU_SOURCE
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/socket.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdarg.h>
#include <stdio.h>

#include <rfb/rfbclient.h>

#include "vnc_shim.h"

#define VNC_INPUT_QUEUE_CAPACITY 1024
#define VNC_INPUT_TEXT_LIMIT (1024u * 1024u)
#define VNC_INPUT_TEXT_BUDGET (8u * 1024u * 1024u)

enum shim_input_kind { SHIM_POINTER, SHIM_KEY, SHIM_CLIPBOARD };
struct shim_input
{
	enum shim_input_kind kind;
	int x, y, mask;
	uint32_t keysym;
	int down;
	char* text;
	size_t text_size;
};

struct vnc_shim_client
{
	rfbClient* rfb;
	vnc_shim_framebuffer_cb framebuffer_cb;
	void* framebuffer_user;
	vnc_shim_clipboard_cb clipboard_cb;
	void* clipboard_user;
	vnc_shim_disconnect_cb disconnect_cb;
	void* disconnect_user;
	char* password;
	_Atomic int connected;
	_Atomic int running;
	_Atomic int shutdown_fd;
	pthread_t thread;
	pthread_mutex_t lock;
	pthread_mutex_t input_lock;
	struct shim_input input[VNC_INPUT_QUEUE_CAPACITY];
	size_t input_head, input_count, input_text_bytes;
};

static _Thread_local struct vnc_shim_client* current_worker;
static pthread_once_t logging_once = PTHREAD_ONCE_INIT;
static _Atomic int logging_enabled;
static rfbClientLogProc original_client_log;
static rfbClientLogProc original_client_err;

static void shim_interrupt(struct vnc_shim_client* client)
{
	int shutdown_fd = atomic_exchange(&client->shutdown_fd, -1);
	if (shutdown_fd >= 0)
	{
		shutdown(shutdown_fd, SHUT_RDWR);
		close(shutdown_fd);
	}
}

static void shim_log_message(rfbClientLogProc original, const char* format, va_list args)
{
	char* message = NULL;
	if (!atomic_load(&logging_enabled) || !original)
		return;
	if (vasprintf(&message, format, args) < 0)
		return;
	original("%s", message);
	free(message);
}

static void shim_client_log(const char* format, ...)
{
	va_list args;
	va_start(args, format);
	shim_log_message(original_client_log, format, args);
	va_end(args);
}

static void shim_client_err(const char* format, ...)
{
	va_list args;
	va_start(args, format);
	shim_log_message(original_client_err, format, args);
	va_end(args);
}

static void shim_init_logging(void)
{
	original_client_log = rfbClientLog;
	original_client_err = rfbClientErr;
	rfbEnableClientLogging = TRUE;
	rfbClientLog = shim_client_log;
	rfbClientErr = shim_client_err;
}

static rfbBool shim_malloc_framebuffer(rfbClient* client)
{
	const size_t max_bytes = 256u * 1024u * 1024u;
	uint8_t* framebuffer;
	if (client->width <= 0 || client->height <= 0 || client->width > INT_MAX / 4 ||
	    (size_t)client->width > max_bytes / 4 / (size_t)client->height)
		return FALSE;
	framebuffer = (uint8_t*)calloc((size_t)client->width * (size_t)client->height, 4);
	if (!framebuffer)
		return FALSE;
	free(client->frameBuffer);
	client->frameBuffer = framebuffer;
	return TRUE;
}

static void shim_got_framebuffer_update(rfbClient* client, int x, int y, int w, int h)
{
	struct vnc_shim_client* shim = (struct vnc_shim_client*)rfbClientGetClientData(client, 0);

	if (!shim->framebuffer_cb || !client->frameBuffer)
		return;

	pthread_mutex_unlock(&shim->lock);
	shim->framebuffer_cb(shim->framebuffer_user, client->frameBuffer, (uint32_t)x, (uint32_t)y,
	                     (uint32_t)w, (uint32_t)h, (uint32_t)client->width,
	                     (uint32_t)client->height, (uint32_t)(client->width * 4));
	pthread_mutex_lock(&shim->lock);
}

static void shim_got_copy_rect(rfbClient* client, int src_x, int src_y, int w, int h, int dest_x,
                               int dest_y)
{
	struct vnc_shim_client* shim = (struct vnc_shim_client*)rfbClientGetClientData(client, 0);
	uint32_t stride;
	uint8_t* fb;
	int row;

	if (!client->frameBuffer)
		return;
	if (client->width <= 0 || client->height <= 0 || w <= 0 || h <= 0 ||
	    src_x < 0 || src_y < 0 || dest_x < 0 || dest_y < 0 ||
	    src_x >= client->width || dest_x >= client->width ||
	    src_y >= client->height || dest_y >= client->height ||
	    w > client->width - src_x || w > client->width - dest_x ||
	    h > client->height - src_y || h > client->height - dest_y)
	{
		atomic_store(&shim->running, 0);
		shim_interrupt(shim);
		return;
	}

	stride = (uint32_t)(client->width * 4);
	fb = client->frameBuffer;

	for (int i = 0; i < h; i++)
	{
		row = dest_y > src_y ? h - 1 - i : i;
		memmove(fb + (size_t)(dest_y + row) * stride + (size_t)dest_x * 4,
		        fb + (size_t)(src_y + row) * stride + (size_t)src_x * 4, (size_t)w * 4);
	}
}

static char* shim_get_password(rfbClient* client)
{
	struct vnc_shim_client* shim = (struct vnc_shim_client*)rfbClientGetClientData(client, 0);
	return shim->password ? strdup(shim->password) : NULL;
}

static void shim_got_x_cut_text_utf8(rfbClient* client, const char* buffer, int buffer_len)
{
	struct vnc_shim_client* shim = (struct vnc_shim_client*)rfbClientGetClientData(client, 0);
	char* copy;

	if (!shim->clipboard_cb || !buffer || buffer_len <= 0)
		return;

	copy = (char*)malloc((size_t)buffer_len + 1);
	if (!copy)
		return;
	memcpy(copy, buffer, (size_t)buffer_len);
	copy[buffer_len] = '\0';

	pthread_mutex_unlock(&shim->lock);
	shim->clipboard_cb(shim->clipboard_user, copy);
	pthread_mutex_lock(&shim->lock);
	free(copy);
}

static int shim_enqueue(struct vnc_shim_client* client, struct shim_input event)
{
	int accepted = 0;
	pthread_mutex_lock(&client->input_lock);
	if (client->running && client->connected && client->input_count < VNC_INPUT_QUEUE_CAPACITY &&
	    event.text_size <= VNC_INPUT_TEXT_BUDGET - client->input_text_bytes)
	{
		size_t index = (client->input_head + client->input_count) % VNC_INPUT_QUEUE_CAPACITY;
		client->input[index] = event;
		client->input_count++;
		client->input_text_bytes += event.text_size;
		accepted = 1;
	}
	pthread_mutex_unlock(&client->input_lock);
	if (!accepted)
	{
		free(event.text);
		if (atomic_exchange(&client->running, 0))
			shim_interrupt(client);
	}
	return accepted ? 0 : -1;
}

static int shim_drain_input(struct vnc_shim_client* client)
{
	for (;;)
	{
		struct shim_input event;
		int ok;
		pthread_mutex_lock(&client->input_lock);
		if (!client->running || client->input_count == 0)
		{
			pthread_mutex_unlock(&client->input_lock);
			return 1;
		}
		event = client->input[client->input_head];
		client->input_head = (client->input_head + 1) % VNC_INPUT_QUEUE_CAPACITY;
		client->input_count--;
		client->input_text_bytes -= event.text_size;
		pthread_mutex_unlock(&client->input_lock);
		pthread_mutex_lock(&client->lock);
		switch (event.kind)
		{
			case SHIM_POINTER: ok = SendPointerEvent(client->rfb, event.x, event.y, event.mask); break;
			case SHIM_KEY: ok = SendKeyEvent(client->rfb, event.keysym, (rfbBool)event.down); break;
			case SHIM_CLIPBOARD: ok = SendClientCutTextUTF8(client->rfb, event.text, (int)event.text_size); break;
			default: ok = 0; break;
		}
		pthread_mutex_unlock(&client->lock);
		free(event.text);
		if (!ok)
			return 0;
	}
}

static void* shim_thread(void* param)
{
	struct vnc_shim_client* shim = (struct vnc_shim_client*)param;
	current_worker = shim;

	while (shim->running)
	{
		if (!shim_drain_input(shim))
			break;
		int r = WaitForMessage(shim->rfb, 50000);
		if (r < 0)
			break;
		if (r > 0)
		{
			int ok;
			pthread_mutex_lock(&shim->lock);
			ok = HandleRFBServerMessage(shim->rfb);
			pthread_mutex_unlock(&shim->lock);
			if (!ok)
				break;
		}
	}

	shim->connected = 0;
	shim->running = 0;
	if (shim->disconnect_cb)
		shim->disconnect_cb(shim->disconnect_user);
	current_worker = NULL;
	return NULL;
}

vnc_shim_client* vnc_shim_create(void)
{
	struct vnc_shim_client* shim;
	pthread_once(&logging_once, shim_init_logging);
	shim = (struct vnc_shim_client*)calloc(1, sizeof(*shim));
	if (!shim)
		return NULL;
	atomic_init(&shim->shutdown_fd, -1);

	shim->rfb = rfbGetClient(8, 3, 4);
	if (!shim->rfb)
	{
		free(shim);
		return NULL;
	}

	pthread_mutex_init(&shim->lock, NULL);
	pthread_mutex_init(&shim->input_lock, NULL);
	rfbClientSetClientData(shim->rfb, 0, shim);
	return shim;
}

void vnc_shim_destroy(vnc_shim_client* client)
{
	if (!client)
		return;

	vnc_shim_disconnect(client);
	pthread_mutex_destroy(&client->input_lock);
	pthread_mutex_destroy(&client->lock);
	free(client->password);
	client->password = NULL;

	if (client->rfb)
	{
		free(client->rfb->frameBuffer);
		client->rfb->frameBuffer = NULL;
		rfbClientCleanup(client->rfb);
	}
	free(client);
}

int vnc_shim_connect(vnc_shim_client* client, const char* host, uint16_t port,
                     const char* password, uint32_t width, uint32_t height)
{
	(void)width;
	(void)height;

	if (!client || !client->rfb || !host || client->thread)
		return -1;

	free(client->password);
	client->password = password ? strdup(password) : NULL;

	client->rfb->GetPassword = shim_get_password;
	client->rfb->MallocFrameBuffer = shim_malloc_framebuffer;
	client->rfb->GotFrameBufferUpdate = shim_got_framebuffer_update;
	client->rfb->GotCopyRect = shim_got_copy_rect;
	client->rfb->GotXCutTextUTF8 = shim_got_x_cut_text_utf8;
	client->rfb->canHandleNewFBSize = TRUE;

	if (!ConnectToRFBServer(client->rfb, host, (int)port))
		return -1;
	if (!InitialiseRFBConnection(client->rfb))
		return -1;
	client->rfb->width = client->rfb->si.framebufferWidth;
	client->rfb->height = client->rfb->si.framebufferHeight;
	if (!client->rfb->MallocFrameBuffer(client->rfb))
		return -1;
	if (!SetFormatAndEncodings(client->rfb))
		return -1;

	client->rfb->updateRect.x = 0;
	client->rfb->updateRect.y = 0;
	client->rfb->updateRect.w = client->rfb->width;
	client->rfb->updateRect.h = client->rfb->height;
	client->rfb->isUpdateRectManagedByLib = TRUE;
	if (!SendFramebufferUpdateRequest(client->rfb, 0, 0, client->rfb->width, client->rfb->height,
	                                  FALSE))
		return -1;
	int shutdown_fd = fcntl(client->rfb->sock, F_DUPFD_CLOEXEC, 0);
	if (shutdown_fd < 0)
		return -1;
	atomic_store(&client->shutdown_fd, shutdown_fd);

	client->connected = 1;
	client->running = 1;
	if (pthread_create(&client->thread, NULL, shim_thread, client) != 0)
	{
		client->running = 0;
		client->connected = 0;
		close(atomic_exchange(&client->shutdown_fd, -1));
		return -1;
	}
	return 0;
}

int vnc_shim_on_worker(vnc_shim_client* client)
{
	return client && current_worker == client;
}

int vnc_shim_disconnect(vnc_shim_client* client)
{
	if (!client)
		return -1;

	if (client->running)
		client->running = 0;

	shim_interrupt(client);

	if (vnc_shim_on_worker(client))
		return 0;

	if (client->thread)
	{
		pthread_join(client->thread, NULL);
		client->thread = 0;
	}
	pthread_mutex_lock(&client->input_lock);
	while (client->input_count)
	{
		free(client->input[client->input_head].text);
		client->input_head = (client->input_head + 1) % VNC_INPUT_QUEUE_CAPACITY;
		client->input_count--;
	}
	client->input_text_bytes = 0;
	pthread_mutex_unlock(&client->input_lock);
	pthread_mutex_lock(&client->lock);
	if (client->rfb && client->rfb->sock != -1)
	{
		int sock = client->rfb->sock;
		client->rfb->sock = -1;
		close(sock);
	}
	pthread_mutex_unlock(&client->lock);
	client->connected = 0;
	return 0;
}

int vnc_shim_is_connected(vnc_shim_client* client)
{
	if (!client)
		return 0;
	return client->connected ? 1 : 0;
}

void vnc_shim_set_framebuffer_callback(vnc_shim_client* client, vnc_shim_framebuffer_cb cb,
                                       void* user)
{
	if (!client)
		return;
	client->framebuffer_cb = cb;
	client->framebuffer_user = user;
}

void vnc_shim_set_clipboard_callback(vnc_shim_client* client, vnc_shim_clipboard_cb cb, void* user)
{
	if (!client)
		return;
	client->clipboard_cb = cb;
	client->clipboard_user = user;
}

void vnc_shim_set_disconnect_callback(vnc_shim_client* client, vnc_shim_disconnect_cb cb,
                                      void* user)
{
	if (!client)
		return;
	client->disconnect_cb = cb;
	client->disconnect_user = user;
}

int vnc_shim_send_pointer_event(vnc_shim_client* client, int x, int y, int button_mask)
{
	if (!client)
		return -1;
	struct shim_input event = { .kind = SHIM_POINTER, .x = x, .y = y, .mask = button_mask };
	return shim_enqueue(client, event);
}

int vnc_shim_send_key_event(vnc_shim_client* client, uint32_t keysym, int down)
{
	if (!client)
		return -1;
	struct shim_input event = { .kind = SHIM_KEY, .keysym = keysym, .down = down };
	return shim_enqueue(client, event);
}

int vnc_shim_set_clipboard_text(vnc_shim_client* client, const char* utf8)
{
	if (!client || !utf8)
		return -1;
	size_t len = strnlen(utf8, VNC_INPUT_TEXT_LIMIT + 1);
	if (len > VNC_INPUT_TEXT_LIMIT)
		return -1;
	struct shim_input event = { .kind = SHIM_CLIPBOARD, .text_size = len, .text = strdup(utf8) };
	if (!event.text)
		return -1;
	return shim_enqueue(client, event);
}

void vnc_shim_set_logging(int enable)
{
	atomic_store(&logging_enabled, enable != 0);
}
