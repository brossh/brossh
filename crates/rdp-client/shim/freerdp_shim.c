#include <stdio.h>
#include <limits.h>
#include <ctype.h>
#include <stdatomic.h>
#include <freerdp/freerdp.h>
#include <freerdp/log.h>
#include <freerdp/client.h>
#include <freerdp/gdi/gdi.h>
#include <freerdp/input.h>
#include <freerdp/channels/channels.h>
#include <freerdp/event.h>
#include <freerdp/client/cliprdr.h>
#include <freerdp/client/cmdline.h>
#include <freerdp/client/channels.h>
#include <freerdp/addin.h>
#include <freerdp/channels/cliprdr.h>
#include <winpr/string.h>
#include <winpr/user.h>
#include <winpr/synch.h>
#include <openssl/sha.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include "freerdp_shim.h"

struct rdp_shim_client
{
	rdpClientContext context;
	rdp_shim_framebuffer_cb framebuffer_cb;
	void* framebuffer_user;
	atomic_int connected;
	CliprdrClientContext* cliprdr;
	rdp_shim_clipboard_cb clipboard_cb;
	void* clipboard_user;
	WCHAR* pending_clipboard;
	CRITICAL_SECTION clipboard_lock;
	rdp_shim_cert_verify_cb cert_verify_cb;
	void* cert_verify_user;
};

static BOOL shim_begin_paint(rdpContext* context)
{
	(void)context;
	return TRUE;
}

static void shim_opaque_region(rdpGdi* gdi, uint32_t x, uint32_t y, uint32_t w, uint32_t h)
{

	for (uint32_t row = y; row < y + h; row++)
		for (uint32_t col = x; col < x + w; col++)
			gdi->primary_buffer[(size_t)row * gdi->stride + (size_t)col * 4 + 3] = 0xff;
}

static BOOL shim_end_paint(rdpContext* context)
{
	rdpGdi* gdi = context->gdi;
	struct rdp_shim_client* client = (struct rdp_shim_client*)context;
	GDI_RGN* rgn;
	uint32_t x, y, w, h;
	uint32_t fw, fh;

	if (!gdi || !gdi->primary_buffer)
		return TRUE;
	if (!client->framebuffer_cb)
		return TRUE;
	if (!gdi->primary || !gdi->primary->hdc || !gdi->primary->hdc->hwnd)
		return TRUE;

	fw = (uint32_t)gdi->width;
	fh = (uint32_t)gdi->height;
	rgn = gdi->primary->hdc->hwnd->invalid;

	if (rgn && !rgn->null)
	{
		x = (uint32_t)(rgn->x > 0 ? rgn->x : 0);
		y = (uint32_t)(rgn->y > 0 ? rgn->y : 0);
		w = (uint32_t)rgn->w;
		h = (uint32_t)rgn->h;
		if (x >= fw || y >= fh)
			goto clear_invalid;
		if (w > fw - x)
			w = fw - x;
		if (h > fh - y)
			h = fh - y;

		if (w > 0 && h > 0)
		{
			shim_opaque_region(gdi, x, y, w, h);
			client->framebuffer_cb(client->framebuffer_user, gdi->primary_buffer, x, y, w, h, fw,
			                       fh, gdi->stride);
		}
	}

clear_invalid:
	if (rgn)
		rgn->null = TRUE;
	gdi->primary->hdc->hwnd->ninvalid = 0;
	return TRUE;
}

static BOOL shim_desktop_resize(rdpContext* context)
{
	rdpGdi* gdi = context->gdi;
	struct rdp_shim_client* client = (struct rdp_shim_client*)context;

	if (!gdi || !gdi->primary_buffer)
		return TRUE;

	if (client->framebuffer_cb)
	{
		uint32_t w = (uint32_t)gdi->width;
		uint32_t h = (uint32_t)gdi->height;
		shim_opaque_region(gdi, 0, 0, w, h);
		client->framebuffer_cb(client->framebuffer_user, gdi->primary_buffer, 0, 0, w, h, w, h,
		                       gdi->stride);
	}

	return TRUE;
}

static BOOL shim_post_connect(freerdp* instance)
{
	rdpContext* context = instance->context;
	struct rdp_shim_client* client = (struct rdp_shim_client*)context;

	if (!gdi_init(instance, gdi_get_pixel_format(32)))
		return FALSE;

	context->update->BeginPaint = shim_begin_paint;
	context->update->EndPaint = shim_end_paint;
	context->update->DesktopResize = shim_desktop_resize;

	client->connected = 1;
	return TRUE;
}

static void shim_post_disconnect(freerdp* instance)
{
	rdpContext* context = instance->context;
	struct rdp_shim_client* client = (struct rdp_shim_client*)context;
	client->connected = 0;
}

static BOOL shim_client_new(freerdp* instance, rdpContext* context)
{
	struct rdp_shim_client* client = (struct rdp_shim_client*)context;
	(void)instance;
	client->framebuffer_cb = NULL;
	client->framebuffer_user = NULL;
	client->connected = 0;
	client->cliprdr = NULL;
	client->clipboard_cb = NULL;
	client->clipboard_user = NULL;
	client->pending_clipboard = NULL;
	InitializeCriticalSection(&client->clipboard_lock);
	client->cert_verify_cb = NULL;
	client->cert_verify_user = NULL;
	return TRUE;
}

static void shim_client_free(freerdp* instance, rdpContext* context)
{
	struct rdp_shim_client* client = (struct rdp_shim_client*)context;
	(void)instance;
	DeleteCriticalSection(&client->clipboard_lock);
}

static DWORD WINAPI shim_client_thread(LPVOID param)
{
	freerdp* instance = (freerdp*)param;
	rdpContext* context;
	BOOL status;

	status = freerdp_connect(instance);
	context = instance->context;

	if (!status)
		goto end;

	while (!freerdp_shall_disconnect_context(context))
	{
		HANDLE handles[64];
		DWORD nCount = 0;
		DWORD tmp;
		DWORD waitStatus;

		tmp = freerdp_get_event_handles(context, handles, 64);
		if (tmp == 0)
			break;
		nCount = tmp;

		waitStatus = WaitForMultipleObjects(nCount, handles, FALSE, 1000);
		if (waitStatus == WAIT_FAILED)
			break;

		if (!freerdp_check_event_handles(context))
			break;
	}

	freerdp_disconnect(instance);

end:
	ExitThread(0);
	return 0;
}

static void shim_on_channel_connected(void* context, const ChannelConnectedEventArgs* e);
static void shim_on_channel_disconnected(void* context, const ChannelDisconnectedEventArgs* e);

static int shim_client_start(rdpContext* context)
{
	struct rdp_shim_client* client = (struct rdp_shim_client*)context;

	if (!freerdp_settings_get_string(context->settings, FreeRDP_ServerHostname))
		return -1;
	if (client->context.thread)
		return -1;

	if (!freerdp_client_load_channels(context->instance))
		return -1;

	PubSub_SubscribeChannelConnected(context->pubSub, shim_on_channel_connected);
	PubSub_SubscribeChannelDisconnected(context->pubSub, shim_on_channel_disconnected);

	client->context.thread =
	    CreateThread(NULL, 0, shim_client_thread, context->instance, 0, NULL);
	if (!client->context.thread)
	{
		PubSub_UnsubscribeChannelConnected(context->pubSub, shim_on_channel_connected);
		PubSub_UnsubscribeChannelDisconnected(context->pubSub, shim_on_channel_disconnected);
		return -1;
	}

	return 0;
}

static int shim_client_stop(rdpContext* context)
{
	struct rdp_shim_client* client = (struct rdp_shim_client*)context;

	freerdp_abort_connect_context(context);

	if (client->context.thread)
	{
		WaitForSingleObject(client->context.thread, INFINITE);
		CloseHandle(client->context.thread);
		client->context.thread = NULL;
		PubSub_UnsubscribeChannelConnected(context->pubSub, shim_on_channel_connected);
		PubSub_UnsubscribeChannelDisconnected(context->pubSub, shim_on_channel_disconnected);
		gdi_free(context->instance);
	}
	return 0;
}

static BOOL shim_global_init(void)
{
	WLog_SetLogLevel(WLog_GetRoot(), WLOG_WARN);
	freerdp_register_addin_provider(freerdp_channels_load_static_addin_entry, 0);
	return TRUE;
}

static void shim_global_uninit(void)
{
}

int rdp_shim_x509_fingerprint(const uint8_t* data, size_t length, char* output, size_t output_size)
{
	static const char digits[] = "0123456789abcdef";
	unsigned char md[SHA256_DIGEST_LENGTH];
	unsigned int md_len = 0;
	BIO* bio;
	X509* cert;
	char* remaining;
	long remaining_len;
	int ok;
	if (!data || !length || length > INT_MAX || !output || output_size < SHA256_DIGEST_LENGTH * 2 + 1)
		return -1;
	bio = BIO_new_mem_buf(data, (int)length);
	if (!bio)
		return -1;
	remaining_len = BIO_get_mem_data(bio, &remaining);
	while (remaining_len > 0 && isspace((unsigned char)*remaining))
	{
		char c;
		BIO_read(bio, &c, 1);
		remaining_len = BIO_get_mem_data(bio, &remaining);
	}
	if (remaining_len < 27 || memcmp(remaining, "-----BEGIN CERTIFICATE-----", 27) != 0)
	{
		BIO_free(bio);
		return -1;
	}
	cert = PEM_read_bio_X509(bio, NULL, NULL, NULL);
	if (!cert)
	{
		BIO_free(bio);
		return -1;
	}
	ok = X509_digest(cert, EVP_sha256(), md, &md_len);
	X509_free(cert);
	if (!ok || md_len != SHA256_DIGEST_LENGTH)
	{
		BIO_free(bio);
		return -1;
	}
	for (;;)
	{
		remaining_len = BIO_get_mem_data(bio, &remaining);
		while (remaining_len > 0 && isspace((unsigned char)*remaining))
		{
			char c;
			BIO_read(bio, &c, 1);
			remaining_len = BIO_get_mem_data(bio, &remaining);
		}
		if (remaining_len == 0)
			break;
		if (remaining_len < 27 || memcmp(remaining, "-----BEGIN CERTIFICATE-----", 27) != 0 ||
		    !(cert = PEM_read_bio_X509(bio, NULL, NULL, NULL)))
		{
			BIO_free(bio);
			return -1;
		}
		X509_free(cert);
	}
	BIO_free(bio);
	for (unsigned int i = 0; i < SHA256_DIGEST_LENGTH; i++)
	{
		output[i * 2] = digits[md[i] >> 4];
		output[i * 2 + 1] = digits[md[i] & 15];
	}
	output[SHA256_DIGEST_LENGTH * 2] = '\0';
	return 0;
}

static int shim_verify_x509(freerdp* instance, const BYTE* data, size_t length,
                            const char* hostname, UINT16 port, DWORD flags)
{
	struct rdp_shim_client* client = (struct rdp_shim_client*)instance->context;
	char hex[SHA256_DIGEST_LENGTH * 2 + 1];

	if (rdp_shim_x509_fingerprint(data, length, hex, sizeof(hex)) != 0)
		return 0;
	if (!client->cert_verify_cb)
		return 0;

	return client->cert_verify_cb(client->cert_verify_user, hostname, (uint16_t)port, hex,
	                              (uint32_t)flags);
}

void rdp_shim_set_cert_verifier(rdp_shim_client* client, rdp_shim_cert_verify_cb cb, void* user)
{
	if (!client)
		return;
	client->cert_verify_cb = cb;
	client->cert_verify_user = user;
}

static size_t wchar16_len(const WCHAR* s)
{
	size_t n = 0;
	while (s && s[n])
		n++;
	return n;
}

static UINT shim_cliprdr_send_capabilities(struct rdp_shim_client* client)
{
	CLIPRDR_CAPABILITIES capabilities = { 0 };
	CLIPRDR_GENERAL_CAPABILITY_SET general = { 0 };

	if (!client->cliprdr)
		return CHANNEL_RC_OK;

	capabilities.common.msgType = CB_CLIP_CAPS;
	capabilities.cCapabilitiesSets = 1;
	capabilities.capabilitySets = (CLIPRDR_CAPABILITY_SET*)&general;
	general.capabilitySetType = CB_CAPSTYPE_GENERAL;
	general.capabilitySetLength = CB_CAPSTYPE_GENERAL_LEN;
	general.version = CB_CAPS_VERSION_1;
	general.generalFlags = 0;

	return client->cliprdr->ClientCapabilities(client->cliprdr, &capabilities);
}

static UINT shim_cliprdr_send_format_list(struct rdp_shim_client* client)
{
	CLIPRDR_FORMAT format = { CF_UNICODETEXT, NULL };
	CLIPRDR_FORMAT_LIST list = { 0 };

	if (!client->cliprdr)
		return CHANNEL_RC_OK;

	list.common.msgType = CB_FORMAT_LIST;
	list.common.msgFlags = 0;
	list.numFormats = 1;
	list.formats = &format;

	return client->cliprdr->ClientFormatList(client->cliprdr, &list);
}

static UINT shim_cliprdr_send_data_response(struct rdp_shim_client* client, const BYTE* data,
                                            UINT32 size)
{
	CLIPRDR_FORMAT_DATA_RESPONSE response = { 0 };

	if (!client->cliprdr)
		return CHANNEL_RC_OK;

	response.common.msgType = CB_FORMAT_DATA_RESPONSE;
	response.common.msgFlags = data ? CB_RESPONSE_OK : CB_RESPONSE_FAIL;
	response.common.dataLen = size;
	response.requestedFormatData = data;

	return client->cliprdr->ClientFormatDataResponse(client->cliprdr, &response);
}

static UINT shim_cliprdr_monitor_ready(CliprdrClientContext* context,
                                       const CLIPRDR_MONITOR_READY* monitorReady)
{
	struct rdp_shim_client* client = (struct rdp_shim_client*)context->custom;
	(void)monitorReady;

	shim_cliprdr_send_capabilities(client);
	shim_cliprdr_send_format_list(client);
	return CHANNEL_RC_OK;
}

static UINT shim_cliprdr_server_capabilities(CliprdrClientContext* context,
                                             const CLIPRDR_CAPABILITIES* capabilities)
{
	(void)context;
	(void)capabilities;
	return CHANNEL_RC_OK;
}

static UINT shim_cliprdr_server_format_list(CliprdrClientContext* context,
                                            const CLIPRDR_FORMAT_LIST* formatList)
{
	struct rdp_shim_client* client = (struct rdp_shim_client*)context->custom;
	UINT32 i;

	for (i = 0; formatList && i < formatList->numFormats; i++)
	{
		if (formatList->formats[i].formatId == CF_UNICODETEXT)
		{
			CLIPRDR_FORMAT_DATA_REQUEST request = { 0 };
			request.common.msgType = CB_FORMAT_DATA_REQUEST;
			request.requestedFormatId = CF_UNICODETEXT;
			if (client->cliprdr->ClientFormatDataRequest)
				return client->cliprdr->ClientFormatDataRequest(client->cliprdr, &request);
		}
	}
	return CHANNEL_RC_OK;
}

static UINT shim_cliprdr_server_format_data_request(CliprdrClientContext* context,
                                                    const CLIPRDR_FORMAT_DATA_REQUEST* req)
{
	struct rdp_shim_client* client = (struct rdp_shim_client*)context->custom;

	if (!req || req->requestedFormatId != CF_UNICODETEXT)
		return shim_cliprdr_send_data_response(client, NULL, 0);

	EnterCriticalSection(&client->clipboard_lock);
	WCHAR* pending = client->pending_clipboard;
	if (pending)
	{
		size_t wlen = wchar16_len(pending);
		UINT32 byteLen = (UINT32)((wlen + 1) * sizeof(WCHAR));
		shim_cliprdr_send_data_response(client, (const BYTE*)pending, byteLen);
	}
	else
	{
		shim_cliprdr_send_data_response(client, NULL, 0);
	}
	LeaveCriticalSection(&client->clipboard_lock);

	return CHANNEL_RC_OK;
}

static UINT shim_cliprdr_server_format_data_response(CliprdrClientContext* context,
                                                     const CLIPRDR_FORMAT_DATA_RESPONSE* resp)
{
	struct rdp_shim_client* client = (struct rdp_shim_client*)context->custom;
	size_t wlen;
	WCHAR* wcopy;
	char* utf8;
	size_t utf8len = 0;

	if (!resp || !resp->requestedFormatData || resp->common.dataLen == 0)
		return CHANNEL_RC_OK;

	wlen = resp->common.dataLen / sizeof(WCHAR);
	wcopy = (WCHAR*)calloc(wlen + 1, sizeof(WCHAR));
	if (!wcopy)
		return CHANNEL_RC_OK;

	memcpy(wcopy, resp->requestedFormatData, resp->common.dataLen);
	wcopy[wlen] = 0;

	utf8 = ConvertWCharToUtf8Alloc(wcopy, &utf8len);
	free(wcopy);
	if (!utf8)
		return CHANNEL_RC_OK;

	if (client->clipboard_cb)
		client->clipboard_cb(client->clipboard_user, utf8);
	free(utf8);
	return CHANNEL_RC_OK;
}

static void shim_on_channel_connected(void* context, const ChannelConnectedEventArgs* e)
{
	struct rdp_shim_client* client = (struct rdp_shim_client*)context;

	if (!e || !e->name)
		return;

	if (strcmp(e->name, CLIPRDR_SVC_CHANNEL_NAME) != 0)
		return;

	EnterCriticalSection(&client->clipboard_lock);
	client->cliprdr = (CliprdrClientContext*)e->pInterface;
	if (!client->cliprdr)
	{
		LeaveCriticalSection(&client->clipboard_lock);
		return;
	}

	client->cliprdr->custom = client;
	client->cliprdr->MonitorReady = shim_cliprdr_monitor_ready;
	client->cliprdr->ServerCapabilities = shim_cliprdr_server_capabilities;
	client->cliprdr->ServerFormatList = shim_cliprdr_server_format_list;
	client->cliprdr->ServerFormatDataRequest = shim_cliprdr_server_format_data_request;
	client->cliprdr->ServerFormatDataResponse = shim_cliprdr_server_format_data_response;
	LeaveCriticalSection(&client->clipboard_lock);
}

static void shim_on_channel_disconnected(void* context, const ChannelDisconnectedEventArgs* e)
{
	struct rdp_shim_client* client = (struct rdp_shim_client*)context;
	if (!e || !e->name || strcmp(e->name, CLIPRDR_SVC_CHANNEL_NAME) != 0)
		return;
	EnterCriticalSection(&client->clipboard_lock);
	if (client->cliprdr == e->pInterface)
		client->cliprdr = NULL;
	LeaveCriticalSection(&client->clipboard_lock);
}

rdp_shim_client* rdp_shim_create(void)
{
	RDP_CLIENT_ENTRY_POINTS entryPoints = { 0 };
	rdpContext* context = NULL;

	entryPoints.Size = sizeof(entryPoints);
	entryPoints.Version = RDP_CLIENT_INTERFACE_VERSION;
	entryPoints.settings = freerdp_settings_new(0);
	if (!entryPoints.settings)
		return NULL;

	entryPoints.ContextSize = sizeof(struct rdp_shim_client);
	entryPoints.GlobalInit = shim_global_init;
	entryPoints.GlobalUninit = shim_global_uninit;
	entryPoints.ClientNew = shim_client_new;
	entryPoints.ClientFree = shim_client_free;
	entryPoints.ClientStart = shim_client_start;
	entryPoints.ClientStop = shim_client_stop;

	context = freerdp_client_context_new(&entryPoints);
	if (!context)
	{
		freerdp_settings_free(entryPoints.settings);
		return NULL;
	}

	context->instance->PostConnect = shim_post_connect;
	context->instance->PostDisconnect = shim_post_disconnect;
	context->instance->VerifyX509Certificate = shim_verify_x509;

	return (rdp_shim_client*)context;
}

void rdp_shim_destroy(rdp_shim_client* client)
{
	rdpContext* context;

	if (!client)
		return;

	context = &client->context.context;

	if (client->context.thread)
		freerdp_client_stop(context);

	free(client->pending_clipboard);
	client->pending_clipboard = NULL;

	freerdp_client_context_free(context);
}

int rdp_shim_connect(rdp_shim_client* client, const char* host, uint16_t port,
                     const char* username, const char* password, uint32_t width,
                     uint32_t height)
{
	if (!client || client->context.thread || !host)
		return -1;
	rdpContext* context = &client->context.context;
	rdpSettings* settings = context->settings;

	freerdp_settings_set_string(settings, FreeRDP_ServerHostname, host);
	if (username)
		freerdp_settings_set_string(settings, FreeRDP_Username, username);
	if (password)
		freerdp_settings_set_string(settings, FreeRDP_Password, password);
	freerdp_settings_set_uint32(settings, FreeRDP_DesktopWidth, width);
	freerdp_settings_set_uint32(settings, FreeRDP_DesktopHeight, height);
	freerdp_settings_set_uint32(settings, FreeRDP_ColorDepth, 32);
	if (port)
		freerdp_settings_set_uint32(settings, FreeRDP_ServerPort, port);

	{
		const char* channels[] = { "cliprdr" };
		freerdp_client_add_static_channel(settings, 1, channels);
	}
	{
		const char* rdpsnd[] = { "rdpsnd", "sys:pulse" };
		freerdp_client_add_static_channel(settings, 2, rdpsnd);
	}

	return freerdp_client_start(context);
}

int rdp_shim_disconnect(rdp_shim_client* client)
{
	if (!client)
		return -1;

	return freerdp_client_stop(&client->context.context);
}

int rdp_shim_is_connected(rdp_shim_client* client)
{
	if (!client)
		return 0;

	return client->connected ? 1 : 0;
}

void rdp_shim_set_framebuffer_callback(rdp_shim_client* client, rdp_shim_framebuffer_cb cb,
                                       void* user)
{
	if (!client)
		return;

	client->framebuffer_cb = cb;
	client->framebuffer_user = user;
}

int rdp_shim_send_mouse_event(rdp_shim_client* client, uint16_t flags, uint16_t x, uint16_t y)
{
	if (!client || !client->context.context.input)
		return -1;

	return freerdp_input_send_mouse_event(client->context.context.input, flags, x, y) ? 0 : -1;
}

int rdp_shim_send_keyboard_event(rdp_shim_client* client, uint16_t flags, uint8_t scancode)
{
	if (!client || !client->context.context.input)
		return -1;

	return freerdp_input_send_keyboard_event(client->context.context.input, flags, scancode) ? 0 : -1;
}

int rdp_shim_send_unicode(rdp_shim_client* client, uint16_t code)
{
	if (!client || !client->context.context.input)
		return -1;

	if (!freerdp_input_send_unicode_keyboard_event(client->context.context.input, 0, code))
		return -1;
	return freerdp_input_send_unicode_keyboard_event(client->context.context.input, KBD_FLAGS_RELEASE, code) ? 0 : -1;
}

void rdp_shim_set_clipboard_callback(rdp_shim_client* client, rdp_shim_clipboard_cb cb, void* user)
{
	if (!client)
		return;

	client->clipboard_cb = cb;
	client->clipboard_user = user;
}

int rdp_shim_set_clipboard_text(rdp_shim_client* client, const char* utf8)
{
	int result;
	if (!client)
		return -1;

	EnterCriticalSection(&client->clipboard_lock);
	free(client->pending_clipboard);
	client->pending_clipboard = NULL;
	if (utf8)
	{
		size_t wlen = 0;
		client->pending_clipboard = ConvertUtf8ToWCharAlloc(utf8, &wlen);
	}

	if (client->cliprdr)
		shim_cliprdr_send_format_list(client);
	result = client->pending_clipboard ? 0 : -1;
	LeaveCriticalSection(&client->clipboard_lock);
	return result;
}
