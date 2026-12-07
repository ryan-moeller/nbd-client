/*
 * Copyright (c) 2016-2026 Ryan Moeller
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/endian.h>
#include <sys/socket.h>
#include <sys/syslimits.h>
#include <assert.h>
#include <errno.h>
#include <netdb.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include <libcasper.h>
#include <casper/cap_net.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>

#ifdef WITH_OPENSSL
#include <openssl/err.h>
#include <openssl/ssl.h>
#endif

#include "check.h"
#include "nbd-client.h"
#include "nbd-protocol.h"

#define NBD_CLIENT_TIMEOUT 8
#define NBD_REPLY_QUEUE_TIMEOUT 1

struct nbd_client {
	int sock;
	unsigned sndbuf;
	unsigned rcvbuf;
	size_t reply_length_limit;
	uint16_t handshake_flags;
	uint16_t transmission_flags;
	uint32_t minimum_blocksize;
	uint32_t preferred_blocksize;
	uint32_t maximum_payload;
	uint64_t size;
	const char *host;
#ifdef WITH_OPENSSL
	SSL_CTX *ssl_ctx;
	SSL *ssl;
#endif
	ssize_t (*send)(struct nbd_client *, const void *, size_t);
	ssize_t (*recv)(struct nbd_client *, void *, size_t);
	/*
	 * The fields above are read-only during the transmission phase.  Align
	 * the atomic below to a different cache line so it does not evict the
	 * rest of the fields when accessed.
	 */
	_Atomic(bool) disconnect __aligned(CACHE_LINE_SIZE);
};

struct nbd_client *
nbd_client_alloc(void)
{
	struct nbd_client *client;

	client = calloc(1, sizeof(*client));
	if (client == NULL) {
		assert(errno == ENOMEM);
		syslog(LOG_ERR, "%s: failed to allocate nbd client: %m",
		    __func__);
	}
	return (client);
}

#ifndef NBD_REPLY_LENGTH_LIMIT
#define NBD_REPLY_LENGTH_LIMIT  (4 * getpagesize()) /* arbitrary safeguard */
#endif

void
nbd_client_init(struct nbd_client *client, unsigned sndbuf, unsigned rcvbuf)
{
	assert(sndbuf != 0);
	assert(rcvbuf != 0);
	client->sock = -1;
	client->sndbuf = sndbuf;
	client->rcvbuf = rcvbuf;
	client->reply_length_limit = NBD_REPLY_LENGTH_LIMIT;
}

#ifdef WITH_OPENSSL
void
nbd_client_tls_init(struct nbd_client *client, SSL_CTX *ssl_ctx)
{
	client->ssl_ctx = ssl_ctx;
}
#endif

void
nbd_client_free(struct nbd_client *client)
{
#ifdef WITH_OPENSSL
	SSL_free(client->ssl);
#endif
	free(__DECONST(char *, client->host));
	free(client);
}

static ssize_t
nbd_client_send_sys(struct nbd_client *client, const void *buf, size_t len)
{
	return (send(client->sock, buf, len, 0));
}

static ssize_t
nbd_client_recv_sys(struct nbd_client *client, void *buf, size_t len)
{
	return (recv(client->sock, buf, len, MSG_WAITALL));
}

static int
nbd_client_socket(struct nbd_client *client, const char *host,
    struct addrinfo *ai)
{
	const int on = 1;
	int size, sock;

	sock = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
	if (sock == FAILURE) {
		syslog(LOG_ERR, "%s: failed to create socket: %m", __func__);
		return (FAILURE);
	}
	if (setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on))
	    == FAILURE) {
		syslog(LOG_ERR,
		    "%s: failed to set socket option SO_NOSIGPIPE: %m",
		    __func__);
		close(sock);
		return (FAILURE);
	}
	if (ai->ai_family != AF_UNIX) {
		if (setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on))
		    == FAILURE) {
			syslog(LOG_ERR,
			    "%s: failed to set socket option TCP_NODELAY: %m",
			    __func__);
			close(sock);
			return (FAILURE);
		}
		if (setsockopt(sock, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on))
		    == FAILURE) {
			syslog(LOG_ERR,
			    "%s: failed to set socket option SO_KEEPALIVE: %m",
			    __func__);
			close(sock);
			return (FAILURE);
		}

		size = client->sndbuf;
		if (setsockopt(sock, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size))
		    == FAILURE) {
			syslog(LOG_ERR,
			    "%s: failed to set socket option SO_SNDBUF: %m",
			    __func__);
			close(sock);
			return (FAILURE);
		}

		size = client->rcvbuf;
		if (setsockopt(sock, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size))
		    == FAILURE) {
			syslog(LOG_ERR,
			    "%s: failed to set socket option SO_RCVBUF: %m",
			    __func__);
			close(sock);
			return (FAILURE);
		}
	}
	client->sock = sock;
	if (client->host != NULL)
		free(__DECONST(char *, client->host));
	if (ai->ai_canonname != NULL)
		host = ai->ai_canonname;
	client->host = strdup(host);
	assert(client->host != NULL);
	client->send = nbd_client_send_sys;
	client->recv = nbd_client_recv_sys;
	atomic_store(&client->disconnect, false);
	return (SUCCESS);
}

static int
nbd_client_send(struct nbd_client *client, const void *buf, size_t len)
{
	while (len > 0) {
		ssize_t n = client->send(client, buf, len);
		if (n > 0) {
			buf += n;
			len -= n;
		} else if (n == 0) {
			syslog(LOG_ERR, "%s: connection closed", __func__);
			return (FAILURE);
		} else if (errno != EINTR) {
			syslog(LOG_ERR, "%s: connection failed: %m", __func__);
			return (FAILURE);
		}
	}
	return (SUCCESS);
}

static int
nbd_client_recv(struct nbd_client *client, void *buf, size_t len)
{
	while (len > 0) {
		ssize_t n = client->recv(client, buf, len);
		if (atomic_load(&client->disconnect))
			return (FAILURE);
		if (n > 0) {
			buf += n;
			len -= n;
		} else if (n == 0) {
			syslog(LOG_ERR, "%s: connection closed", __func__);
			return (FAILURE);
		} else if (errno != EINTR) {
			syslog(LOG_ERR, "%s: connection failed: %m", __func__);
			return (FAILURE);
		}
	}
	return (SUCCESS);
}

void
nbd_client_close(struct nbd_client *client)
{
	if (client->sock == -1)
		return;
	close(client->sock);
	client->sock = -1;
}

int
nbd_client_rights_limit(struct nbd_client *client)
{
	cap_rights_t rights;

	cap_rights_init(&rights, CAP_SEND, CAP_RECV, CAP_SHUTDOWN);
	if (cap_rights_limit(client->sock, &rights) == FAILURE) {
		syslog(LOG_ERR, "%s: failed to limit capabilities: %m",
		    __func__);
		return (FAILURE);
	}
	return (SUCCESS);
}

uint64_t
nbd_client_get_size(struct nbd_client *client)
{
	return (client->size);
}

uint16_t
nbd_client_get_transmission_flags(struct nbd_client *client)
{
	return (client->transmission_flags);
}

void
nbd_client_get_block_sizes(struct nbd_client *client, uint32_t *minbs,
    uint32_t *prefbs, uint32_t *maxpl)
{
	if (minbs != NULL)
		*minbs = client->minimum_blocksize;
	if (prefbs != NULL)
		*prefbs = client->preferred_blocksize;
	if (maxpl != NULL)
		*maxpl = client->maximum_payload;
}

bool
nbd_client_get_disconnect(struct nbd_client *client)
{
	return (atomic_load(&client->disconnect));
}

void
nbd_client_set_disconnect(struct nbd_client *client, bool disconnect)
{
	atomic_store(&client->disconnect, disconnect);
}

void
nbd_client_disable_trim(struct nbd_client *client)
{
	client->transmission_flags &= ~NBD_FLAG_SEND_TRIM;
}

struct addrinfo *
nbd_client_connect(struct nbd_client *client, cap_channel_t *capnet,
    const char *host, struct addrinfo *ai)
{
	for (; ai != NULL; ai = ai->ai_next) {
		if (nbd_client_socket(client, host, ai) == FAILURE)
			continue;
		if (cap_connect(capnet, client->sock, ai->ai_addr,
		    ai->ai_addrlen) == FAILURE) {
			nbd_client_close(client);
			continue;
		}
		break;
	}
	if (ai == NULL)
		syslog(LOG_ERR,
		    "%s: failed to connect to remote server (%s): %m",
		    __func__, host);
	return (ai);
}

void
nbd_client_shutdown(struct nbd_client *client)
{
	shutdown(client->sock, SHUT_RDWR);
}

static inline const char *
nbd_client_hflag_string(uint16_t flag)
{
	switch (flag) {
#define CASE_MESSAGE(c) case NBD_FLAG_ ## c: return (#c)
	CASE_MESSAGE(FIXED_NEWSTYLE);
	CASE_MESSAGE(NO_ZEROES);
#undef CASE_MESSAGE
	default: return (NULL);
	}
}

static inline char const *
nbd_client_tflag_string(uint16_t flag)
{
	switch (flag) {
#define CASE_MESSAGE(c) case NBD_FLAG_ ## c: return (#c)
	CASE_MESSAGE(HAS_FLAGS);
	CASE_MESSAGE(READ_ONLY);
	CASE_MESSAGE(SEND_FLUSH);
	CASE_MESSAGE(SEND_FUA);
	CASE_MESSAGE(ROTATIONAL);
	CASE_MESSAGE(SEND_TRIM);
	CASE_MESSAGE(SEND_WRITE_ZEROES);
	CASE_MESSAGE(SEND_DF);
	CASE_MESSAGE(CAN_MULTI_CONN);
	CASE_MESSAGE(SEND_RESIZE);
	CASE_MESSAGE(SEND_CACHE);
	CASE_MESSAGE(SEND_FAST_ZERO);
	CASE_MESSAGE(BLOCK_STATUS_PAYLOAD);
#undef CASE_MESSAGE
	default: return (NULL);
	}
}

static inline void
nbd_client_dump(struct nbd_client *client)
{
	const uint16_t hflags[] = {
		NBD_FLAG_FIXED_NEWSTYLE, NBD_FLAG_NO_ZEROES,
	};
	const uint16_t tflags[] = {
		NBD_FLAG_HAS_FLAGS, NBD_FLAG_READ_ONLY, NBD_FLAG_SEND_FLUSH,
		NBD_FLAG_SEND_FUA, NBD_FLAG_ROTATIONAL, NBD_FLAG_SEND_TRIM,
		NBD_FLAG_SEND_WRITE_ZEROES, NBD_FLAG_SEND_DF,
		NBD_FLAG_CAN_MULTI_CONN, NBD_FLAG_SEND_RESIZE,
		NBD_FLAG_SEND_CACHE, NBD_FLAG_SEND_FAST_ZERO,
		NBD_FLAG_BLOCK_STATUS_PAYLOAD,
	};
	char flags_string[256], *curflag;

	syslog(LOG_DEBUG, "\tsock: %d", client->sock);
	syslog(LOG_DEBUG, "\tsndbuf: %u", client->sndbuf);
	syslog(LOG_DEBUG, "\trcvbuf: %u", client->rcvbuf);
	syslog(LOG_DEBUG, "\treply_length_limit: %zu",
	    client->reply_length_limit);
	syslog(LOG_DEBUG, "\tdisconnect: %s",
	    atomic_load(&client->disconnect) ? "true" : "false");
	curflag = flags_string;
	curflag[0] = '\0';
	for (int i = 0; i < nitems(hflags); i++) {
		char number[sizeof("0xXXXX")];
		char const *name;
		size_t len;
		uint16_t flag;

		flag = hflags[i];
		name = nbd_client_hflag_string(flag);
		if (name == NULL) {
			snprintf(number, sizeof(number), "%#x", flag);
			name = number;
		}
		len = strlen(name) + 1;
		assert(curflag + len + 1 - flags_string < sizeof(flags_string));

		if ((client->handshake_flags & flag) != 0) {
			sprintf(curflag, "%s,", name);
			curflag += len;
		}
	}
	if (curflag != flags_string)
		*(curflag - 1) = '\0';
	syslog(LOG_DEBUG, "\thandshake_flags: %#06x <%s>",
	    client->handshake_flags, flags_string);
	curflag = flags_string;
	curflag[0] = '\0';
	for (int i = 0; i < nitems(tflags); i++) {
		char number[sizeof("0xXXXX")];
		char const *name;
		size_t len;
		uint16_t flag;

		flag = tflags[i];
		name = nbd_client_tflag_string(flag);
		if (name == NULL) {
			snprintf(number, sizeof(number), "%#x", flag);
			name = number;
		}
		len = strlen(name) + 1;
		assert(curflag + len + 1 - flags_string < sizeof(flags_string));

		if ((client->transmission_flags & flag) != 0) {
			sprintf(curflag, "%s,", name);
			curflag += len;
		}
	}
	if (curflag != flags_string)
		*(curflag - 1) = '\0';
	syslog(LOG_DEBUG, "\ttransmission_flags: %#06x <%s>",
	    client->transmission_flags, flags_string);
	syslog(LOG_DEBUG, "\tminimum_blocksize: %u", client->minimum_blocksize);
	syslog(LOG_DEBUG, "\tpreferred_blocksize: %u",
	    client->preferred_blocksize);
	syslog(LOG_DEBUG, "\tmaximum_payload: %u", client->maximum_payload);
	syslog(LOG_DEBUG, "\tsize: %lu", client->size);
	syslog(LOG_DEBUG, "\thost: %s", client->host);
}

static inline void
nbd_oldstyle_negotiation_ntoh(struct nbd_oldstyle_negotiation *handshake)
{
	handshake->size = be64toh(handshake->size);
	handshake->global_flags = be16toh(handshake->global_flags);
	handshake->export_flags = be16toh(handshake->export_flags);
}

#define EXPORT_FLAGS_VALID(flags) ((flags & NBD_FLAG_HAS_FLAGS) != 0)

static inline bool
nbd_oldstyle_negotiation_is_valid(struct nbd_oldstyle_negotiation *handshake)
{
	if (!EXPORT_FLAGS_VALID(handshake->export_flags)) {
		syslog(LOG_ERR,
		    "%s: invalid export_flags: %#06x (expected low bit set)",
		    __func__, handshake->export_flags);
		return (false);
	}
	return (true);
}

static inline void
nbd_oldstyle_negotiation_dump(struct nbd_oldstyle_negotiation *handshake)
{
	uint16_t export_flags = handshake->export_flags;

	syslog(LOG_DEBUG, "\tsize: %lu", handshake->size);
	syslog(LOG_DEBUG, "\tglobal_flags: %#06x", handshake->global_flags);
	syslog(LOG_DEBUG, "\texport_flags: %#06x%s", export_flags,
	    EXPORT_FLAGS_VALID(export_flags) ? "" : " (invalid)");
}

static int
nbd_client_oldstyle_handshake(struct nbd_client *client)
{
	struct nbd_oldstyle_negotiation handshake;

	if (nbd_client_recv(client, &handshake, sizeof(handshake)) == FAILURE)
		return (FAILURE);
	nbd_oldstyle_negotiation_ntoh(&handshake);
	if (!nbd_oldstyle_negotiation_is_valid(&handshake)) {
		syslog(LOG_ERR, "%s: invalid handshake", __func__);
		nbd_oldstyle_negotiation_dump(&handshake);
		return (FAILURE);
	}
	client->size = handshake.size;
	client->handshake_flags = handshake.global_flags;
	client->transmission_flags = handshake.export_flags;
	return (SUCCESS);
}

static inline void
nbd_newstyle_negotiation_ntoh(struct nbd_newstyle_negotiation *handshake)
{
	handshake->handshake_flags = be16toh(handshake->handshake_flags);
}

#define VALID_NEWSTYLE_FLAGS (NBD_FLAG_FIXED_NEWSTYLE|NBD_FLAG_NO_ZEROES)

#define HANDSHAKE_FLAGS_VALID(flags) ((flags & ~VALID_NEWSTYLE_FLAGS) == 0)

static inline bool
nbd_newstyle_negotiation_is_valid(struct nbd_newstyle_negotiation *handshake)
{
	uint16_t flags = handshake->handshake_flags;

	if (!HANDSHAKE_FLAGS_VALID(flags))
		syslog(LOG_ERR, "%s: ignoring unknown handshake flags: %#06x",
		    __func__, flags);
	if (!(flags & NBD_FLAG_FIXED_NEWSTYLE)) {
		syslog(LOG_ERR, "%s: this server does not support the fixed "
		    "newstyle protocol", __func__);
		return (false);
	}
	return (true);
}

static inline void
nbd_newstyle_negotiation_dump(struct nbd_newstyle_negotiation *handshake)
{
	uint16_t flags = handshake->handshake_flags;

	syslog(LOG_DEBUG, "\thandshake_flags: %#06x%s", flags,
	    HANDSHAKE_FLAGS_VALID(flags) ? "" : " (invalid)");
}

static inline void
nbd_client_flags_set_client_flags(struct nbd_client_flags *client_flags,
    uint32_t flags)
{
	client_flags->client_flags = htobe32(flags);
}

/*
 * Client handshake
 *
 * If the client and server agree not to send the reserved portion of the
 * EXPORT_NAME option reply, 1 is returned, otherwise 0.
 *
 * Returns -1 if an error is encountered.
 */
static int
nbd_client_newstyle_handshake(struct nbd_client *client)
{
	struct nbd_newstyle_negotiation handshake;
	struct nbd_client_flags response;
	uint32_t client_flags;

	if (nbd_client_recv(client, &handshake, sizeof(handshake)) == FAILURE)
		return (FAILURE);
	nbd_newstyle_negotiation_ntoh(&handshake);
	if (!nbd_newstyle_negotiation_is_valid(&handshake)) {
		syslog(LOG_ERR, "%s: invalid handshake", __func__);
		nbd_newstyle_negotiation_dump(&handshake);
		return (FAILURE);
	}
	client_flags = NBD_CLIENT_FLAG_FIXED_NEWSTYLE;
	if (handshake.handshake_flags & NBD_FLAG_NO_ZEROES)
		client_flags |= NBD_CLIENT_FLAG_NO_ZEROES;
	nbd_client_flags_set_client_flags(&response, client_flags);
	if (nbd_client_send(client, &response, sizeof(response)) == FAILURE)
		return (FAILURE);
	client->handshake_flags = handshake.handshake_flags;
	return (SUCCESS);
}

static inline void
nbd_option_init(struct nbd_option *option)
{
	memset(option, 0, sizeof(*option));
	option->magic = htobe64(NBD_OPTION_MAGIC);
}

static inline void
nbd_option_set_option(struct nbd_option *option, uint32_t opt)
{
	option->option = htobe32(opt);
}

static inline void
nbd_option_set_length(struct nbd_option *option, uint32_t length)
{
	option->length = htobe32(length);
}

static int
nbd_client_send_option(struct nbd_client *client, struct nbd_option *option,
    size_t length, const uint8_t *data)
{
	if (nbd_client_send(client, option, sizeof(*option)) == FAILURE)
		return (FAILURE);
	if (length == 0)
		return (SUCCESS);
	assert(data != NULL);
	return (nbd_client_send(client, data, length));
}

static inline void
nbd_option_reply_ntoh(struct nbd_option_reply *reply)
{
	reply->magic = be64toh(reply->magic);
	reply->option = be32toh(reply->option);
	reply->type = be32toh(reply->type);
	reply->length = be32toh(reply->length);
}

static inline bool
nbd_option_reply_is_valid(struct nbd_option_reply *reply,
    struct nbd_option *option)
{
	uint32_t opt;

	opt = be32toh(option->option);
	assert(opt != NBD_OPTION_EXPORT_NAME);
	if (reply->magic != NBD_OPTION_REPLY_MAGIC) {
		syslog(LOG_ERR,
		    "%s: invalid magic: %#018lx (expected %#018lx)",
		    __func__, reply->magic, NBD_OPTION_REPLY_MAGIC);
		return (false);
	}
	if (reply->option != opt) {
		syslog(LOG_ERR,
		    "%s: unexpected option: %#010x (expected %#010x)",
		    __func__, reply->option, opt);
		return (false);
	}
	return (true);
}

static inline const char *
nbd_option_reply_option_string(struct nbd_option_reply *reply)
{
	switch (reply->option) {
#define CASE_MESSAGE(c) case c: return (#c)
	CASE_MESSAGE(NBD_OPTION_EXPORT_NAME);
	CASE_MESSAGE(NBD_OPTION_ABORT);
	CASE_MESSAGE(NBD_OPTION_LIST);
	CASE_MESSAGE(NBD_OPTION_PEEK_EXPORT);
	CASE_MESSAGE(NBD_OPTION_STARTTLS);
	CASE_MESSAGE(NBD_OPTION_INFO);
	CASE_MESSAGE(NBD_OPTION_GO);
	CASE_MESSAGE(NBD_OPTION_STRUCTURED_REPLY);
	CASE_MESSAGE(NBD_OPTION_BLOCK_SIZE);
#undef CASE_MESSAGE
	default: return (NULL);
	}
}

static inline const char *
nbd_option_reply_type_string(struct nbd_option_reply *reply)
{
	switch (reply->type) {
#define CASE_MESSAGE(c) case c: return (#c)
	CASE_MESSAGE(NBD_REPLY_ACK);
	CASE_MESSAGE(NBD_REPLY_SERVER);
	CASE_MESSAGE(NBD_REPLY_INFO);
	CASE_MESSAGE(NBD_REPLY_ERROR_UNSUPPORTED);
	CASE_MESSAGE(NBD_REPLY_ERROR_POLICY);
	CASE_MESSAGE(NBD_REPLY_ERROR_INVALID);
	CASE_MESSAGE(NBD_REPLY_ERROR_PLATFORM);
	CASE_MESSAGE(NBD_REPLY_ERROR_TLS_REQUIRED);
	CASE_MESSAGE(NBD_REPLY_ERROR_UNKNOWN);
	CASE_MESSAGE(NBD_REPLY_ERROR_SHUTDOWN);
	CASE_MESSAGE(NBD_REPLY_ERROR_BLOCK_SIZE_REQD);
#undef CASE_MESSAGE
	default: return (NULL);
	}
}

static inline void
nbd_option_reply_dump(struct nbd_option_reply *reply)
{
	const char *option = nbd_option_reply_option_string(reply);
	const char *type = nbd_option_reply_type_string(reply);

	syslog(LOG_DEBUG, "\tmagic: %#018lx", reply->magic);
	if (option == NULL)
		syslog(LOG_DEBUG, "\toption: [unknown] %#010x (%d)",
		    reply->option, reply->option);
	else
		syslog(LOG_DEBUG, "\toption: %s", option);
	if (type == NULL)
		syslog(LOG_DEBUG, "\ttype: [unknown] %#010x (%d)",
		    reply->type, reply->type);
	else
		syslog(LOG_DEBUG, "\ttype: %s", type);
	syslog(LOG_DEBUG, "\tlength: %u", reply->length);
}

static inline bool
nbd_option_reply_length_is_valid(struct nbd_option_reply *reply,
    uint32_t expected)
{
	if (reply->length != expected) {
		syslog(LOG_ERR, "%s: invalid length: %u (expected %u)",
		    __func__, reply->length, expected);
		nbd_option_reply_dump(reply);
		return (false);
	}
	return (true);
}

static int
nbd_client_recv_option_reply(struct nbd_client *client,
    struct nbd_option *option, struct nbd_option_reply *reply,
    size_t datalen, uint8_t *data)
{
	size_t recvlen;

	if (nbd_client_recv(client, reply, sizeof(*reply)) == FAILURE)
		return (FAILURE);
	nbd_option_reply_ntoh(reply);
	if (!nbd_option_reply_is_valid(reply, option)) {
		syslog(LOG_ERR, "%s: invalid option reply", __func__);
		nbd_option_reply_dump(reply);
		return (FAILURE);
	}
	if (reply->length == 0)
		return (SUCCESS);
	if (datalen == 0)
		return (MOREDATA);
	assert(data != NULL);
	recvlen = MIN(reply->length, datalen);
	if (nbd_client_recv(client, data, recvlen) == FAILURE)
		return (FAILURE);
	if (reply->length > datalen)
		return (MOREDATA);
	return (SUCCESS);
}

#ifdef WITH_OPENSSL
static int
log_tls_error_cb(const char *str, size_t len, void *u)
{
	syslog(LOG_ERR, "%s: %.*s", (const char *)u, (int)len, str);
	return (1);
}

#define tls_error(client, ret) ({			\
	int error = errno;				\
	ssize_t result = -1;				\
							\
	switch (SSL_get_error((client)->ssl, (ret))) {	\
	case SSL_ERROR_ZERO_RETURN:			\
		result = 0;				\
		break;					\
	case SSL_ERROR_WANT_READ:			\
	case SSL_ERROR_WANT_WRITE:			\
		errno = EINTR;				\
		break;					\
	case SSL_ERROR_SYSCALL:				\
		if (error != 0) {			\
			errno = error;			\
			break;				\
		}					\
		[[fallthrough]];			\
	default:					\
		ERR_print_errors_cb(log_tls_error_cb,	\
		    __DECONST(char *, __func__));	\
		errno = EIO;				\
		break;					\
	}						\
	result;						\
})

static ssize_t
nbd_client_send_tls(struct nbd_client *client, const void *buf, size_t len)
{
	size_t amount;
	int ret;

	errno = 0;
	ERR_clear_error();
	if ((ret = SSL_write_ex(client->ssl, buf, len, &amount)) != 1)
		return (tls_error(client, ret));
	return (amount);
}

static ssize_t
nbd_client_recv_tls(struct nbd_client *client, void *buf, size_t len)
{
	size_t amount;
	int ret;

	errno = 0;
	ERR_clear_error();
	if ((ret = SSL_read_ex(client->ssl, buf, len, &amount)) != 1)
		return (tls_error(client, ret));
	return (amount);
}

static int
nbd_client_starttls(struct nbd_client *client)
{
	struct nbd_option option;
	struct nbd_option_reply reply;
	SSL *ssl;

	nbd_option_init(&option);
	nbd_option_set_option(&option, NBD_OPTION_STARTTLS);
	if (nbd_client_send_option(client, &option, 0, NULL)
	    == FAILURE) {
		syslog(LOG_ERR, "%s: sending STARTTLS option failed", __func__);
		return (FAILURE);
	}
	if (nbd_client_recv_option_reply(client, &option, &reply, 0, NULL)
	    == FAILURE) {
		syslog(LOG_ERR, "%s: receiving STARTTLS option reply failed",
		    __func__);
		return (FAILURE);
	}
	/* TODO: check for error, receive error string */
	if (reply.type != NBD_REPLY_ACK) {
		syslog(LOG_ERR, "%s: server does not support TLS", __func__);
		return (FAILURE);
	}
	if (!nbd_option_reply_length_is_valid(&reply, 0))
		return (FAILURE);
	ssl = SSL_new(client->ssl_ctx);
	if (ssl == NULL) {
		ERR_print_errors_cb(log_tls_error_cb,
		    __DECONST(char *, __func__));
		syslog(LOG_ERR, "%s: SSL_new failed", __func__);
		return (FAILURE);
	}
	if (SSL_set_tlsext_host_name(ssl, client->host) != 1) {
		ERR_print_errors_cb(log_tls_error_cb,
		    __DECONST(char *, __func__));
		SSL_free(ssl);
		syslog(LOG_ERR, "%s: failed to set TLS server name", __func__);
		return (FAILURE);
	}
	if (SSL_set_fd(ssl, client->sock) != 1) {
		ERR_print_errors_cb(log_tls_error_cb,
		    __DECONST(char *, __func__));
		SSL_free(ssl);
		syslog(LOG_ERR, "%s: failed to set TLS socket file descriptor",
		    __func__);
		return (FAILURE);
	}
	if (SSL_connect(ssl) != 1) {
		ERR_print_errors_cb(log_tls_error_cb,
		    __DECONST(char *, __func__));
		SSL_free(ssl);
		syslog(LOG_ERR, "%s: TLS handshake failed", __func__);
		return (FAILURE);
	}
	SSL_free(client->ssl); /* for reconnects */
	client->ssl = ssl;
	client->send = nbd_client_send_tls;
	client->recv = nbd_client_recv_tls;
	return (SUCCESS);
}
#endif

static inline void
nbd_export_info_ntoh(struct nbd_export_info *info)
{
	info->size = be64toh(info->size);
	info->transmission_flags = be16toh(info->transmission_flags);
}

static int
nbd_client_recv_export_info(struct nbd_client *client,
    struct nbd_export_info *info)
{
	static const size_t SHORT_INFO_LEN =
	    sizeof(*info) - sizeof(info->reserved);

	if (nbd_client_recv(client, info, SHORT_INFO_LEN) == FAILURE)
		return (FAILURE);
	nbd_export_info_ntoh(info);
	client->size = info->size;
	client->transmission_flags = info->transmission_flags;
	if ((client->handshake_flags & NBD_FLAG_NO_ZEROES) != 0)
		return (SUCCESS);
	return (nbd_client_recv(client, info->reserved,
	    sizeof(info->reserved)));
}

static int
nbd_client_negotiate_fallback(struct nbd_client *client,
    const char *name)
{
	struct nbd_option option;
	struct nbd_export_info info;
	size_t namelen;

	namelen = strlen(name);
	nbd_option_init(&option);
	nbd_option_set_option(&option, NBD_OPTION_EXPORT_NAME);
	nbd_option_set_length(&option, namelen);
	if (nbd_client_send_option(client, &option, namelen,
	    (const uint8_t *)name) == FAILURE) {
		syslog(LOG_ERR, "%s: sending option EXPORT_NAME failed",
		    __func__);
		return (FAILURE);
	}
	if (nbd_client_recv_export_info(client, &info) == FAILURE) {
		syslog(LOG_ERR, "%s: receiving export info failed",
		    __func__);
		return (FAILURE);
	}
	return (SUCCESS);
}

static inline void
nbd_info_type_ntoh(uint16_t *type)
{
	*type = be16toh(*type);
}

static inline void
nbd_info_export_ntoh(struct nbd_info_export *info)
{
	/* type was already swapped */
	info->size = be64toh(info->size);
	info->transmission_flags = be16toh(info->transmission_flags);
}

static inline void
nbd_info_block_size_ntoh(struct nbd_info_block_size *info)
{
	/* type was already swapped */
	info->minimum_blocksize = be32toh(info->minimum_blocksize);
	info->preferred_blocksize = be32toh(info->preferred_blocksize);
	info->maximum_payload = be32toh(info->maximum_payload);
}

static int
nbd_client_negotiate_options_fixed_newstyle(struct nbd_client *client,
    const char *name)
{
	struct nbd_option option;
	struct nbd_info_export export_info;
	struct nbd_info_name name_info;
	struct nbd_info_block_size blocksize_info;
	const uint16_t info_requests[] = {
		htobe16(NBD_INFO_EXPORT),
		htobe16(NBD_INFO_BLOCK_SIZE),
	};
	uint32_t namelen = strlen(name);
	uint32_t be_namelen = htobe32(namelen);
	uint16_t n_info_requests = nitems(info_requests);
	uint16_t be_n_info_requests = htobe16(n_info_requests);
	size_t buflen = sizeof(be_namelen) + namelen +
	    sizeof(be_n_info_requests) +
	    sizeof(info_requests[0]) * n_info_requests;
	uint8_t *buf, *p;

	p = buf = malloc(buflen);
	assert(buf != NULL);
	p = mempcpy(p, &be_namelen, sizeof(be_namelen));
	p = mempcpy(p, name, namelen);
	p = mempcpy(p, &be_n_info_requests, sizeof(be_n_info_requests));
	memcpy(p, info_requests, sizeof(info_requests));
	nbd_option_init(&option);
	nbd_option_set_option(&option, NBD_OPTION_GO);
	nbd_option_set_length(&option, buflen);
	if (nbd_client_send_option(client, &option, buflen, buf) == FAILURE) {
		free(buf);
		syslog(LOG_ERR, "%s: sending option GO failed",
		    __func__);
		return (FAILURE);
	}
	free(buf);
	for (bool saw_export = false;;) {
		struct nbd_option_reply reply;
		uint16_t info_type;

		if (nbd_client_recv_option_reply(client, &option, &reply, 0,
		    NULL) == FAILURE)
			return (FAILURE);
		if (reply.type == NBD_REPLY_ACK) {
			if (!nbd_option_reply_length_is_valid(&reply, 0))
				return (FAILURE);
			if (!saw_export) {
				syslog(LOG_ERR,
				    "%s: negotiation ended prematurely",
				    __func__);
				return (FAILURE);
			}
			return (SUCCESS);
		}
		/* TODO: check for error, receive error string */
		if (reply.type != NBD_REPLY_INFO) {
			char const *msg;

			msg = nbd_option_reply_type_string(&reply);
			if (msg == NULL)
				syslog(LOG_ERR, "%s: unknown server error (%d)",
				    __func__, reply.type);
			else
				syslog(LOG_ERR, "%s: server error: %s",
				    __func__, msg);
			nbd_option_reply_dump(&reply);
			return (FAILURE);
		}
		/* XXX: should this be enforced for all replies? */
		/* Don't let the network do unbounded allocations. */
		if (reply.length > client->reply_length_limit) {
			syslog(LOG_ERR, "%s: server reply is too big",
			    __func__);
			nbd_option_reply_dump(&reply);
			return (FAILURE);
		}
		if (reply.length < sizeof(info_type)) {
			syslog(LOG_ERR, "%s: server reply is too small",
			    __func__);
			nbd_option_reply_dump(&reply);
			return (FAILURE);
		}
		buf = malloc(reply.length);
		assert(buf != NULL);
		if (nbd_client_recv(client, buf, reply.length) == FAILURE) {
			free(buf);
			return (FAILURE);
		}
		info_type = *(uint16_t *)buf;
		nbd_info_type_ntoh(&info_type);
		switch (info_type) {
		case NBD_INFO_EXPORT: {
			struct nbd_info_export *export = (void *)buf;

			if (!nbd_option_reply_length_is_valid(&reply,
			    sizeof(*export))) {
				free(buf);
				return (FAILURE);
			}
			nbd_info_export_ntoh(export);
			client->size = export->size;
			client->transmission_flags = export->transmission_flags;
			saw_export = true;
			break;
		}
		case NBD_INFO_BLOCK_SIZE: {
			struct nbd_info_block_size *bs = (void *)buf;

			if (!nbd_option_reply_length_is_valid(&reply,
			    sizeof(*bs))) {
				free(buf);
				return (FAILURE);
			}
			nbd_info_block_size_ntoh(bs);
			client->minimum_blocksize = bs->minimum_blocksize;
			client->preferred_blocksize = bs->preferred_blocksize;
			client->maximum_payload = bs->maximum_payload;
			break;
		}
		default:
			/* Ignore unexpected info. */
			break;
		}
		free(buf);
	}

	__unreachable();
}

static inline void
nbd_option_reply_server_ntoh(struct nbd_option_reply_server *server_export)
{
	server_export->length = be32toh(server_export->length);
}

static int
nbd_client_negotiate_list_fixed_newstyle(struct nbd_client *client,
    nbd_client_list_cb cb, void *ctx)
{
	struct nbd_option option;
	struct nbd_option_reply reply;
	struct nbd_option_reply_server server_export;
	char *name, *description;
	size_t resid;
	int rc;

	nbd_option_init(&option);
	nbd_option_set_option(&option, NBD_OPTION_LIST);
	if (nbd_client_send_option(client, &option, 0, NULL) == FAILURE) {
		syslog(LOG_ERR, "%s: sending option LIST failed", __func__);
		return (FAILURE);
	}
	while (true) {
		rc = nbd_client_recv_option_reply(client, &option, &reply,
		    sizeof(server_export), (uint8_t *)&server_export);
		if (rc == FAILURE) {
			syslog(LOG_ERR,
			    "%s: receiving option LIST reply failed",
			    __func__);
			return (FAILURE);
		}
		if (reply.type == NBD_REPLY_ACK) {
			if (!nbd_option_reply_length_is_valid(&reply, 0))
				return (FAILURE);
			break;
		}
		/* TODO: check for error, receive error string */
		if (reply.type != NBD_REPLY_SERVER) {
			const char *msg;

			msg = nbd_option_reply_type_string(&reply);
			if (msg == NULL)
				syslog(LOG_ERR, "%s: unknown server error (%d)",
				    __func__, reply.type);
			else
				syslog(LOG_ERR, "%s: server error: %s",
				    __func__, msg);
			nbd_option_reply_dump(&reply);
			return (FAILURE);
		}
		/* Don't let the network do unbounded allocations. */
		if (reply.length > client->reply_length_limit) {
			syslog(LOG_ERR, "%s: server reply is too big",
			    __func__);
			nbd_option_reply_dump(&reply);
			return (FAILURE);
		}
		nbd_option_reply_server_ntoh(&server_export);
		if (reply.length < sizeof(server_export) ||
		    server_export.length >
		    reply.length - sizeof(server_export)) {
			syslog(LOG_ERR, "%s: server reply is too small",
			    __func__);
			nbd_option_reply_dump(&reply);
			return (FAILURE);
		}
		if (server_export.length == 0)
			name = NULL;
		else {
			resid = server_export.length;
			name = malloc(resid + 1);
			assert(name != NULL); /* hard to handle ENOMEM */
			if (nbd_client_recv(client, name, resid) == FAILURE) {
				free(name);
				return (FAILURE);
			}
			name[resid] = '\0';
		}
		resid = reply.length - (4 + server_export.length);
		if (resid == 0)
			description = NULL;
		else {
			description = malloc(resid + 1);
			assert(description != NULL); /* hard to handle ENOMEM */
			if (nbd_client_recv(client, description, resid)
			    == FAILURE) {
				free(description);
				free(name);
				return (FAILURE);
			}
			description[resid] = '\0';
		}
		rc = cb(ctx, name, description);
		if (rc != SUCCESS)
			return (rc);
	}
	return (SUCCESS);
}

static inline void
nbd_handshake_magic_ntoh(struct nbd_handshake_magic *handshake)
{
	handshake->magic = be64toh(handshake->magic);
	handshake->style = be64toh(handshake->style);
}

static inline void
nbd_handshake_magic_dump(struct nbd_handshake_magic *handshake)
{
	syslog(LOG_DEBUG, "\tmagic: %#018lx (expected %#018lx)",
	    handshake->magic, NBD_MAGIC);
	syslog(LOG_DEBUG, "\tstyle: %#018lx (expected %#018lx or %#018lx)",
	    handshake->style, NBD_OLDSTYLE_MAGIC, NBD_NEWSTYLE_MAGIC);
}

int
nbd_client_negotiate(struct nbd_client *client, const char *name)
{
	struct nbd_handshake_magic handshake;

	if (nbd_client_recv(client, &handshake, sizeof(handshake)) == FAILURE)
		return (FAILURE);
	nbd_handshake_magic_ntoh(&handshake);
	if (handshake.magic != NBD_MAGIC) {
		syslog(LOG_ERR, "%s: handshake failed: invalid magic", __func__);
		return (FAILURE);
	}
	if (handshake.style == NBD_OLDSTYLE_MAGIC) {
		syslog(LOG_INFO, "%s: oldstyle handshake detected", __func__);
		if (name[0] != '\0') {
			syslog(LOG_ERR, "%s: server does not support named "
			    "exports", __func__);
			return (FAILURE);
		}
#ifdef WITH_OPENSSL
		if (client->ssl_ctx != NULL) {
			syslog(LOG_ERR, "%s: server does not support TLS",
			    __func__);
			return (FAILURE);
		}
#endif
		if (nbd_client_oldstyle_handshake(client) == FAILURE) {
			syslog(LOG_ERR, "%s: handshake failed", __func__);
			return (FAILURE);
		}
		return (SUCCESS);
	} else if (handshake.style == NBD_NEWSTYLE_MAGIC) {
		syslog(LOG_INFO, "%s: newstyle handshake detected", __func__);
		if (nbd_client_newstyle_handshake(client) == FAILURE) {
			syslog(LOG_ERR, "%s: handshake failed", __func__);
			return (FAILURE);
		}
#ifdef WITH_OPENSSL
		if (client->ssl_ctx != NULL &&
		    nbd_client_starttls(client) == FAILURE) {
			syslog(LOG_ERR, "%s: STARTTLS failed", __func__);
			return (FAILURE);
		}
#endif
		if (nbd_client_negotiate_options_fixed_newstyle(client, name)
		    == FAILURE) {
			syslog(LOG_ERR, "%s: option negotiation failed",
			    __func__);
			return (FAILURE);
		}
		return (SUCCESS);

	}
	syslog(LOG_ERR, "%s: handshake failed: unknown style", __func__);
	nbd_handshake_magic_dump(&handshake);
	return (FAILURE);
}

int
nbd_client_list(struct nbd_client *client, nbd_client_list_cb cb, void *ctx)
{
	struct nbd_handshake_magic handshake;

	if (nbd_client_recv(client, &handshake, sizeof(handshake)) == FAILURE)
		return (FAILURE);
	nbd_handshake_magic_ntoh(&handshake);
	if (handshake.magic != NBD_MAGIC) {
		syslog(LOG_ERR, "%s: handshake failed: invalid magic", __func__);
		return (FAILURE);
	}
	if (handshake.style == NBD_OLDSTYLE_MAGIC)
		/* Fake it. */
		return cb(ctx, NULL, NULL);
	if (handshake.style != NBD_NEWSTYLE_MAGIC) {
		syslog(LOG_ERR, "%s: handshake failed: unknown style", __func__);
		nbd_handshake_magic_dump(&handshake);
		return (FAILURE);
	}
	if (nbd_client_newstyle_handshake(client) == FAILURE) {
		syslog(LOG_ERR, "%s: handshake failed", __func__);
		return (FAILURE);
	}
#ifdef WITH_OPENSSL
	if (client->ssl_ctx != NULL &&
	    nbd_client_starttls(client) == FAILURE) {
		syslog(LOG_ERR, "%s: STARTTLS failed", __func__);
		return (FAILURE);
	}
#endif
	if (nbd_client_negotiate_list_fixed_newstyle(client, cb, ctx)
	    == FAILURE) {
		syslog(LOG_ERR, "%s: server listing failed", __func__);
		return (FAILURE);
	}
	return (SUCCESS);
}

int
nbd_client_abort(struct nbd_client *client)
{
	struct nbd_option option;
	struct nbd_option_reply reply;

	nbd_option_init(&option);
	nbd_option_set_option(&option, NBD_OPTION_ABORT);
	if (nbd_client_send_option(client, &option, 0, NULL) == FAILURE) {
		syslog(LOG_ERR, "%s: sending option ABORT failed", __func__);
		return (FAILURE);
	}
	if (nbd_client_recv_option_reply(client, &option, &reply, 0, NULL)
	    != 0) {
		syslog(LOG_ERR, "%s: receiving option ABORT reply failed",
		    __func__);
		return (FAILURE);
	}
	/* TODO: check for error, receive error string */
	if (reply.type != NBD_REPLY_ACK) {
		const char *msg;

		msg = nbd_option_reply_type_string(&reply);
		if (msg == NULL)
			syslog(LOG_ERR, "%s: unknown server error (%d)",
			    __func__, reply.type);
		else
			syslog(LOG_ERR, "%s: server error: %s",
			    __func__, msg);
		nbd_option_reply_dump(&reply);
		return (FAILURE);
	}
	return (SUCCESS);
}

static inline void
nbd_request_init(struct nbd_request *request)
{
	memset(request, 0, sizeof(*request));
	request->magic = htobe32(NBD_REQUEST_MAGIC);
}

static inline void
nbd_request_set_flags(struct nbd_request *request, uint16_t flags)
{
	request->flags = htobe16(flags);
}

static inline void
nbd_request_set_command(struct nbd_request *request, uint16_t command)
{
	request->command = htobe16(command);
}

static inline void
nbd_request_set_handle(struct nbd_request *request, uint64_t handle)
{
	request->handle = htobe64(handle);
}

static inline void
nbd_request_set_offset(struct nbd_request *request, uint64_t offset)
{
	request->offset = htobe64(offset);
}

static inline void
nbd_request_set_length(struct nbd_request *request, uint32_t length)
{
	request->length = htobe32(length);
}

static int
nbd_client_send_request(struct nbd_client *client, uint16_t command,
    uint64_t handle, off_t offset, size_t length, size_t datalen,
    const uint8_t *data)
{
	struct nbd_request request;
	size_t sendlen;

	assert(offset + length <= client->size);

	nbd_request_init(&request);
	nbd_request_set_flags(&request, 0);
	nbd_request_set_command(&request, command);
	nbd_request_set_handle(&request, handle);
	nbd_request_set_offset(&request, offset);
	nbd_request_set_length(&request, length);
	if (nbd_client_send(client, &request, sizeof(request)) == FAILURE) {
		syslog(LOG_ERR, "%s: failed to send request header", __func__);
		return (FAILURE);
	}
	if (datalen == 0)
		return (SUCCESS);
	assert(data != NULL);
	sendlen = MIN(length, datalen);
	if (nbd_client_send(client, data, sendlen) == FAILURE) {
		syslog(LOG_ERR, "%s: failed to send request data", __func__);
		return (FAILURE);
	}
	if (sendlen < length)
		return (MOREDATA);
	return (SUCCESS);
}

int
nbd_client_send_read(struct nbd_client *client, uint64_t handle, off_t offset,
    size_t length)
{
	return (nbd_client_send_request(client, NBD_CMD_READ, handle, offset,
	    length, 0, NULL));
}

int
nbd_client_send_write(struct nbd_client *client, uint64_t handle, off_t offset,
    size_t length, size_t datalen, const uint8_t *data)
{
	return (nbd_client_send_request(client, NBD_CMD_WRITE, handle,
	    offset, length, datalen, data));
}

int
nbd_client_send_flush(struct nbd_client *client, uint64_t handle)
{
	if (!(client->transmission_flags & NBD_FLAG_SEND_FLUSH)) {
		syslog(LOG_NOTICE, "%s: unsupported FLUSH operation", __func__);
		return (EOPNOTSUPP);
	}
	return (nbd_client_send_request(client, NBD_CMD_FLUSH, handle, 0, 0, 0,
	    NULL));
}

int
nbd_client_send_trim(struct nbd_client *client, uint64_t handle, off_t offset,
    size_t length)
{
	if (!(client->transmission_flags & NBD_FLAG_SEND_TRIM)) {
		syslog(LOG_NOTICE, "%s: unsupported TRIM operation", __func__);
		return (EOPNOTSUPP);
	}
	return (nbd_client_send_request(client, NBD_CMD_TRIM, handle, offset,
	    length, 0, NULL));
}

int
nbd_client_send_disconnect(struct nbd_client *client)
{
	if (nbd_client_send_request(client, NBD_CMD_DISCONNECT, (uint64_t)-1,
	    0, 0, 0, NULL) == FAILURE)
		return (FAILURE);
	shutdown(client->sock, SHUT_WR);
	return (SUCCESS);
}

static inline void
nbd_reply_ntoh(struct nbd_reply *reply)
{
	reply->magic = be32toh(reply->magic);
	reply->error = be32toh(reply->error);
	reply->handle = be64toh(reply->handle);
}

static inline bool
nbd_reply_is_valid(struct nbd_reply *reply)
{
	if (reply->magic != NBD_REPLY_MAGIC) {
		syslog(LOG_ERR, "%s: invalid magic: %#010x (expected %#010x)",
		    __func__, reply->magic, NBD_REPLY_MAGIC);
		return (false);
	}
	return (true);
}

static inline const char *
nbd_reply_error_string(struct nbd_reply *reply)
{
	switch (reply->error) {
#define CASE_MESSAGE(c) case c: return (#c)
	CASE_MESSAGE(NBD_EPERM);
	CASE_MESSAGE(NBD_EIO);
	CASE_MESSAGE(NBD_ENOMEM);
	CASE_MESSAGE(NBD_EINVAL);
	CASE_MESSAGE(NBD_ENOSPC);
	CASE_MESSAGE(NBD_EOVERFLOW);
	CASE_MESSAGE(NBD_ENOTSUP);
	CASE_MESSAGE(NBD_ESHUTDOWN);
#undef CASE_MESSAGE
	default: return (NULL);
	}
}

static inline void
nbd_reply_dump(struct nbd_reply *reply)
{
	const char *error = nbd_reply_error_string(reply);

	syslog(LOG_DEBUG, "\tmagic: %#010x", reply->magic);
	if (error == NULL)
		syslog(LOG_DEBUG, "\terror: [unknown] %#010x (%d)",
		    reply->error, reply->error);
	else
		syslog(LOG_DEBUG, "\terror: %s (%s)",
		    strerror(reply->error), error);
	syslog(LOG_DEBUG, "\thandle: %#018lx", reply->handle);
}

int
nbd_client_recv_reply_header(struct nbd_client *client, uint64_t *handle)
{
	struct nbd_reply reply;

	if (nbd_client_recv(client, &reply, sizeof(reply)) == FAILURE)
		return (FAILURE);
	nbd_reply_ntoh(&reply);
	if (!nbd_reply_is_valid(&reply)) {
		syslog(LOG_ERR, "%s: invalid reply", __func__);
		nbd_reply_dump(&reply);
		return (FAILURE);
	}
	*handle = reply.handle;
	if (reply.error != SUCCESS && nbd_reply_error_string(&reply) == NULL) {
		syslog(LOG_NOTICE, "%s: unknown error: %u", __func__,
		    reply.error);
		return (NBD_EINVAL);
	}
	return (reply.error);
}

int
nbd_client_recv_reply_data(struct nbd_client *client, size_t length,
    size_t buflen, uint8_t *buf)
{
	size_t recvlen;

	if (length == 0)
		return (SUCCESS);
	assert(buflen > 0);
	assert(buf != NULL);
	recvlen = MIN(length, buflen);
	if (nbd_client_recv(client, buf, recvlen) == FAILURE)
		return (FAILURE);
	if (length > buflen)
		return (MOREDATA);
	return (SUCCESS);
}
