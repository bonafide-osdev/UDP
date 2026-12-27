//              ---- sockets.c ----
// this source code (making up part of libudp (the user-space library for UDP))
// is copyright 2008 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

// The standard socket calls. net does TCP (see net/tcp.h), and udp.c talks to it about UDP

#include "errno.h"
#include "fcntl.h"
#include "poll.h"
#include "pthread.h"
#include "stdlib.h"
#include "string.h"
#include "unistd.h"
#include "sys/select.h"
#include "sys/socket.h"
#include "sys/time.h"
#include "netinet/in.h"
#include "sys/os.h"
#include "auth/auth.h"
#include "extra/stream_hooks.h"
#include "net/tcp.h"
#include "net/udp.h"
#include "turns.h"

#define FOR_EVER 0xFFFFFFFF // (in 100ths of a second)
#define TURN 1000 // the longest that net's asked to wait for at once

// Something that a thread has asked net, and is waiting for the answer to
struct question {
	struct question *next;
	u32 uid;
	net_tcp_message *m; // where the answer goes
	size_t room; // for data
	bool answered;
};

struct sock {
	cap_id cap; // (TCP) net's, for this (0: it hasn't got one)
	int type;
	bool nonblock;
	bool connecting;
	bool open; // is it connected, or a listener ?
	u32 send_wait, recv_wait;
	u32 port; // ours, from bind. (UDP: 0 if it isn't open)
	struct sockaddr_in peer; // (UDP) where send sends it (its port's 0 if there isn't one)
	pthread_mutex_t turns[3]; // to read, to ask about it, and to write: net does one of each at once
	pthread_mutex_t lock; // for the rest of these
	pthread_cond_t news;
	struct question *questions;
	bool receiving; // is a thread waiting for net ? (It gets the others' answers too)
	bool gone; // has net ?
	net_tcp_message *answer; // (where it puts them)
};

static pthread_mutex_t udp_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t udp_news = PTHREAD_COND_INITIALIZER;
static u32 udp_next = 0, udp_serving = 0;

void lock_udp(void){
	pthread_mutex_lock(&udp_mutex);
	const u32 turn = udp_next++;
	while(udp_serving != turn){
		pthread_cond_wait(&udp_news, &udp_mutex);
	}
	pthread_mutex_unlock(&udp_mutex);
}

void unlock_udp(void){
	pthread_mutex_lock(&udp_mutex);
	udp_serving++;
	pthread_cond_broadcast(&udp_news);
	pthread_mutex_unlock(&udp_mutex);
}

static const stream_hooks hooks;

static int fail(int error){
	errno = error;
	return -1;
}

static struct sock *find(int fd){
	struct sock *s = __libc_get_stream(fd, &hooks);
	if(s == NULL){
		errno = EBADF;
	}
	return s;
}

// What net says, as one of errno's
static int to_errno(u32 status){
	switch(status){
		case net_tcp_ok: return 0;
		case net_tcp_nothing: return EAGAIN;
		case net_tcp_end: return EPIPE;
		case net_tcp_refused: return ECONNREFUSED;
		case net_tcp_reset: return ECONNRESET;
		case net_tcp_lost: return ETIMEDOUT;
		case net_tcp_in_use: return EADDRINUSE;
		case net_tcp_unreachable: return EHOSTUNREACH;
		case net_tcp_no_way: return ENETUNREACH;
	}
	return EINVAL;
}

// A new cap for net
static cap_id new_cap(void){
	static cap_id net = { CAP_ALL };
	static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
	cap_id caps[2] = { { 0 }, { 0 } };
	pthread_mutex_lock(&lock);
	if(net.id == CAP_ALL){
		net = auth_get_service("net");
	}
	if(net.id != CAP_ALL && !create_cap(net, caps)){
		caps[0].id = 0;
		cap_destroy(net); // (it's gone, but there could be a new one)
		net.id = CAP_ALL;
	}
	pthread_mutex_unlock(&lock);
	return caps[0];
}

// Wait for net to answer something, and give the answer to whoever asked. (s's lock is held)
static void get_answer(struct sock *s){
	cap_id from = s->cap, came = { 0 };
	s->receiving = true;
	pthread_mutex_unlock(&s->lock);
	const size_t got = ipc_recv(&from, s->answer, sizeof(net_tcp_message) + NET_TCP_MAX, &came, 1, true);
	pthread_mutex_lock(&s->lock);
	s->receiving = false;
	if(got == 0){
		s->gone = true;
	}
	for(struct question *q = s->questions; q != NULL; q = q->next){
		if(got >= sizeof(net_tcp_message) && s->answer->header.type == NET_TCP && s->answer->uid == q->uid){
			const size_t size = sizeof(net_tcp_message) + q->room;
			memcpy(q->m, s->answer, (got < size) ? got : size);
			q->m->cap = came; // (someone who's connected)
			came.id = 0;
			q->answered = true;
		}
	}
	if(came.id != 0){
		cap_destroy(came);
	}
	pthread_cond_broadcast(&s->news);
}

static pthread_mutex_t *which_turn(struct sock *s, u32 what){
	return &s->turns[(what == net_tcp_accept || what == net_tcp_recv) ? 0 : (what == net_tcp_info) ? 1 : 2];
}

// Ask net something, once. The answer goes in m, which has room for room bytes of data. Returns its status
static u32 ask(struct sock *s, net_tcp_message *m, size_t length, size_t room){
	static u32 last_uid = 0;
	struct question q = { .uid = __atomic_add_fetch(&last_uid, 1, __ATOMIC_RELAXED), .m = m, .room = room };
	pthread_mutex_t *turn = which_turn(s, m->what);
	m->header = (net_packet){ NET_TCP, sizeof(*m) - sizeof(net_packet) + length };
	m->uid = q.uid;
	pthread_mutex_lock(turn);
	pthread_mutex_lock(&s->lock);
	q.next = s->questions;
	s->questions = &q;
	if(s->cap.id == 0 || !ipc_reply(s->cap, m, sizeof(*m) + length, NULL, 0)){
		s->gone = true;
	}
	while(!q.answered && !s->gone){
		if(s->receiving){
			pthread_cond_wait(&s->news, &s->lock);
		}else{
			get_answer(s);
		}
	}
	struct question **p = &s->questions;
	while(*p != &q){
		p = &(*p)->next;
	}
	*p = q.next;
	pthread_mutex_unlock(&s->lock);
	pthread_mutex_unlock(turn);
	return q.answered ? m->status : net_tcp_reset; // (if net's gone, so are its connections)
}

// The same until it's done, or for this long. The question's what's in q
static u32 ask_for(struct sock *s, const net_tcp_message *q, net_tcp_message *m, size_t length, size_t room, u32 wait){
	u64 start, now;
	get_time(&start);
	now = start;
	while(1){
		const u64 left = (wait == FOR_EVER) ? TURN : (now - start < wait) ? wait - (now - start) : 0;
		*m = *q;
		m->wait = (left < TURN) ? left : TURN;
		const u32 status = ask(s, m, length, room);
		get_time(&now);
		if(status != net_tcp_nothing || (wait != FOR_EVER && now - start >= wait)){
			return status;
		}
	}
}

static u32 ask_short(struct sock *s, net_tcp_message *m, u32 wait){
	const net_tcp_message q = *m;
	return ask_for(s, &q, m, 0, 0, wait);
}

static bool read_address(const struct sockaddr *address, socklen_t length, struct sockaddr_in *in){
	if(address == NULL || length < sizeof(*in)){
		return false;
	}
	memcpy(in, address, sizeof(*in));
	return in->sin_family == AF_INET;
}

static void write_address(struct sockaddr *address, socklen_t *length, u32 ip, u16 port){
	const struct sockaddr_in in = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(ip) };
	if(address != NULL && length != NULL){
		memcpy(address, &in, (*length < sizeof(in)) ? *length : sizeof(in));
		*length = sizeof(in);
	}
}

static void discard(struct sock *s){
	pthread_cond_destroy(&s->news);
	pthread_mutex_destroy(&s->lock);
	for(size_t i = 0; i < 3; i++){
		pthread_mutex_destroy(&s->turns[i]);
	}
	free(s->answer);
	free(s);
}

static int add(struct sock *s){
	const int fd = __libc_add_stream(&hooks, s);
	if(fd < 0){
		if(s->cap.id != 0) cap_destroy(s->cap);
		discard(s);
		return fail(EMFILE);
	}
	return fd;
}

static struct sock *create(int type){
	struct sock *s = calloc(1, sizeof(struct sock));
	net_tcp_message *answer = (type == SOCK_STREAM) ? malloc(sizeof(net_tcp_message) + NET_TCP_MAX) : NULL;
	if(s == NULL || (answer == NULL && type == SOCK_STREAM)){
		free(s);
		free(answer);
		errno = ENOMEM;
		return NULL;
	}
	s->type = type;
	s->answer = answer;
	s->send_wait = s->recv_wait = FOR_EVER;
	pthread_mutex_init(&s->lock, NULL);
	pthread_cond_init(&s->news, NULL);
	for(size_t i = 0; i < 3; i++){
		pthread_mutex_init(&s->turns[i], NULL);
	}
	return s;
}

int socket(int family, int type, int protocol){
	if(family != AF_INET){
		return fail(EAFNOSUPPORT);
	}
	if((type != SOCK_STREAM && type != SOCK_DGRAM) || (protocol != 0 && protocol != (type == SOCK_STREAM ? IPPROTO_TCP : IPPROTO_UDP))){
		return fail(EPROTONOSUPPORT);
	}
	struct sock *s = create(type);
	return (s != NULL) ? add(s) : -1;
}

static bool open_udp(struct sock *s, u16 port){
	if(s->port == 0){
		lock_udp();
		s->port = udp_open(port);
		unlock_udp();
	}
	return s->port != 0;
}

// (the address doesn't matter: they're for all that we have)
int bind(int fd, const struct sockaddr *address, socklen_t length){
	struct sock *s = find(fd);
	struct sockaddr_in in;
	if(s == NULL){
		return -1;
	}
	if(!read_address(address, length, &in) || s->port != 0 || s->open){
		return fail(EINVAL);
	}
	if(s->type == SOCK_DGRAM){
		return open_udp(s, ntohs(in.sin_port)) ? 0 : fail(EADDRINUSE);
	}
	s->port = ntohs(in.sin_port); // (listen finds out if that's all right)
	return 0;
}

int connect(int fd, const struct sockaddr *address, socklen_t length){
	struct sock *s = find(fd);
	struct sockaddr_in in;
	if(s == NULL){
		return -1;
	}
	if(!read_address(address, length, &in)){
		return fail(EINVAL);
	}
	if(s->type == SOCK_DGRAM){
		s->peer = in;
		return 0;
	}
	if(s->open){
		return fail(EISCONN);
	}
	if(s->cap.id == 0){
		s->cap = new_cap();
		s->gone = false;
		if(s->cap.id == 0) return fail(ENETDOWN);
	}
	const bool again = s->connecting;
	net_tcp_message m = { .what = net_tcp_connect, .ip = ntohl(in.sin_addr.s_addr), .port = ntohs(in.sin_port) };
	s->connecting = true;
	const u32 status = ask_short(s, &m, s->nonblock ? 0 : s->send_wait);
	if(status == net_tcp_nothing){
		return fail(!s->nonblock ? ETIMEDOUT : again ? EALREADY : EINPROGRESS);
	}
	s->connecting = false;
	if(status != net_tcp_ok){
		cap_destroy(s->cap); // (it can try again)
		s->cap.id = 0;
		return fail(to_errno(status));
	}
	s->open = true;
	return 0;
}

int listen(int fd, int backlog){
	struct sock *s = find(fd);
	if(s == NULL){
		return -1;
	}
	if(s->type != SOCK_STREAM || s->cap.id != 0){
		return fail(s->type != SOCK_STREAM ? EOPNOTSUPP : EINVAL);
	}
	s->cap = new_cap();
	s->gone = false;
	if(s->cap.id == 0){
		return fail(ENETDOWN);
	}
	net_tcp_message m = { .what = net_tcp_listen, .port = s->port, .length = (backlog < 1) ? 1 : backlog };
	const u32 status = ask(s, &m, 0, 0);
	if(status != net_tcp_ok){
		cap_destroy(s->cap);
		s->cap.id = 0;
		return fail(to_errno(status));
	}
	s->open = true;
	return 0;
}

int accept(int fd, struct sockaddr *address, socklen_t *length){
	struct sock *s = find(fd);
	if(s == NULL){
		return -1;
	}
	if(s->type != SOCK_STREAM || !s->open){
		return fail(EINVAL);
	}
	net_tcp_message m = { .what = net_tcp_accept };
	const u32 status = ask_short(s, &m, s->nonblock ? 0 : s->recv_wait);
	if(status != net_tcp_ok){
		return fail(to_errno(status));
	}
	struct sock *new = create(SOCK_STREAM);
	if(new == NULL){
		cap_destroy(m.cap);
		return -1;
	}
	new->cap = m.cap;
	new->open = true;
	write_address(address, length, m.ip, m.port);
	return add(new);
}

static ssize_t send_tcp(struct sock *s, const u8 *data, size_t length, u32 wait){
	if(!s->open){
		return fail(ENOTCONN);
	}
	const size_t most = (length < NET_TCP_MAX) ? length : NET_TCP_MAX;
	net_tcp_message *m = malloc(sizeof(*m) + most);
	size_t done = 0;
	u32 status = net_tcp_ok;
	if(m == NULL){
		return fail(ENOMEM);
	}
	u64 start, now;
	get_time(&start);
	now = start;
	while(done < length && status == net_tcp_ok){
		const size_t part = (length - done < most) ? length - done : most;
		const net_tcp_message q = { .what = net_tcp_send, .length = part };
		do{ // (a turn at a time, as in ask_for: the data has to be put back)
			const u64 left = (wait == FOR_EVER) ? TURN : (now - start < wait) ? wait - (now - start) : 0;
			*m = q;
			m->wait = (left < TURN) ? left : TURN;
			memcpy(m->data, data + done, part);
			status = ask(s, m, part, most);
			get_time(&now);
		}while(status == net_tcp_nothing && (wait == FOR_EVER || now - start < wait));
		if(status == net_tcp_ok){
			done += m->length;
		}
	}
	free(m);
	return (done > 0 || length == 0) ? (ssize_t)done : fail(to_errno(status));
}

static ssize_t recv_tcp(struct sock *s, u8 *to, size_t max, int flags, u32 wait){
	if(!s->open){
		return fail(ENOTCONN);
	}
	const size_t most = (max < NET_TCP_MAX) ? max : NET_TCP_MAX;
	net_tcp_message *m = malloc(sizeof(*m) + most);
	size_t done = 0;
	u32 status = net_tcp_ok;
	if(m == NULL){
		return fail(ENOMEM);
	}
	while(done < max && status == net_tcp_ok){
		const net_tcp_message q = { .what = net_tcp_recv, .length = (max - done < most) ? max - done : most };
		status = ask_for(s, &q, m, 0, most, wait);
		if(status == net_tcp_ok){
			memcpy(to + done, m->data, m->length);
			done += m->length;
			if(!(flags & MSG_WAITALL)) break;
		}
	}
	free(m);
	return (done > 0 || max == 0 || status == net_tcp_end) ? (ssize_t)done : fail(to_errno(status));
}

ssize_t sendto(int fd, const void *data, size_t length, int flags, const struct sockaddr *to, socklen_t to_length){
	struct sock *s = find(fd);
	if(s == NULL){
		return -1;
	}
	if(s->type == SOCK_STREAM){
		return send_tcp(s, data, length, (s->nonblock || (flags & MSG_DONTWAIT)) ? 0 : s->send_wait);
	}
	struct sockaddr_in in = s->peer;
	if((to != NULL && !read_address(to, to_length, &in)) || in.sin_port == 0){
		return fail(to != NULL ? EINVAL : EDESTADDRREQ);
	}
	if(length > NET_UDP_MAX){
		return fail(EMSGSIZE);
	}
	if(!open_udp(s, 0)){
		return fail(ENETDOWN);
	}
	lock_udp();
	const bool sent = udp_send(s->port, ntohl(in.sin_addr.s_addr), ntohs(in.sin_port), data, length);
	unlock_udp();
	return sent ? (ssize_t)length : fail(ENETUNREACH);
}

ssize_t send(int fd, const void *data, size_t length, int flags){
	return sendto(fd, data, length, flags, NULL, 0);
}

// (UDP) if it's connected, it only gets what's from there
static bool is_from_peer(const struct sock *s, u32 ip, u16 port){
	return s->peer.sin_port == 0 || (s->peer.sin_port == htons(port) && s->peer.sin_addr.s_addr == htonl(ip));
}

ssize_t recvfrom(int fd, void *to, size_t max, int flags, struct sockaddr *from, socklen_t *from_length){
	struct sock *s = find(fd);
	if(s == NULL){
		return -1;
	}
	const u32 wait = (s->nonblock || (flags & MSG_DONTWAIT)) ? 0 : s->recv_wait;
	if(s->type == SOCK_STREAM){
		return recv_tcp(s, to, max, flags, wait);
	}
	if(!open_udp(s, 0)){
		return fail(ENETDOWN);
	}
	u64 start, now;
	get_time(&start);
	do{
		u32 ip;
		u16 port;
		lock_udp();
		const int got = udp_recv(s->port, to, max, (wait < UDP_TURN) ? wait : UDP_TURN, &ip, &port);
		unlock_udp();
		const bool theirs = is_from_peer(s, ip, port);
		if(got == -2 && theirs && s->peer.sin_port != 0){
			return fail(ECONNREFUSED);
		}
		if(got >= 0 && theirs){
			write_address(from, from_length, ip, port);
			return got;
		}
		get_time(&now);
	}while(wait == FOR_EVER || now - start < wait);
	return fail(EAGAIN);
}

ssize_t recv(int fd, void *to, size_t max, int flags){
	return recvfrom(fd, to, max, flags, NULL, NULL);
}

int shutdown(int fd, int how){
	struct sock *s = find(fd);
	if(s == NULL){
		return -1;
	}
	if(how < SHUT_RD || how > SHUT_RDWR){
		return fail(EINVAL);
	}
	if(s->type != SOCK_STREAM || !s->open){
		return fail(ENOTCONN);
	}
	net_tcp_message m = { .what = net_tcp_finish };
	const u32 status = (how == SHUT_RD) ? net_tcp_ok : ask(s, &m, 0, 0);
	return (status == net_tcp_ok) ? 0 : fail(to_errno(status));
}

// (status is what's wrong with it)
static u32 get_info(struct sock *s, net_tcp_message *m, u32 ready, u32 wait){
	*m = (net_tcp_message){ .what = net_tcp_info, .ready = ready, .wait = wait };
	const u32 status = ask(s, m, 0, 0);
	if(status == net_tcp_nothing || status == net_tcp_reset){
		m->ready = (status == net_tcp_nothing) ? 0 : NET_TCP_OVER;
	}
	return status;
}

static int get_name(int fd, struct sockaddr *address, socklen_t *length, bool peer){
	struct sock *s = find(fd);
	net_tcp_message m = { 0 };
	if(s == NULL){
		return -1;
	}
	if(s->type == SOCK_DGRAM && peer){
		if(s->peer.sin_port == 0) return fail(ENOTCONN);
		write_address(address, length, ntohl(s->peer.sin_addr.s_addr), ntohs(s->peer.sin_port));
		return 0;
	}
	if(s->type == SOCK_STREAM && s->open){
		get_info(s, &m, 0, 0);
	}else if(peer){
		return fail(ENOTCONN);
	}else{
		m.our_port = s->port;
	}
	if(peer && m.port == 0){
		return fail(ENOTCONN); // (it's a listener)
	}
	write_address(address, length, peer ? m.ip : m.our_ip, peer ? m.port : m.our_port);
	return 0;
}

int getsockname(int fd, struct sockaddr *address, socklen_t *length){
	return get_name(fd, address, length, false);
}

int getpeername(int fd, struct sockaddr *address, socklen_t *length){
	return get_name(fd, address, length, true);
}

static bool give_value(void *value, socklen_t *length, const void *from, socklen_t size){
	if(*length < size){
		return false;
	}
	memcpy(value, from, size);
	*length = size;
	return true;
}

int getsockopt(int fd, int level, int option, void *value, socklen_t *length){
	struct sock *s = find(fd);
	int number = 0;
	if(s == NULL){
		return -1;
	}
	if(level == SOL_SOCKET && (option == SO_RCVTIMEO || option == SO_SNDTIMEO)){
		const u32 wait = (option == SO_RCVTIMEO) ? s->recv_wait : s->send_wait;
		struct timeval time = { 0 };
		if(wait != FOR_EVER){
			time = (struct timeval){ .tv_sec = wait / 100, .tv_usec = wait % 100 * 10000 };
		}
		return give_value(value, length, &time, sizeof(time)) ? 0 : fail(EINVAL);
	}
	if(level == SOL_SOCKET && option == SO_TYPE){
		number = s->type;
	}else if(level == SOL_SOCKET && option == SO_ERROR){
		net_tcp_message m;
		if(s->type == SOCK_STREAM && s->cap.id != 0){
			const u32 status = get_info(s, &m, 0, 0);
			number = (status == net_tcp_nothing) ? 0 : to_errno(status);
			if(status == net_tcp_ok) s->open = true; // (that's how a program finds out that it's connected)
		}
	}
	return give_value(value, length, &number, sizeof(number)) ? 0 : fail(EINVAL);
}

int setsockopt(int fd, int level, int option, const void *value, socklen_t length){
	struct sock *s = find(fd);
	if(s == NULL){
		return -1;
	}
	if(level == SOL_SOCKET && (option == SO_RCVTIMEO || option == SO_SNDTIMEO)){
		struct timeval time;
		if(length < sizeof(time)) return fail(EINVAL);
		memcpy(&time, value, sizeof(time));
		const u64 wait = (u64)time.tv_sec * 100 + (time.tv_usec + 9999) / 10000;
		const u32 hundredths = (wait == 0 || wait >= FOR_EVER) ? FOR_EVER : wait;
		*((option == SO_RCVTIMEO) ? &s->recv_wait : &s->send_wait) = hundredths;
	}
	return 0; // (the others don't change anything here)
}

// ---- poll and select

// (UDP) is there a packet to read ? What recvfrom wouldn't give them is lost here too
static short look_udp(struct sock *s){
	short got = 0;
	u32 ip;
	u16 port;
	int found;
	lock_udp();
	while(got == 0 && s->port != 0 && (found = udp_peek(s->port, &ip, &port)) != -1){
		if(is_from_peer(s, ip, port) && (found == 0 || s->peer.sin_port != 0)){
			got = (found == 0) ? POLLIN : POLLIN | POLLERR; // (they'd get an error straight away)
		}else{
			char unused;
			udp_recv(s->port, &unused, sizeof(unused), 0, NULL, NULL);
		}
	}
	unlock_udp();
	return got;
}

// Something else that's open can always be read or written, though that can wait. A terminal is only asked about
// by itself: with others, reading it could hold them up for ever
static short look_other(const struct pollfd *p, bool alone){
	if(fcntl(p->fd, F_GETFD) == -1){
		return POLLNVAL;
	}
	const int pipe = __libc_pipe_events(p->fd);
	if(pipe != -1){
		return (((pipe & PIPE_CAN_READ) ? POLLIN : 0) & p->events) | (((pipe & PIPE_CAN_WRITE) ? POLLOUT : 0) & p->events)
			| ((pipe & PIPE_OVER) ? POLLHUP : 0);
	}
	return p->events & ((alone || !isatty(p->fd)) ? POLLIN | POLLOUT : POLLOUT);
}

static short look(const struct pollfd *p, bool alone){
	struct sock *s = __libc_get_stream(p->fd, &hooks);
	net_tcp_message m;
	if(s == NULL){
		return look_other(p, alone);
	}
	if(s->type != SOCK_STREAM){
		const short got = (p->events & POLLIN) ? look_udp(s) : 0;
		return got | (p->events & POLLOUT); // (it can always send)
	}
	if(s->cap.id == 0){
		return POLLHUP;
	}
	const u32 status = get_info(s, &m, 0, 0);
	const short all = ((m.ready & NET_TCP_CAN_READ) ? POLLIN : 0) | ((m.ready & NET_TCP_CAN_WRITE) ? POLLOUT : 0);
	short got = all & p->events;
	if(m.ready & NET_TCP_OVER){
		got |= POLLHUP | ((status != net_tcp_ok) ? POLLERR : 0);
	}
	return got;
}

int poll(struct pollfd *fds, nfds_t count, int ms){
	u64 start, now;
	get_time(&start);
	while(1){
		int ready = 0;
		for(nfds_t i = 0; i < count; i++){
			fds[i].revents = (fds[i].fd < 0) ? 0 : look(&fds[i], count == 1);
			ready += (fds[i].revents != 0);
		}
		get_time(&now);
		if(ready > 0 || (ms >= 0 && now - start >= (u64)(ms + 9) / 10)){
			return ready;
		}
		// net can wait for one of them, but not for any of several
		struct sock *s = (count == 1) ? __libc_get_stream(fds[0].fd, &hooks) : NULL;
		if(s != NULL && s->type == SOCK_STREAM){
			net_tcp_message m;
			const u64 left = (ms < 0) ? TURN : (ms + 9) / 10 - (now - start);
			get_info(s, &m, ((fds[0].events & POLLIN) ? NET_TCP_CAN_READ : 0) | ((fds[0].events & POLLOUT) ? NET_TCP_CAN_WRITE : 0)
				| NET_TCP_OVER, (left < TURN) ? left : TURN);
		}else{
			thread_sleep(10);
		}
	}
}

int select(int n, fd_set *read, fd_set *write, fd_set *except, struct timeval *timeout){
	struct pollfd fds[FD_SETSIZE];
	nfds_t count = 0;
	if(n < 0 || n > FD_SETSIZE){
		return fail(EINVAL);
	}
	for(int fd = 0; fd < n; fd++){
		const short events = ((read != NULL && FD_ISSET(fd, read)) ? POLLIN : 0) | ((write != NULL && FD_ISSET(fd, write)) ? POLLOUT : 0);
		if(events != 0) fds[count++] = (struct pollfd){ .fd = fd, .events = events };
	}
	if(poll(fds, count, (timeout == NULL) ? -1 : (int)(timeout->tv_sec * 1000 + (timeout->tv_usec + 999) / 1000)) < 0){
		return -1;
	}
	if(read != NULL) FD_ZERO(read);
	if(write != NULL) FD_ZERO(write);
	if(except != NULL) FD_ZERO(except);
	int ready = 0;
	for(nfds_t i = 0; i < count; i++){
		if(fds[i].revents & POLLNVAL) return fail(EBADF);
		const short over = fds[i].revents & (POLLHUP | POLLERR);
		if((fds[i].events & POLLIN) && ((fds[i].revents & POLLIN) || over)){
			FD_SET(fds[i].fd, read);
			ready++;
		}
		if((fds[i].events & POLLOUT) && ((fds[i].revents & POLLOUT) || over)){
			FD_SET(fds[i].fd, write);
			ready++;
		}
	}
	return ready;
}

// ---- for read, write, close and fcntl

static int hook_read(void *cookie, void *to, size_t max){
	struct sock *s = cookie;
	const int got = (s->type == SOCK_STREAM) ? recv_tcp(s, to, max, 0, s->nonblock ? 0 : s->recv_wait) : -1;
	return (got >= 0) ? got : (s->type == SOCK_STREAM) ? -errno : -EINVAL;
}

static int hook_write(void *cookie, const void *from, size_t count){
	struct sock *s = cookie;
	const int got = (s->type == SOCK_STREAM) ? send_tcp(s, from, count, s->nonblock ? 0 : s->send_wait) : -1;
	return (got >= 0) ? got : (s->type == SOCK_STREAM) ? -errno : -EINVAL;
}

static int hook_close(void *cookie){
	struct sock *s = cookie;
	if(s->type == SOCK_DGRAM && s->port != 0){
		lock_udp();
		udp_close(s->port);
		unlock_udp();
	}
	if(s->cap.id != 0){
		cap_destroy(s->cap); // (net sends what's left, and then closes it)
	}
	discard(s);
	return 0;
}

static int hook_set_flags(void *cookie, int flags){
	((struct sock *)cookie)->nonblock = (flags & O_NONBLOCK) != 0;
	return 0;
}

static const stream_hooks hooks = { .read = hook_read, .write = hook_write, .close = hook_close, .set_flags = hook_set_flags };
