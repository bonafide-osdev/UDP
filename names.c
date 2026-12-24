//              ---- names.c ----
// this source code (making up part of libudp (the user-space library for UDP))
// is copyright 2008 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

// Addresses as text, and the names that DNS servers know (RFC 1035)

#include "stdio.h"
#include "stdlib.h"
#include "string.h"
#include "errno.h"
#include "netdb.h"
#include "arpa/inet.h"
#include "sys/os.h"
#include "sys/socket.h"
#include "net/udp.h"
#include "turns.h"

// ---- addresses

int inet_pton(int family, const char *text, void *address){
	u32 ip;
	if(family != AF_INET){
		errno = EAFNOSUPPORT;
		return -1;
	}
	if(!udp_address(text, &ip)){
		return 0;
	}
	ip = htonl(ip);
	memcpy(address, &ip, sizeof(ip));
	return 1;
}

const char *inet_ntop(int family, const void *address, char *to, socklen_t size){
	const u8 *b = address;
	if(family != AF_INET){
		errno = EAFNOSUPPORT;
		return NULL;
	}
	if(snprintf(to, size, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]) >= (int)size){
		errno = ENOSPC;
		return NULL;
	}
	return to;
}

int inet_aton(const char *text, struct in_addr *address){
	return inet_pton(AF_INET, text, address) == 1;
}

in_addr_t inet_addr(const char *text){
	struct in_addr a;
	return inet_aton(text, &a) ? a.s_addr : INADDR_NONE;
}

char *inet_ntoa(struct in_addr address){
	static char text[INET_ADDRSTRLEN];
	inet_ntop(AF_INET, &address, text, sizeof(text));
	return text;
}

// ---- names

#define DNS_PORT 53
#define DNS_MAX 512
#define DNS_HEADER 12
#define NAME_MAX_DNS 253
#define TRIES 3
#define PATIENCE 200 // (in 100ths of a second)
#define ADDRESSES_MAX 8

// Write a question for a name's addresses. Returns its length (0: it can't be a name)
static size_t make_question(u8 *q, u16 id, const char *name){
	const u8 header[DNS_HEADER] = { id >> 8, id & 0xFF, 1, 0, 0, 1 }; // (it can ask others, and there's 1 question)
	const size_t length = strlen(name);
	if(length == 0 || length > NAME_MAX_DNS){
		return 0;
	}
	memcpy(q, header, sizeof(header));
	u8 *to = q + sizeof(header);
	while(*name != '\0'){
		const size_t part = strcspn(name, ".");
		if(part == 0 || part > 63){
			return 0;
		}
		*to++ = part;
		memcpy(to, name, part);
		to += part;
		name += part;
		if(*name == '.') name++;
	}
	const u8 end[5] = { 0, 0, 1, 0, 1 }; // (the root, and then we want an address on the internet)
	memcpy(to, end, sizeof(end));
	return to + sizeof(end) - q;
}

// Skip a name, which can end with where the rest of it is. NULL: it's damaged
static const u8 *skip_name(const u8 *p, const u8 *end){
	while(p < end && *p != 0){
		if((*p & 0xC0) == 0xC0){
			return (end - p >= 2) ? p + 2 : NULL;
		}
		if(*p & 0xC0 || end - p <= *p){
			return NULL;
		}
		p += *p + 1;
	}
	return (p < end) ? p + 1 : NULL;
}

// Get the addresses from an answer. Returns how many (0: there's no such name), or -1: it's not the
// answer to this
static int read_answer(const u8 *a, size_t length, const u8 *q, size_t q_length, u32 *ips){
	if(length < q_length || memcmp(a, q, 2) != 0 || !(a[2] & 0x80) || memcmp(a + DNS_HEADER, q + DNS_HEADER, q_length - DNS_HEADER) != 0){
		return -1;
	}
	const u32 problem = a[3] & 0xF;
	if(problem != 0 && problem != 3){ // (3: it doesn't exist)
		return -1;
	}
	const u8 *p = a + q_length, *end = a + length;
	int count = 0;
	for(u32 left = a[6] << 8 | a[7]; left > 0 && count < ADDRESSES_MAX; left--){
		p = skip_name(p, end);
		if(p == NULL || end - p < 10){
			break;
		}
		const u32 type = p[0] << 8 | p[1], class = p[2] << 8 | p[3], size = p[8] << 8 | p[9];
		p += 10;
		if((size_t)(end - p) < size){
			break;
		}
		if(type == 1 && class == 1 && size == 4){ // (others can say what its real name is)
			ips[count++] = (u32)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3];
		}
		p += size;
	}
	return count;
}

static u32 find_server(void){
	net_device_info info;
	u32 dns = 0;
	lock_udp();
	for(u32 d = 0; dns == 0 && net_device(d, &info); d++){
		dns = info.dns;
	}
	unlock_udp();
	return dns;
}

static bool ask_server(u16 port, u32 server, const u8 *question, size_t length){
	lock_udp();
	const bool sent = udp_send(port, server, DNS_PORT, question, length);
	unlock_udp();
	return sent;
}

// Wait for the answer. Returns the same as read_answer
static int get_answer(u16 port, u32 server, const u8 *question, size_t length, u32 *ips){
	u8 answer[DNS_MAX];
	u64 start, now;
	int count = -1;
	get_time(&start);
	do{
		u32 from;
		u16 from_port;
		lock_udp();
		const int got = udp_recv(port, answer, sizeof(answer), UDP_TURN, &from, &from_port);
		unlock_udp();
		if(got >= 0 && from == server && from_port == DNS_PORT){
			count = read_answer(answer, got, question, length, ips);
		}
		if(got == -2){
			break; // (it isn't there)
		}
		get_time(&now);
	}while(count < 0 && now - start < PATIENCE);
	return count;
}

// Returns how many addresses, or one of getaddrinfo's errors if it's less than 0
static int look_up(const char *name, u32 *ips){
	u8 question[DNS_MAX];
	if(udp_address(name, &ips[0])){
		return 1;
	}
	if(strcmp(name, "localhost") == 0){
		ips[0] = INADDR_LOOPBACK;
		return 1;
	}
	const u16 id = __builtin_ia32_rdtsc() >> 4; // (so that nobody else can guess it)
	const size_t length = make_question(question, id, name);
	const u32 server = (length > 0) ? find_server() : 0;
	u16 port = 0;
	if(server != 0){
		lock_udp();
		port = udp_open(0);
		unlock_udp();
	}
	if(length == 0 || port == 0){
		return (length == 0) ? -EAI_NONAME : -EAI_AGAIN;
	}
	int count = -1;
	for(int i = 0; i < TRIES && count < 0; i++){
		if(!ask_server(port, server, question, length)){
			break;
		}
		count = get_answer(port, server, question, length, ips);
	}
	lock_udp();
	udp_close(port);
	unlock_udp();
	return (count > 0) ? count : (count == 0) ? -EAI_NONAME : -EAI_AGAIN;
}

struct hostent *gethostbyname(const char *name){
	static u32 ips[ADDRESSES_MAX];
	static char *list[ADDRESSES_MAX + 1], *no_aliases[1], *called = NULL;
	static struct hostent host;
	const int count = look_up(name, ips);
	if(count <= 0){
		return NULL;
	}
	for(int i = 0; i < count; i++){
		ips[i] = htonl(ips[i]);
		list[i] = (char *)&ips[i];
	}
	list[count] = NULL;
	free(called);
	called = strdup(name);
	host = (struct hostent){ .h_name = called, .h_aliases = no_aliases, .h_addrtype = AF_INET, .h_length = 4, .h_addr_list = list };
	return &host;
}

static bool find_service(const char *service, u16 *port){
	static const struct {
		const char *name;
		u16 port;
	} known[] = { { "ftp", 21 }, { "ssh", 22 }, { "telnet", 23 }, { "smtp", 25 }, { "domain", 53 }, { "http", 80 }, { "https", 443 } };
	char *end;
	const unsigned long number = strtoul(service, &end, 10);
	if(end != service && *end == '\0' && number <= 0xFFFF){
		*port = number;
		return true;
	}
	for(size_t i = 0; i < sizeof(known) / sizeof(known[0]); i++){
		if(strcmp(known[i].name, service) == 0){
			*port = known[i].port;
			return true;
		}
	}
	return false;
}

int getaddrinfo(const char *name, const char *service, const struct addrinfo *hints, struct addrinfo **result){
	const int flags = (hints != NULL) ? hints->ai_flags : 0, type = (hints != NULL && hints->ai_socktype != 0) ? hints->ai_socktype : SOCK_STREAM;
	u32 ips[ADDRESSES_MAX] = { (flags & AI_PASSIVE) ? INADDR_ANY : INADDR_LOOPBACK };
	u16 port = 0;
	int count = 1;
	*result = NULL;
	if(hints != NULL && hints->ai_family != AF_UNSPEC && hints->ai_family != AF_INET){
		return EAI_FAMILY;
	}
	if(type != SOCK_STREAM && type != SOCK_DGRAM){
		return EAI_SOCKTYPE;
	}
	if(service != NULL && !find_service(service, &port)){
		return EAI_SERVICE;
	}
	if(name != NULL){
		count = ((flags & AI_NUMERICHOST) && !udp_address(name, &ips[0])) ? -EAI_NONAME : look_up(name, ips);
	}else if(service == NULL){
		return EAI_NONAME;
	}
	if(count < 0){
		return -count;
	}
	for(int i = count - 1; i >= 0; i--){ // (each has its address after it)
		struct addrinfo *a = calloc(1, sizeof(struct addrinfo) + sizeof(struct sockaddr_in));
		if(a == NULL){
			freeaddrinfo(*result);
			*result = NULL;
			return EAI_MEMORY;
		}
		const struct sockaddr_in in = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(ips[i]) };
		memcpy(a + 1, &in, sizeof(in));
		a->ai_family = AF_INET;
		a->ai_socktype = type;
		a->ai_protocol = (type == SOCK_STREAM) ? IPPROTO_TCP : IPPROTO_UDP;
		a->ai_addrlen = sizeof(in);
		a->ai_addr = (struct sockaddr *)(a + 1);
		a->ai_next = *result;
		*result = a;
	}
	return 0;
}

void freeaddrinfo(struct addrinfo *result){
	while(result != NULL){
		struct addrinfo *next = result->ai_next;
		free(result);
		result = next;
	}
}

const char *gai_strerror(int error){
	switch(error){
		case 0: return "it worked";
		case EAI_AGAIN: return "no DNS server answered";
		case EAI_FAMILY: return "only IPv4 can be used";
		case EAI_MEMORY: return "there's no memory";
		case EAI_NONAME: return "there's no such name";
		case EAI_SERVICE: return "there's no such service";
		case EAI_SOCKTYPE: return "there's no such type of socket";
	}
	return "it didn't work";
}
